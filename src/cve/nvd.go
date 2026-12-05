package cve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	nvdPageSize    = 2000
	nvdMaxResponse = 128 << 20
	nvdWindow      = 120 * 24 * time.Hour
	maxNVDWindows  = 100
)

var ErrRateLimited = errors.New("NVD rate limited the request; retry on the next scheduled run")

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	Vulnerabilities []struct {
		CVE json.RawMessage `json:"cve"`
	} `json:"vulnerabilities"`
}

type NVDClient struct {
	endpoint string
	apiKey   string
	client   *http.Client
	now      func() time.Time
	mu       sync.Mutex
	updateMu sync.Mutex
	nextAt   time.Time
}

// Update refreshes nvd.json through paged full or 120-day incremental queries.
func (client *NVDClient) Update(ctx context.Context, directory string, logger func(string, ...any)) error {
	client.updateMu.Lock()
	defer client.updateMu.Unlock()
	endpoint, err := url.Parse(client.endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return errors.New("NVD source must be a valid HTTPS URL")
	}
	if err := os.MkdirAll(directory, 0755); err != nil {
		return fmt.Errorf("create NVD data directory: %w", err)
	}
	path := filepath.Join(directory, "nvd.json")
	records, existing, err := loadNVDRecords(path)
	if err != nil {
		return err
	}
	last, stampErr := readUpdated(filepath.Join(directory, ".last_updated"))
	if stampErr != nil && !errors.Is(stampErr, os.ErrNotExist) {
		return stampErr
	}
	full := !existing || last.IsZero()
	if full {
		records = make(map[string]json.RawMessage)
		fresh, err := client.fetch(ctx, endpoint, nil, logger)
		if err != nil {
			return err
		}
		for id, record := range fresh {
			records[id] = record
		}
		if len(records) == 0 {
			return errors.New("NVD full feed contained no valid CVE records")
		}
	} else {
		start := last.UTC()
		end := client.now().UTC()
		if end.Before(start) {
			return errors.New("NVD last update time is in the future")
		}
		windows := 0
		for start.Before(end) {
			windows++
			if windows > maxNVDWindows {
				return errors.New("NVD update gap exceeds the supported incremental window count")
			}
			windowEnd := start.Add(nvdWindow)
			if windowEnd.After(end) {
				windowEnd = end
			}
			fresh, err := client.fetch(ctx, endpoint, &dateWindow{start: start, end: windowEnd}, logger)
			if err != nil {
				return err
			}
			for id, record := range fresh {
				records[id] = record
			}
			start = windowEnd
		}
	}
	data, err := marshalNVDRecords(records)
	if err != nil {
		return err
	}
	if err := replaceNVDDirectory(directory, data, client.now().UTC()); err != nil {
		return fmt.Errorf("atomically replace NVD data: %w", err)
	}
	return nil
}

type dateWindow struct{ start, end time.Time }

func (client *NVDClient) fetch(ctx context.Context, endpoint *url.URL, window *dateWindow, logger func(string, ...any)) (map[string]json.RawMessage, error) {
	result := make(map[string]json.RawMessage)
	startIndex := 0
	totalResults := -1
	for totalResults < 0 || startIndex < totalResults {
		if err := client.waitRate(ctx); err != nil {
			return nil, err
		}
		query := endpoint.Query()
		query.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
		query.Set("startIndex", strconv.Itoa(startIndex))
		if window != nil {
			query.Set("lastModStartDate", nvdDate(window.start))
			query.Set("lastModEndDate", nvdDate(window.end))
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.Scheme+"://"+endpoint.Host+endpoint.EscapedPath()+"?"+query.Encode(), nil)
		if err != nil {
			return nil, fmt.Errorf("create NVD request: %w", err)
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("User-Agent", "wordList-security-data")
		if client.apiKey != "" {
			request.Header.Set("apiKey", client.apiKey)
		}
		response, err := client.client.Do(request)
		if err != nil {
			return nil, fmt.Errorf("request NVD page at startIndex %d: %w", startIndex, err)
		}
		if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusTooManyRequests {
			closeErr := response.Body.Close()
			if logger != nil {
				logger("NVD returned HTTP %d; update will retry on the next scheduled run", response.StatusCode)
			}
			return nil, errors.Join(ErrRateLimited, closeErr)
		}
		if response.StatusCode != http.StatusOK {
			status := response.StatusCode
			return nil, errors.Join(fmt.Errorf("NVD returned HTTP %d", status), response.Body.Close())
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, nvdMaxResponse+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > nvdMaxResponse {
			return nil, errors.New("NVD response was unreadable or too large")
		}
		var page nvdResponse
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("decode NVD response: %w", err)
		}
		if page.ResultsPerPage != nvdPageSize || page.StartIndex != startIndex || page.TotalResults < 0 || len(page.Vulnerabilities) > nvdPageSize {
			return nil, errors.New("NVD response has invalid pagination metadata")
		}
		if totalResults < 0 {
			totalResults = page.TotalResults
		}
		if page.TotalResults != totalResults {
			return nil, errors.New("NVD totalResults changed during pagination")
		}
		for _, item := range page.Vulnerabilities {
			var record struct {
				ID string `json:"id"`
			}
			if len(item.CVE) == 0 || json.Unmarshal(item.CVE, &record) != nil || !validCVEID(record.ID) {
				continue
			}
			result[record.ID] = append(json.RawMessage(nil), item.CVE...)
		}
		if len(page.Vulnerabilities) == 0 && startIndex < totalResults {
			return nil, errors.New("NVD returned an empty page before totalResults")
		}
		startIndex += len(page.Vulnerabilities)
		if page.TotalResults == 0 {
			break
		}
	}
	if totalResults > 0 && len(result) == 0 {
		return nil, errors.New("NVD response contained no valid CVE objects")
	}
	return result, nil
}

func (client *NVDClient) waitRate(ctx context.Context) error {
	interval := 6 * time.Second
	if client.apiKey != "" {
		interval = 600 * time.Millisecond
	}
	client.mu.Lock()
	now := time.Now()
	wait := time.Duration(0)
	if client.nextAt.After(now) {
		wait = time.Until(client.nextAt)
	}
	client.nextAt = now.Add(wait).Add(interval)
	client.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func nvdDate(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05.000") }

func validCVEID(value string) bool {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "CVE-") || len(value) < 13 {
		return false
	}
	parts := strings.Split(value, "-")
	if len(parts) != 3 || len(parts[1]) != 4 || len(parts[2]) < 4 {
		return false
	}
	for _, part := range parts[1:] {
		for _, char := range part {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}

func loadNVDRecords(path string) (map[string]json.RawMessage, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read existing NVD data: %w", err)
	}
	var records []json.RawMessage
	if err := json.Unmarshal(data, &records); err != nil || len(records) == 0 {
		return nil, false, errors.New("existing NVD data is invalid or empty")
	}
	result := make(map[string]json.RawMessage, len(records))
	for _, raw := range records {
		var item struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &item) != nil || !validCVEID(item.ID) {
			return nil, false, errors.New("existing NVD data contains an invalid CVE object")
		}
		result[item.ID] = append(json.RawMessage(nil), raw...)
	}
	return result, true, nil
}

func marshalNVDRecords(records map[string]json.RawMessage) ([]byte, error) {
	if len(records) == 0 {
		return nil, errors.New("refusing to write an empty NVD database")
	}
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var output bytes.Buffer
	output.WriteByte('[')
	for index, id := range ids {
		if index > 0 {
			output.WriteByte(',')
		}
		output.Write(records[id])
	}
	output.WriteString("]\n")
	return output.Bytes(), nil
}

func readUpdated(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	value, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return time.Time{}, errors.New("last-updated marker is invalid")
	}
	return value.UTC(), nil
}

func replaceNVDDirectory(directory string, data []byte, updated time.Time) (returnErr error) {
	parent := filepath.Dir(directory)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(parent, ".nvd-update-")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(stage); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove staged NVD update: %w", err))
		}
	}()
	if err := os.Chmod(stage, 0755); err != nil {
		return err
	}
	for name, content := range map[string][]byte{
		"nvd.json":      data,
		".last_updated": []byte(updated.UTC().Format(time.RFC3339) + "\n"),
	} {
		if err := atomicFile(filepath.Join(stage, name), content, 0644); err != nil {
			return err
		}
	}
	if err := syncDirectory(stage); err != nil {
		return err
	}
	old := directory + ".previous"
	if info, err := os.Lstat(old); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing to replace unsafe NVD rollback directory")
		}
		if err := os.RemoveAll(old); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info, err := os.Lstat(directory); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing to replace unsafe NVD data directory")
		}
		if err := os.Rename(directory, old); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(stage, directory); err != nil {
		_ = os.Rename(old, directory)
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return err
	}
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	return syncDirectory(parent)
}

func atomicFile(path string, data []byte, mode os.FileMode) (returnErr error) {
	file, err := os.CreateTemp(filepath.Dir(path), ".cve-update-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() {
		if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary CVE data file: %w", err))
		}
	}()
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}
