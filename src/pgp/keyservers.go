package pgp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxKeyserverAttempts = 8
	maxRetryDelay        = 6 * time.Hour
)

// PublishRecord is durable per-host/per-fingerprint delivery state.
type PublishRecord struct {
	Host        string    `json:"host"`
	Fingerprint string    `json:"fingerprint"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt,omitempty"`
	PublishedAt time.Time `json:"published_at,omitempty"`
	FinalError  string    `json:"final_error,omitempty"`
}

// KeyserverState stores retry state in security/keyservers.state.
type KeyserverState struct {
	mu      sync.Mutex
	path    string
	records map[string]PublishRecord
}

// OpenKeyserverState loads state or creates an empty in-memory state.
func OpenKeyserverState(configDir string) (*KeyserverState, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, errors.New("configuration directory is required")
	}
	path, err := filepath.Abs(filepath.Join(configDir, "security", "keyservers.state"))
	if err != nil {
		return nil, fmt.Errorf("resolve keyserver state path: %w", err)
	}
	state := &KeyserverState{path: path, records: make(map[string]PublishRecord)}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read keyserver state: %w", err)
	}
	var records []PublishRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, fmt.Errorf("decode keyserver state: %w", err)
	}
	for _, record := range records {
		host, err := normalizeKeyserverHost(record.Host)
		if err != nil || !validFingerprint(record.Fingerprint) || record.Attempts < 0 || record.Attempts > maxKeyserverAttempts {
			return nil, errors.New("keyserver state contains an invalid record")
		}
		record.Host = host
		state.records[stateKey(host, record.Fingerprint)] = record
	}
	return state, nil
}

// Records returns a stable snapshot of durable publish state.
func (state *KeyserverState) Records() []PublishRecord {
	state.mu.Lock()
	defer state.mu.Unlock()
	result := make([]PublishRecord, 0, len(state.records))
	for _, record := range state.records {
		result = append(result, record)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Fingerprint == result[j].Fingerprint {
			return result[i].Host < result[j].Host
		}
		return result[i].Fingerprint < result[j].Fingerprint
	})
	return result
}

// Due returns retry records whose scheduled time has passed.
func (state *KeyserverState) Due(now time.Time) []PublishRecord {
	var due []PublishRecord
	for _, record := range state.Records() {
		if record.PublishedAt.IsZero() && record.FinalError != "retry limit reached" && record.Attempts > 0 && !record.NextAttempt.IsZero() && !record.NextAttempt.After(now) {
			due = append(due, record)
		}
	}
	return due
}

// AlreadyPublished reports whether this exact host has accepted this fingerprint.
func (state *KeyserverState) AlreadyPublished(host, fingerprint string) bool {
	host, err := normalizeKeyserverHost(host)
	if err != nil || !validFingerprint(fingerprint) {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return !state.records[stateKey(host, fingerprint)].PublishedAt.IsZero()
}

// RecordFailure advances retry state. Only transient failures receive a retry time.
func (state *KeyserverState) RecordFailure(host, fingerprint string, now time.Time, retryable bool, message string) (PublishRecord, error) {
	host, err := normalizeKeyserverHost(host)
	if err != nil || !validFingerprint(fingerprint) {
		return PublishRecord{}, errors.New("valid keyserver host and fingerprint are required")
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	key := stateKey(host, fingerprint)
	record := state.records[key]
	record.Host, record.Fingerprint = host, fingerprint
	if record.Attempts < maxKeyserverAttempts {
		record.Attempts++
	}
	record.FinalError = safeMessage(message)
	record.NextAttempt = time.Time{}
	if retryable && record.Attempts < maxKeyserverAttempts {
		delay := time.Minute << (record.Attempts - 1)
		if delay > maxRetryDelay {
			delay = maxRetryDelay
		}
		record.NextAttempt = now.Add(delay)
	} else if retryable {
		record.FinalError = "retry limit reached"
	}
	state.records[key] = record
	if err := state.saveLocked(); err != nil {
		return PublishRecord{}, err
	}
	return record, nil
}

// RecordPublished marks the host complete for this fingerprint.
func (state *KeyserverState) RecordPublished(host, fingerprint string, now time.Time) error {
	host, err := normalizeKeyserverHost(host)
	if err != nil || !validFingerprint(fingerprint) {
		return errors.New("valid keyserver host and fingerprint are required")
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	key := stateKey(host, fingerprint)
	record := state.records[key]
	record.Host, record.Fingerprint = host, fingerprint
	record.PublishedAt = now.UTC()
	record.NextAttempt = time.Time{}
	record.FinalError = ""
	state.records[key] = record
	return state.saveLocked()
}

// Publish submits one armored public key using the VKS or HKP protocol.
// It returns retryable=true only for network failures, HTTP 429, and 5xx.
func Publish(client *http.Client, host, fingerprint string, publicKey []byte) (retryable bool, err error) {
	host, err = normalizeKeyserverHost(host)
	if err != nil || !validFingerprint(fingerprint) || !validArmored(publicKey, "PUBLIC") {
		return false, errors.New("valid keyserver host, fingerprint, and armored public key are required")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	var endpoint, contentType, body string
	if host == "keys.openpgp.org" {
		encoded, _ := json.Marshal(struct {
			KeyText string `json:"keytext"`
		}{string(publicKey)})
		endpoint, contentType, body = "https://keys.openpgp.org/vks/v1/upload", "application/json", string(encoded)
	} else {
		endpoint = "https://" + host + "/pks/add"
		body = "keytext=" + url.QueryEscape(string(publicKey))
		contentType = "application/x-www-form-urlencoded"
	}
	request, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("create keyserver request: %w", err)
	}
	request.Header.Set("Content-Type", contentType)
	response, err := client.Do(request)
	if err != nil {
		return true, errors.New("keyserver request failed")
	}
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close keyserver response: %w", closeErr))
		}
	}()
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if readErr != nil {
		return true, errors.New("keyserver response could not be read")
	}
	if response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 {
		return true, fmt.Errorf("keyserver returned HTTP %d", response.StatusCode)
	}
	if response.StatusCode >= 400 {
		return false, fmt.Errorf("keyserver rejected submission with HTTP %d", response.StatusCode)
	}
	if response.StatusCode != http.StatusOK {
		return false, fmt.Errorf("keyserver returned unexpected HTTP %d", response.StatusCode)
	}
	if host == "keys.openpgp.org" {
		var result struct {
			Fingerprint string `json:"key_fpr"`
			Status      string `json:"status"`
		}
		if json.Unmarshal(responseBody, &result) != nil || strings.ToUpper(result.Fingerprint) != fingerprint || strings.TrimSpace(result.Status) == "" {
			return false, errors.New("keyserver returned an invalid VKS response")
		}
	}
	return false, nil
}

func (state *KeyserverState) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(state.path), 0700); err != nil {
		return fmt.Errorf("create keyserver state directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(state.path), 0700); err != nil {
		return fmt.Errorf("secure keyserver state directory: %w", err)
	}
	records := make([]PublishRecord, 0, len(state.records))
	for _, record := range state.records {
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		return stateKey(records[i].Host, records[i].Fingerprint) < stateKey(records[j].Host, records[j].Fingerprint)
	})
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return fmt.Errorf("encode keyserver state: %w", err)
	}
	return atomicWrite(state.path, append(data, '\n'), 0600)
}

func normalizeKeyserverHost(host string) (string, error) {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" || strings.ContainsAny(host, "/:@?#\\\r\n") || net.ParseIP(host) != nil || len(host) > 253 {
		return "", errors.New("keyserver must be a DNS host name")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("keyserver must be a DNS host name")
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", errors.New("keyserver must be a DNS host name")
			}
		}
	}
	return host, nil
}

func stateKey(host, fingerprint string) string { return host + "\x00" + fingerprint }

func safeMessage(message string) string {
	message = strings.Join(strings.Fields(message), " ")
	if len(message) > 200 {
		message = message[:200]
	}
	return message
}
