package cve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNVDInitialAndIncrementalUpdate(t *testing.T) {
	base := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Query().Get("resultsPerPage") != "2000" {
			t.Errorf("resultsPerPage = %q", request.URL.Query().Get("resultsPerPage"))
		}
		if request.Header.Get("apiKey") != "test-key" {
			t.Errorf("NVD API key was not sent")
		}
		page := calls.Add(1)
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusOK)
		if page == 1 {
			_, _ = writer.Write([]byte(`{"totalResults":1,"resultsPerPage":2000,"startIndex":0,"vulnerabilities":[{"cve":{"id":"CVE-2020-1234","description":"old"}}]}`))
			return
		}
		if request.URL.Query().Get("lastModStartDate") != nvdDate(base) || request.URL.Query().Get("lastModEndDate") != nvdDate(base.Add(24*time.Hour)) {
			t.Errorf("incremental date range is incorrect: %s", request.URL.RawQuery)
		}
		_, _ = writer.Write([]byte(`{"totalResults":2,"resultsPerPage":2000,"startIndex":0,"vulnerabilities":[{"cve":{"id":"CVE-2020-1234","description":"updated"}},{"cve":{"id":"CVE-2026-5432","description":"new"}}]}`))
	}))
	defer server.Close()
	client := &NVDClient{endpoint: server.URL, apiKey: "test-key", client: server.Client(), now: func() time.Time { return base }}
	dir := t.TempDir()
	if err := client.Update(context.Background(), dir, nil); err != nil {
		t.Fatalf("initial update: %v", err)
	}
	client.now = func() time.Time { return base.Add(24 * time.Hour) }
	if err := client.Update(context.Background(), dir, nil); err != nil {
		t.Fatalf("incremental update: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records []map[string]any
	if err := json.Unmarshal(data, &records); err != nil || len(records) != 2 {
		t.Fatalf("stored CVE array is invalid: count=%d err=%v", len(records), err)
	}
	if strings.Contains(string(data), `"description":"old"`) || !strings.Contains(string(data), `"description":"updated"`) {
		t.Fatalf("incremental update did not replace the old record: %s", data)
	}
	if calls.Load() != 2 {
		t.Fatalf("request count = %d; want 2", calls.Load())
	}
}

func TestNVDRateLimitPreservesPriorData(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "nvd.json")
	oldData := []byte(`[{"id":"CVE-2020-1234","description":"safe"}]`)
	if err := os.WriteFile(path, oldData, 0600); err != nil {
		t.Fatal(err)
	}
	stamp := []byte("2026-11-01T00:00:00Z\n")
	if err := os.WriteFile(filepath.Join(directory, ".last_updated"), stamp, 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()
	client := &NVDClient{endpoint: server.URL, apiKey: "key", client: server.Client(), now: func() time.Time { return time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC) }}
	if err := client.Update(context.Background(), directory, nil); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("Update() error = %v; want ErrRateLimited", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(oldData) {
		t.Fatalf("NVD data changed after rate limiting: %q, %v", got, err)
	}
	got, err = os.ReadFile(filepath.Join(directory, ".last_updated"))
	if err != nil || string(got) != string(stamp) {
		t.Fatalf("update time changed after rate limiting: %q, %v", got, err)
	}
}

func TestFreshnessHealthStates(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, ".last_updated")
	now := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	if got := freshnessCheck("cve_nvd", path, now); got.Status != "error" {
		t.Fatalf("missing marker status = %q", got.Status)
	}
	if err := os.WriteFile(path, []byte(now.Add(-73*time.Hour).Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	if got := freshnessCheck("cve_nvd", path, now); got.Status != "degraded" {
		t.Fatalf("stale marker status = %q", got.Status)
	}
	if err := os.WriteFile(path, []byte(now.Add(-time.Hour).Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	if got := freshnessCheck("cve_nvd", path, now); got.Status != "ok" {
		t.Fatalf("fresh marker status = %q", got.Status)
	}
}
