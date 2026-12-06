package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/health"
	"github.com/apimgr/wordList/src/words"
)

type unavailableCounterCache struct{}

func (unavailableCounterCache) Increment(context.Context, string, int64, int64) (database.RateLimitCounter, error) {
	return database.RateLimitCounter{}, errors.New("unavailable")
}

func (unavailableCounterCache) Read(context.Context, string) (database.RateLimitCounter, bool, error) {
	return database.RateLimitCounter{}, false, errors.New("unavailable")
}

func (unavailableCounterCache) Ping(context.Context) error { return errors.New("unavailable") }

func (unavailableCounterCache) Close() error { return nil }

func TestHealthReportsRateLimitCacheFallback(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.AttachRateLimitCounterCache(unavailableCounterCache{}); err != nil {
		t.Fatal(err)
	}
	RefreshCoreHealthChecks(context.Background(), store)
	response := buildHealthResponse(context.Background(), &config.ServerConfig{Server: config.ServerSectionConfig{Mode: "production"}}, "test", store)
	if !response.Features.Cache.Fallback {
		t.Fatal("health response did not report rate-limit cache fallback")
	}
	if response.Checks.Cache != "ok" {
		t.Fatalf("cache health check = %q, want ok while fallback is active", response.Checks.Cache)
	}
}

func TestHealthReportsDatabaseMirrorDegradedState(t *testing.T) {
	checks := checksInfo{Database: "degraded", Cache: "ok", Disk: "ok", Scheduler: "ok"}
	features := featureInfo{Database: cacheFeatureInfo{Fallback: true}}
	if status := overallHealthStatus(checks, features, &config.ServerConfig{}, false); status != "degraded" {
		t.Fatalf("overall status=%q, want degraded", status)
	}
	response := healthResponse{Status: "degraded", Checks: checks, Features: features}
	writer := httptest.NewRecorder()
	writeHealthResponse(writer, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil), response)
	var body struct {
		Status string `json:"status"`
		Checks struct {
			Database string `json:"database"`
		} `json:"checks"`
		Features struct {
			Database struct {
				Fallback bool `json:"fallback"`
			} `json:"database"`
		} `json:"features"`
	}
	if err := json.Unmarshal(writer.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "degraded" || body.Checks.Database != "degraded" || !body.Features.Database.Fallback {
		t.Fatalf("health mirror response=%#v", body)
	}
}

func TestHealthReportsLegacyDNSCredentialMigrationFailure(t *testing.T) {
	setCoreHealthSnapshotForTest(t, checksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"})
	cfg := &config.ServerConfig{Secrets: config.SecretsConfig{DNSCredentialMigrationDegraded: true}}
	response := buildHealthResponse(context.Background(), cfg, "test", nil)
	if response.Status != "degraded" {
		t.Fatalf("health status = %q, want degraded", response.Status)
	}
	for _, check := range response.Checks.Extras {
		if check.Key == "configuration" && check.Status == "degraded" {
			return
		}
	}
	t.Fatal("health response omitted the degraded configuration check")
}

func TestHealthReportsUnreadableSecrets(t *testing.T) {
	setCoreHealthSnapshotForTest(t, checksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"})
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Mode: "production"}, Secrets: config.SecretsConfig{SecretsUnreadable: true}}
	response := buildHealthResponse(context.Background(), cfg, "test", nil)
	if response.Status != "degraded" {
		t.Fatalf("health status = %q, want degraded", response.Status)
	}
	if !reflect.DeepEqual(response.DegradedReasons, []string{"secrets_unreadable"}) {
		t.Fatalf("degraded reasons=%v, want secrets_unreadable", response.DegradedReasons)
	}
	for _, check := range response.Checks.Extras {
		if check.Key == "secrets" && check.Status == "degraded" {
			return
		}
	}
	t.Fatal("health response omitted generic secrets check")
}

func TestHealthReportsInvalidOperatorToken(t *testing.T) {
	setCoreHealthSnapshotForTest(t, checksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"})
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Mode: "production"}, Secrets: config.SecretsConfig{OperatorTokenInvalid: true}}
	response := buildHealthResponse(context.Background(), cfg, "test", nil)
	if response.Status != "degraded" {
		t.Fatalf("health status = %q, want degraded", response.Status)
	}
	if !reflect.DeepEqual(response.DegradedReasons, []string{"server_token_invalid"}) {
		t.Fatalf("degraded reasons=%v, want server_token_invalid", response.DegradedReasons)
	}
}

func TestHealthResponseUsesSharedRefreshSnapshot(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	setCoreHealthSnapshotForTest(t, checksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"})
	collector, err := health.NewStatsCollector(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	collector.RecordRequest(time.Now().UTC())

	healthStatsMu.Lock()
	previousStats := healthStats
	healthStats = collector
	healthStatsMu.Unlock()
	healthSnapshotMu.RLock()
	previousSnapshot := healthSnapshot
	healthSnapshotMu.RUnlock()
	t.Cleanup(func() {
		healthStatsMu.Lock()
		healthStats = previousStats
		healthStatsMu.Unlock()
		healthSnapshotMu.Lock()
		healthSnapshot = previousSnapshot
		healthSnapshotMu.Unlock()
	})

	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Mode: "production"}}
	_ = healthHandler(cfg, "test", nil)
	first := healthResponseForRequest(context.Background(), cfg, "test", nil)
	if first.Features.GeoIP != "active" {
		t.Fatalf("features.geoip = %q, want literal active", first.Features.GeoIP)
	}
	collector.RecordRequest(time.Now().UTC())
	second := healthResponseForRequest(context.Background(), cfg, "test", nil)
	if second.Timestamp != first.Timestamp || second.Uptime != first.Uptime || second.Stats.RequestsTotal != first.Stats.RequestsTotal || second.Stats.Requests24h != first.Stats.Requests24h {
		t.Fatalf("health fields changed before refresh: first=%+v second=%+v", first, second)
	}
	if second.Stats.ActiveConns != first.Stats.ActiveConns {
		t.Fatalf("inactive request changed active connection count: first=%d second=%d", first.Stats.ActiveConns, second.Stats.ActiveConns)
	}
	RefreshHealthChecks(context.Background())
	refreshed := healthResponseForRequest(context.Background(), cfg, "test", nil)
	if refreshed.Stats.RequestsTotal != first.Stats.RequestsTotal+1 {
		t.Fatalf("refreshed request total = %d, want %d", refreshed.Stats.RequestsTotal, first.Stats.RequestsTotal+1)
	}

	apiResponse := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	writeHealthResponse(apiResponse, apiRequest, refreshed)
	var decoded map[string]any
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	stats, ok := decoded["stats"].(map[string]any)
	if !ok || decoded["timestamp"] != refreshed.Timestamp.Format(time.RFC3339) || int64(stats["requests_total"].(float64)) != refreshed.Stats.RequestsTotal {
		t.Fatalf("API health response did not use the shared snapshot: decoded=%+v refreshed=%+v", decoded, refreshed)
	}
	frontendResponse := httptest.NewRecorder()
	frontendRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	frontendRequest.Header.Set("Accept", "application/json")
	healthPage(cfg, "test", nil).ServeHTTP(frontendResponse, frontendRequest)
	var frontend map[string]any
	if err := json.Unmarshal(frontendResponse.Body.Bytes(), &frontend); err != nil {
		t.Fatal(err)
	}
	frontendStats, ok := frontend["stats"].(map[string]any)
	if !ok {
		t.Fatalf("frontend health response omitted statistics: %v", frontend)
	}
	frontendStats["active_connections"] = float64(0)
	stats["active_connections"] = float64(0)
	if !reflect.DeepEqual(frontend, decoded) {
		t.Fatalf("frontend and API health snapshots differ: frontend=%+v api=%+v", frontend, decoded)
	}
}

func TestHealthHTMLListsDegradedCredentialReasons(t *testing.T) {
	response := healthResponse{
		Status:          "degraded",
		DegradedReasons: []string{"server_token_invalid", "secrets_unreadable"},
	}
	markup := string(renderHealthMarkup(response, "en", httptest.NewRequest(http.MethodGet, "/server/healthz", nil)))
	statusEnd := strings.Index(markup, "</div>")
	for _, label := range []string{"The server token is invalid", "The secrets file cannot be read"} {
		position := strings.Index(markup, label)
		if position < 0 || position > statusEnd {
			t.Errorf("degraded health status does not list %q under the status: %s", label, markup)
		}
	}
}

func TestHealthDegradedReasonsAppearInJSONAndText(t *testing.T) {
	response := healthResponse{Status: "degraded", DegradedReasons: []string{"server_token_invalid", "secrets_unreadable"}}
	jsonResponse := httptest.NewRecorder()
	writeHealthResponse(jsonResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil), response)
	var body struct {
		DegradedReasons []string `json:"degraded_reasons"`
	}
	if err := json.Unmarshal(jsonResponse.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode health JSON: %v", err)
	}
	if !reflect.DeepEqual(body.DegradedReasons, response.DegradedReasons) {
		t.Fatalf("JSON omitted degraded reasons: %s", jsonResponse.Body.String())
	}
	apiText := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz.txt", nil)
	writeHealthResponse(apiText, apiRequest, response)
	if !strings.Contains(apiText.Body.String(), "status: degraded\ndegraded_reasons: server_token_invalid, secrets_unreadable\n") {
		t.Fatalf("API text omitted or misplaced degraded reasons: %s", apiText.Body.String())
	}
	frontendText := httptest.NewRecorder()
	frontendRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	frontendRequest.Header.Set("Accept", "text/plain")
	writeHealthResponse(frontendText, frontendRequest, response)
	for _, label := range []string{"The server token is invalid", "The secrets file cannot be read"} {
		if !strings.Contains(frontendText.Body.String(), label) {
			t.Errorf("frontend text omitted %q: %s", label, frontendText.Body.String())
		}
	}
}
