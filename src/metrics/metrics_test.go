package metrics

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func scrape(t *testing.T, registry *Registry) string {
	t.Helper()
	response := httptest.NewRecorder()
	registry.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("metrics handler status = %d", response.Code)
	}
	return response.Body.String()
}

func TestNewExportsInitialApplicationAndOwnerMetrics(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	registry := New(Options{Now: func() time.Time { return now }})
	registry.UpdateUptime()
	output := scrape(t, registry)
	for _, expected := range []string{
		`wordlist_app_info{build_date="unknown",commit="unknown",go_version=`,
		`wordlist_app_start_timestamp `,
		`wordlist_owner_tokens_active{kind="primary"} 0`,
		`wordlist_owner_tokens_active{kind="linked"} 0`,
		`wordlist_app_uptime_seconds 0`,
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("scrape output missing %q; got:\n%s", expected, output)
		}
	}
}

func TestDatabaseLabelsAreBounded(t *testing.T) {
	registry := New(Options{})
	registry.ObserveDBQuery("DROP TABLE users", "private_table_84729", time.Millisecond, errors.New("secret connection details"))
	output := scrape(t, registry)
	if !strings.Contains(output, `wordlist_db_queries_total{operation="other",table="other"} 1`) {
		t.Fatalf("unexpected database labels in scrape: %s", output)
	}
	if strings.Contains(output, "private_table_84729") || strings.Contains(output, "secret connection details") {
		t.Fatal("database details escaped into metrics")
	}
}

func TestHTTPMiddlewareUsesKnownRoutesAndOmitsSensitiveValues(t *testing.T) {
	registry := New(Options{})
	wrapped := registry.HTTPMiddleware(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		_, _ = writer.Write(body)
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/words/private-value?token=secret-query", strings.NewReader("sensitive-body"))
	wrapped.ServeHTTP(httptest.NewRecorder(), request)
	output := scrape(t, registry)
	if !strings.Contains(output, `wordlist_http_requests_total{method="POST",path="/api/v1/words/:id",status="200"} 1`) {
		t.Fatalf("known dynamic route not normalized: %s", output)
	}
	if !strings.Contains(output, `wordlist_http_request_size_bytes_count{method="POST",path="/api/v1/words/:id"} 1`) {
		t.Fatal("request body histogram was not recorded")
	}
	unknown := httptest.NewRequest(http.MethodGet, "/arbitrary/private-value?token=secret-query", nil)
	wrapped.ServeHTTP(httptest.NewRecorder(), unknown)
	output = scrape(t, registry)
	if !strings.Contains(output, `path="other"`) {
		t.Fatal("unknown path was not collapsed to other")
	}
	for _, sensitive := range []string{"private-value", "secret-query", "sensitive-body"} {
		if strings.Contains(output, sensitive) {
			t.Errorf("sensitive value %q escaped into metrics", sensitive)
		}
	}
}

func TestBoundedSubsystemLabels(t *testing.T) {
	registry := New(Options{})
	registry.RecordAuth("user@example.com", "success")
	registry.RecordSchedulerStart("task-from-user")
	registry.RecordSchedulerEnd("task-from-user", time.Second, errors.New("failure"))
	registry.RecordRateLimit("203.0.113.7", "limited")
	output := scrape(t, registry)
	for _, expected := range []string{
		`wordlist_auth_attempts_total{method="other",status="success"} 1`,
		`wordlist_scheduler_tasks_total{status="error",task="other"} 1`,
		`wordlist_ratelimit_blocked_total{limit="other"} 1`,
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("scrape output missing bounded sample %q; got:\n%s", expected, output)
		}
	}
	for _, sensitive := range []string{"user@example.com", "task-from-user", "203.0.113.7"} {
		if strings.Contains(output, sensitive) {
			t.Errorf("unbounded label %q escaped into metrics", sensitive)
		}
	}
}

func TestCacheMetricsUseBoundedNames(t *testing.T) {
	registry := New(Options{})
	registry.RecordCacheHit("geoip")
	registry.RecordCacheMiss("user-supplied-cache-name")
	registry.RecordCacheEviction("tokens")
	registry.SetCacheStats("geoip", 4, 8192)
	output := scrape(t, registry)
	for _, expected := range []string{
		`wordlist_cache_hits_total{cache="geoip"} 1`,
		`wordlist_cache_misses_total{cache="other"} 1`,
		`wordlist_cache_evictions_total{cache="tokens"} 1`,
		`wordlist_cache_size{cache="geoip"} 4`,
		`wordlist_cache_bytes{cache="geoip"} 8192`,
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("scrape output missing cache sample %q", expected)
		}
	}
	if strings.Contains(output, "user-supplied-cache-name") {
		t.Fatal("unbounded cache label escaped into metrics")
	}
}

func TestTorMetricsAreAlwaysInitialized(t *testing.T) {
	registry := New(Options{})
	output := scrape(t, registry)
	for _, expected := range []string{
		`wordlist_tor_enabled 0`,
		`wordlist_tor_running 0`,
		`wordlist_tor_circuit_established 0`,
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("scrape output missing initial Tor metric %q", expected)
		}
	}
	registry.SetTorStatus(true, true, true)
	registry.RecordTorRequest()
	output = scrape(t, registry)
	if !strings.Contains(output, `wordlist_tor_requests_total 1`) || !strings.Contains(output, `wordlist_tor_circuit_established 1`) {
		t.Fatal("Tor updates were not reflected in metrics")
	}
}
