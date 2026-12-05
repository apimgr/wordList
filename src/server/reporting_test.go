package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/go-chi/chi/v5"
)

func TestBrowserReportEndpointValidatesAndAcceptsReports(t *testing.T) {
	handler := testServer(t)
	tests := []struct {
		name        string
		method      string
		path        string
		contentType string
		body        string
		wantStatus  int
	}{
		{name: "legacy CSP report", path: "/api/v1/server/reports/csp", contentType: "application/csp-report", body: `{"csp-report":{"blocked-uri":"https://example.test"}}`, wantStatus: http.StatusNoContent},
		{name: "modern CSP report", path: "/api/v1/server/reports/csp", contentType: "application/reports+json", body: `[{"type":"csp-violation","body":{"blockedURL":"https://example.test"}}]`, wantStatus: http.StatusNoContent},
		{name: "modern NEL report batch", path: "/api/v1/server/reports/nel", contentType: "application/reports+json", body: `[{"type":"network-error"}]`, wantStatus: http.StatusNoContent},
		{name: "deprecation report", path: "/api/v1/server/reports/deprecation", contentType: "application/reports+json", body: `[{"type":"deprecation"}]`, wantStatus: http.StatusNoContent},
		{name: "intervention report", path: "/api/v1/server/reports/intervention", contentType: "application/reports+json", body: `[{"type":"intervention"}]`, wantStatus: http.StatusNoContent},
		{name: "crash report", path: "/api/v1/server/reports/crash", contentType: "application/reports+json", body: `[{"type":"crash"}]`, wantStatus: http.StatusNoContent},
		{name: "error report", path: "/api/v1/server/reports/error", contentType: "application/json", body: `{"message":"failure"}`, wantStatus: http.StatusNoContent},
		{name: "unknown report type", path: "/api/v1/server/reports/unknown", contentType: "application/reports+json", body: `[{"type":"network-error"}]`, wantStatus: http.StatusNotFound},
		{name: "method not allowed", method: http.MethodGet, path: "/api/v1/server/reports/csp", wantStatus: http.StatusMethodNotAllowed},
		{name: "unsupported content type", path: "/api/v1/server/reports/csp", contentType: "application/json", body: `{}`, wantStatus: http.StatusUnsupportedMediaType},
		{name: "malformed report", path: "/api/v1/server/reports/csp", contentType: "application/csp-report", body: `{`, wantStatus: http.StatusNoContent},
		{name: "oversized report", path: "/api/v1/server/reports/csp", contentType: "application/csp-report", body: `{}` + strings.Repeat(" ", maxBrowserReportBytes), wantStatus: http.StatusNoContent},
		{name: "empty modern batch", path: "/api/v1/server/reports/default", contentType: "application/reports+json", body: `[]`, wantStatus: http.StatusNoContent},
		{name: "wrong media type for route", path: "/api/v1/server/reports/error", contentType: "application/reports+json", body: `[]`, wantStatus: http.StatusUnsupportedMediaType},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			method := test.method
			if method == "" {
				method = http.MethodPost
			}
			request := httptest.NewRequest(method, test.path, strings.NewReader(test.body))
			request.RemoteAddr = "192.0.2." + strconv.Itoa(index+1) + ":1234"
			request.Header.Set("Content-Type", test.contentType)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body = %q", response.Code, test.wantStatus, response.Body.String())
			}
			if (test.wantStatus == http.StatusNoContent || test.wantStatus == http.StatusTooManyRequests) && response.Body.Len() != 0 {
				t.Fatalf("report response body = %q, want empty", response.Body.String())
			}
			if test.wantStatus == http.StatusUnsupportedMediaType || test.wantStatus == http.StatusNotFound || test.wantStatus == http.StatusMethodNotAllowed {
				var envelope struct {
					OK      bool   `json:"ok"`
					Error   string `json:"error"`
					Message string `json:"message"`
				}
				if json.Unmarshal(response.Body.Bytes(), &envelope) != nil || envelope.OK || envelope.Error == "" || envelope.Message == "" {
					t.Fatalf("unsupported media response = %q, want canonical error envelope", response.Body.String())
				}
			}
		})
	}
}

func TestCSPReportSamplingBoundaries(t *testing.T) {
	if sampleCSPReport(0) {
		t.Fatal("zero sample rate accepted a CSP report")
	}
	if !sampleCSPReport(1) {
		t.Fatal("full sample rate rejected a CSP report")
	}
}

func TestCSPReportSampleRateZeroDiscardsValidReports(t *testing.T) {
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatalf("open audit logger: %v", err)
	}
	SetAuditLogger(logger)
	SetAuditCategories(true, true, true, true)
	t.Cleanup(func() {
		SetAuditLogger(nil)
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})
	cfg := &config.ServerConfig{Web: config.WebConfig{CSP: config.CSPConfig{Enabled: true, ReportsSampleRate: 0}}}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/csp", strings.NewReader(`{"csp-report":{"blocked-uri":"https://example.test/private"}}`))
	request.Header.Set("Content-Type", "application/csp-report")
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("name", "csp")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	browserReportHandler(cfg, nil).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("sampled-out report response = %d %q", response.Code, response.Body.String())
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if len(data) != 0 {
		t.Fatalf("zero sample rate wrote an audit event: %s", data)
	}
}

func TestBrowserReportEndpointRateLimitsPerIPAcrossRoutes(t *testing.T) {
	handler := testServer(t)
	for index := 0; index < 11; index++ {
		path := "/api/v1/server/reports/default"
		if index%2 == 1 {
			path = "/api/v1/server/reports/nel"
		}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("[]"))
		req.RemoteAddr = "198.51.100.77:1234"
		req.Header.Set("Content-Type", "application/reports+json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if requestNumber := response.Code; index < 10 && requestNumber != http.StatusNoContent {
			t.Fatalf("request %d status = %d, want 204", index+1, requestNumber)
		} else if index == 10 {
			if requestNumber != http.StatusTooManyRequests || response.Body.Len() != 0 || response.Header().Get("Retry-After") == "" {
				t.Fatalf("limited response = status %d, headers %#v, body %q", requestNumber, response.Header(), response.Body.String())
			}
		}
	}
}

func TestBrowserReportMinuteLimitCountsBothWindows(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Web.Reports = config.BrowserReportsConfig{RateLimitPerMinute: 1, RateLimitPerIPBurst: 10}
	cfg.Secrets.EncryptionKey = []byte("test-report-rate-limit-key")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", nil)
	request.RemoteAddr = "203.0.113.91:1234"
	if allowed, _, err := allowBrowserReport(request, cfg, nil); err != nil || !allowed {
		t.Fatalf("first report = allowed %t, error %v; want allowed", allowed, err)
	}
	if allowed, retryAfter, err := allowBrowserReport(request, cfg, nil); err != nil || allowed || retryAfter < 1 {
		t.Fatalf("second report = allowed %t, retry %d, error %v; want minute-limited", allowed, retryAfter, err)
	}
	key := browserReportIPKey(cfg, "203.0.113.91")
	reportRateMu.Lock()
	minute := reportRateWindows["reports_minute:"+key].count
	burst := reportRateWindows["reports_burst:"+key].count
	reportRateMu.Unlock()
	if minute != 2 || burst != 2 {
		t.Fatalf("rate counters after limited attempt = minute %d, burst %d; want 2 each", minute, burst)
	}
}

func TestCSPReportFieldsAndURLSanitization(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		mediaType  string
		wantURI    string
		wantDirect string
	}{
		{name: "legacy payload", body: `{"csp-report":{"blocked-uri":"https://cdn.example.test/app.js?token=secret","violated-directive":"script-src"}}`, mediaType: "application/csp-report", wantURI: "https://cdn.example.test", wantDirect: "script-src"},
		{name: "modern payload", body: `[{"body":{"blockedURL":"https://cdn.example.test/app.js","effectiveDirective":"script-src"}}]`, mediaType: "application/reports+json", wantURI: "https://cdn.example.test", wantDirect: "script-src"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			blockedURI, directive := cspReportFields([]byte(test.body), test.mediaType)
			if got := safeReportedURI(blockedURI); got != test.wantURI {
				t.Errorf("safeReportedURI() = %q, want %q", got, test.wantURI)
			}
			if got := sanitizeSecurityLogValue(directive, 120); got != test.wantDirect {
				t.Errorf("directive = %q, want %q", got, test.wantDirect)
			}
		})
	}
}

func TestSafeReportedURIUsesOriginOrFixedCategory(t *testing.T) {
	tests := map[string]string{
		"https://EXAMPLE.test:443/path?q=private#fragment": "https://example.test",
		"http://example.test:8080/path":                    "http://example.test:8080",
		"data:text/html,secret":                            "data:",
		"blob:https://example.test/private":                "blob:",
		"inline":                                           "inline",
		"eval":                                             "eval",
		"javascript:alert(1)":                              "other",
		"not a URL":                                        "other",
	}
	for input, want := range tests {
		if got := safeReportedURI(input); got != want {
			t.Errorf("safeReportedURI(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestBrowserReportsWriteSanitizedAuditEvents(t *testing.T) {
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatalf("open audit logger: %v", err)
	}
	SetAuditLogger(logger)
	SetAuditCategories(true, true, true, true)
	SetSecurityLogConfig(config.LogFileConfig{Filename: filepath.Join(directory, "security.log"), Format: "json"})
	t.Cleanup(func() {
		SetAuditLogger(nil)
		SetSecurityLogConfig(config.LogFileConfig{})
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})

	handler := testServer(t)
	requests := []struct {
		path, mediaType, body, remoteAddr string
	}{
		{"/api/v1/server/reports/csp", "application/csp-report", `{"csp-report":{"blocked-uri":"https://cdn.example.test/private.js?token=secret","violated-directive":"script-src"}}`, "203.0.113.10:1234"},
		{"/api/v1/server/reports/nel", "application/reports+json", `[{"type":"network-error"}]`, "203.0.113.11:1234"},
	}
	for _, item := range requests {
		request := httptest.NewRequest(http.MethodPost, item.path, strings.NewReader(item.body))
		request.RemoteAddr = item.remoteAddr
		request.Header.Set("Content-Type", item.mediaType)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
			t.Fatalf("report %s response = %d %q", item.path, response.Code, response.Body.String())
		}
	}

	file, err := os.Open(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Errorf("close audit log: %v", err)
		}
	}()
	var events []audit.Entry
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var event audit.Entry
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatalf("decode audit event: %v", err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("audit event count = %d, want 2", len(events))
	}
	if events[0].Event != "security.csp_violation" || events[0].Source != "api" || events[0].Actor.IP != "203.0.113.10" || events[0].Details["blocked-uri"] != "https://cdn.example.test" || events[0].Details["violated-directive"] != "script-src" {
		t.Fatalf("CSP audit event = %#v", events[0])
	}
	if events[1].Event != "security.browser_report" || events[1].Source != "api" || events[1].Actor.IP != "203.0.113.11" || events[1].Details["route"] != "nel" || events[1].Details["media_type"] != "application/reports+json" || events[1].Details["count"] != float64(1) {
		t.Fatalf("browser report audit event = %#v", events[1])
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if strings.Contains(string(data), "/private.js") || strings.Contains(string(data), "token=secret") {
		t.Fatal("audit log contains a report path or query string")
	}
}
