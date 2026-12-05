package server

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
)

func TestSecurityHeadersIncludeRequiredDefaults(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://wordlist.example.test/", nil)
	response := httptest.NewRecorder()
	securityHeaders(&config.ServerConfig{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(response, request)
	for name, want := range map[string]string{
		"X-Content-Type-Options":            "nosniff",
		"X-Frame-Options":                   "SAMEORIGIN",
		"X-XSS-Protection":                  "1; mode=block",
		"Referrer-Policy":                   "strict-origin-when-cross-origin",
		"X-Permitted-Cross-Domain-Policies": "none",
		"Origin-Agent-Cluster":              "?1",
		"Cross-Origin-Opener-Policy":        "unsafe-none",
		"Cross-Origin-Embedder-Policy":      "unsafe-none",
		"Cross-Origin-Resource-Policy":      "cross-origin",
	} {
		if got := response.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	policy := response.Header().Get("Permissions-Policy")
	for _, value := range []string{"camera=()", "geolocation=()", "fullscreen=(self)", "storage-access=(self)"} {
		if !strings.Contains(policy, value) {
			t.Errorf("Permissions-Policy %q lacks %q", policy, value)
		}
	}
	for _, forbidden := range []string{"attribution-reporting", "browsing-topics", "interest-cohort"} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("Permissions-Policy emitted forbidden proposal %q", forbidden)
		}
	}
	if id := response.Header().Get("X-Request-ID"); len(id) != 36 || strings.Count(id, "-") != 4 {
		t.Errorf("X-Request-ID = %q, want UUID", id)
	}
	if got := response.Header().Get("Reporting-Endpoints"); !strings.Contains(got, "/api/v1/server/reports/default") || !strings.Contains(got, "/api/v1/server/reports/nel") {
		t.Errorf("Reporting-Endpoints = %q", got)
	}
	if got := response.Header().Get("Report-To"); !strings.Contains(got, `"group":"default"`) || !strings.Contains(got, `"group":"nel"`) {
		t.Errorf("Report-To = %q", got)
	}
	if got := response.Header().Get("NEL"); !strings.Contains(got, `"failure_fraction":1`) {
		t.Errorf("NEL = %q", got)
	}
	policy = response.Header().Get("Content-Security-Policy")
	for _, value := range []string{"default-src 'self'", "script-src 'self'", "object-src 'none'", "report-to default", "report-uri /api/v1/server/reports/csp"} {
		if !strings.Contains(policy, value) {
			t.Errorf("CSP %q lacks %q", policy, value)
		}
	}
	if strings.Contains(policy, "upgrade-insecure-requests") {
		t.Errorf("plain HTTP response has upgrade-insecure-requests: %q", policy)
	}
}

func TestSecurityHeadersHonorCSPAndHSTSConfiguration(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.SSL.Enabled = true
	cfg.Web.HSTS = config.HSTSConfig{Enabled: true, MaxAgeSeconds: 40000000, IncludeSubdomains: true, Preload: true}
	cfg.Web.CSP = config.CSPConfig{
		Enabled: true, Mode: "report-only", ReportsEnabled: false,
		ScriptSrcExtra: "https://ignored.example.test", ScriptSrcOverride: "'self' https://allowed.example.test",
		ConnectSrcExtra: "https://api.example.test",
	}
	request := httptest.NewRequest(http.MethodGet, "https://wordlist.example.test/", nil)
	request.TLS = &tls.ConnectionState{}
	response := httptest.NewRecorder()
	securityHeaders(cfg)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(response, request)
	if got, want := response.Header().Get("Strict-Transport-Security"), "max-age=40000000; includeSubDomains; preload"; got != want {
		t.Errorf("HSTS = %q, want %q", got, want)
	}
	policy := response.Header().Get("Content-Security-Policy-Report-Only")
	if !strings.Contains(policy, "script-src 'self' https://allowed.example.test") || strings.Contains(policy, "ignored.example.test") {
		t.Errorf("CSP override was not applied: %q", policy)
	}
	if !strings.Contains(policy, "connect-src 'self' https://wordlist.example.test https://api.example.test") {
		t.Errorf("connect-src extras/domains missing: %q", policy)
	}
	if strings.Contains(policy, "report-to") || strings.Contains(policy, "report-uri") {
		t.Errorf("CSP reporting directives present while disabled: %q", policy)
	}
	if response.Header().Get("Content-Security-Policy") != "" {
		t.Errorf("enforcing CSP emitted alongside report-only policy")
	}
	if !strings.Contains(policy, "upgrade-insecure-requests") {
		t.Errorf("HTTPS response omitted upgrade-insecure-requests: %q", policy)
	}
}

func TestSecurityHeadersOmitUpgradeForOverlayRequests(t *testing.T) {
	cfg := &config.ServerConfig{Web: config.WebConfig{CSP: config.CSPConfig{Enabled: true, Mode: "enforce"}}}
	for _, host := range []string{"service.i2p", "service.onion"} {
		request := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
		request.TLS = &tls.ConnectionState{}
		response := httptest.NewRecorder()
		securityHeaders(cfg)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(response, request)
		if strings.Contains(response.Header().Get("Content-Security-Policy"), "upgrade-insecure-requests") {
			t.Errorf("overlay host %q received upgrade directive", host)
		}
	}
}

func TestSecurityHeadersEchoRequestIDInJSONErrorEnvelope(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://wordlist.example.test/api/v1/missing", nil)
	response := httptest.NewRecorder()
	securityHeaders(&config.ServerConfig{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"NOT_FOUND"}}`))
	})).ServeHTTP(response, request)
	var envelope map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error envelope: %v", err)
	}
	id, ok := envelope["request_id"].(string)
	if !ok || id == "" || id != response.Header().Get("X-Request-ID") {
		t.Fatalf("error request_id = %v, response header = %q", envelope["request_id"], response.Header().Get("X-Request-ID"))
	}
}
