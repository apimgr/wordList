package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestAccessLogSuppressesSuccessfulHealthChecks(t *testing.T) {
	paths := []string{
		"/server/healthz",
		"/api/v1/server/healthz",
		"/api/healthz",
		"/healthz",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			var output bytes.Buffer
			formatter := newAccessLogFormatter(&output)
			request := httptest.NewRequest(http.MethodGet, path+"?token=secret", nil)
			formatter.NewLogEntry(request).Write(http.StatusOK, 12, nil, time.Millisecond, nil)
			if output.Len() != 0 {
				t.Fatalf("successful health request was logged: %s", output.String())
			}
		})
	}
}

func TestAccessLogIncludesHealthFailuresAndOmitsQueryValues(t *testing.T) {
	for _, test := range []struct {
		name   string
		path   string
		status int
	}{
		{name: "health failure", path: "/api/v1/server/healthz?token=secret", status: http.StatusServiceUnavailable},
		{name: "ordinary request", path: "/api/v1/search/a?query=secret", status: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			formatter := newAccessLogFormatter(&output)
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			formatter.NewLogEntry(request).Write(test.status, 12, nil, time.Millisecond, nil)
			logged := output.String()
			if logged == "" {
				t.Fatal("request was not logged")
			}
			if strings.Contains(logged, "secret") || strings.Contains(logged, "token=") || strings.Contains(logged, "query=") {
				t.Fatalf("request query leaked into access log: %s", logged)
			}
		})
	}
}

func TestAccessLogDoesNotSuppressNonGETHealthRequests(t *testing.T) {
	var output bytes.Buffer
	formatter := newAccessLogFormatter(&output)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/healthz", nil)
	formatter.NewLogEntry(request).Write(http.StatusOK, 12, nil, time.Millisecond, nil)
	if output.Len() == 0 {
		t.Fatal("non-GET health route was suppressed")
	}
}

func TestAccessLogFilesContainOnlyPrintableASCII(t *testing.T) {
	var output bytes.Buffer
	formatter := newAccessLogFormatter(&output)
	request := httptest.NewRequest(http.MethodGet, "/café", nil)
	request.Header.Set("User-Agent", "café")
	formatter.NewLogEntry(request).Write(http.StatusOK, 1, nil, time.Millisecond, nil)
	logged := output.String()
	if strings.Count(logged, "\n") != 1 || !strings.HasSuffix(logged, "\n") {
		t.Fatalf("access log record does not end with one line separator: %q", logged)
	}
	for _, character := range strings.TrimSuffix(logged, "\n") {
		if character < 0x20 || character > 0x7e {
			t.Fatalf("access log contains non-ASCII/control character %U: %q", character, output.String())
		}
	}
}

func TestAccessLogFormats(t *testing.T) {
	for _, format := range []string{"apache", "nginx", "json", "custom"} {
		t.Run(format, func(t *testing.T) {
			var output bytes.Buffer
			cfg := &config.ServerConfig{}
			cfg.Server.Logs.Access.Format = format
			cfg.Server.Logs.Access.Custom = "{remote_ip} {method} {path} {query} {status} {bytes} {latency_ms} {user_agent} {referer} {fqdn} {protocol} {tls_version} {country} {asn}"
			formatter := newConfiguredAccessLogFormatter(&output, cfg)
			request := httptest.NewRequest(http.MethodGet, "http://example.test/lookup?token=hidden&api_key=privatekey&client-secret=privateclient&query=green", nil)
			request.RemoteAddr = "192.0.2.7:3333"
			request.Header.Set("User-Agent", "test-agent")
			request.Header.Set("Referer", "https://example.test/source?token=refsecret&api_key=refprivate")
			formatter.NewLogEntry(request).Write(http.StatusOK, 17, nil, 1250*time.Microsecond, nil)
			logged := output.String()
			if logged == "" || strings.Contains(logged, "hidden") || strings.Contains(logged, "privatekey") || strings.Contains(logged, "privateclient") || strings.Contains(logged, "refsecret") || strings.Contains(logged, "refprivate") {
				t.Fatalf("format %s produced invalid or unsafe access log %q", format, logged)
			}
			switch format {
			case "apache":
				if !strings.Contains(logged, `"GET /lookup HTTP/1.1" 200 17`) {
					t.Errorf("Apache format = %q", logged)
				}
			case "nginx":
				if !strings.Contains(logged, `"GET /lookup HTTP/1.1" 200 17`) {
					t.Errorf("Nginx format = %q", logged)
				}
			case "json":
				var entry map[string]any
				if err := json.Unmarshal([]byte(logged), &entry); err != nil {
					t.Fatalf("JSON format is invalid: %v", err)
				}
				if entry["ip"] != "192.0.2.7" || entry["path"] != "/lookup" || entry["status"] != float64(200) {
					t.Errorf("JSON fields = %#v", entry)
				}
			case "custom":
				for _, value := range []string{"192.0.2.7", "GET", "/lookup", "%5Bredacted%5D", "200", "17", "1.250", "test-agent", "example.test", "HTTP/1.1"} {
					if !strings.Contains(logged, value) {
						t.Errorf("custom format %q omitted %q", logged, value)
					}
				}
			}
		})
	}
}

func TestAccessLogCustomGeoIPVariables(t *testing.T) {
	entry := accessLogEntry{
		request: httptest.NewRequest(http.MethodGet, "/lookup", nil),
		country: "US",
		asn:     "15169",
		custom:  "{country} {asn}",
		started: time.Now(),
	}
	if got := entry.formatCustom(http.StatusOK, 0, 0); got != "US 15169" {
		t.Fatalf("custom GeoIP fields = %q, want %q", got, "US 15169")
	}
}
