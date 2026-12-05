package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/blocklist"
	"github.com/apimgr/wordList/src/config"
)

func testServerBlocklist(t *testing.T, source blocklist.Source, lines string) *blocklist.Manager {
	t.Helper()
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, source.ID+".txt"), []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, source.ID+".last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := blocklist.NewManager(directory, []blocklist.Source{{
		ID: source.ID, Type: source.Type, URL: "https://example.test/list", Enabled: true,
	}}, blocklist.Options{Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	SetBlocklistManager(manager)
	t.Cleanup(func() {
		SetBlocklistManager(nil)
		_ = manager.Close()
	})
	return manager
}

func TestBlocklistMiddlewareBlocksIPAndAllowlistBypasses(t *testing.T) {
	testServerBlocklist(t, blocklist.Source{ID: "ip_test", Type: blocklist.IPType}, "203.0.113.8\n")
	cfg := &config.ServerConfig{}
	cfg.Server.Security.Blocklists.Enabled = true
	cfg.Server.Security.Blocklists.LogBlocked = false
	cfg.Server.Security.BlockedIPs = []config.IPListEntry{{CIDR: "203.0.113.8"}}
	cfg.Server.Security.Allowlist = []config.IPListEntry{{CIDR: "203.0.113.8"}}
	called := false
	handler := allowlistMiddleware(cfg)(blocklistMiddleware(cfg)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		called = true
		writer.WriteHeader(http.StatusNoContent)
	})))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
	request.RemoteAddr = "203.0.113.8:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !called {
		t.Fatalf("allowlisted blocklist match denied: status=%d body=%s", response.Code, response.Body.String())
	}

	cfg.Server.Security.Allowlist = nil
	called = false
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
	request.RemoteAddr = "203.0.113.8:1234"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || called || !strings.Contains(response.Body.String(), `"ok": false`) {
		t.Fatalf("blocklisted API request response: status=%d called=%t body=%s", response.Code, called, response.Body.String())
	}
}

func TestBlocklistMiddlewareMatchesOnlySpecifiedDomainTargets(t *testing.T) {
	testServerBlocklist(t, blocklist.Source{ID: "domain_test", Type: blocklist.DomainType}, "blocked.example\n")
	cfg := &config.ServerConfig{}
	cfg.Server.Security.Blocklists.Enabled = true
	cfg.Server.Security.Blocklists.LogBlocked = false
	cfg.Server.Security.Blocklists.RejectMessage = "Custom deny"
	handler := blocklistMiddleware(cfg)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	tests := []struct {
		name    string
		request func() *http.Request
		want    int
	}{
		{name: "origin", request: func() *http.Request {
			req := httptest.NewRequest(http.MethodGet, "http://blocked.example/", nil)
			req.Header.Set("Origin", "https://blocked.example:8443/path")
			return req
		}, want: http.StatusForbidden},
		{name: "referer fallback", request: func() *http.Request {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Referer", "https://blocked.example/page")
			return req
		}, want: http.StatusForbidden},
		{name: "submitted email", request: func() *http.Request {
			req := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(url.Values{"email": {"visitor@blocked.example"}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return req
		}, want: http.StatusForbidden},
		{name: "submitted URL JSON", request: func() *http.Request {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/webhook", strings.NewReader(`{"target_url":"https://blocked.example/callback"}`))
			req.Header.Set("Content-Type", "application/json")
			return req
		}, want: http.StatusForbidden},
		{name: "own host ignored", request: func() *http.Request {
			return httptest.NewRequest(http.MethodGet, "http://blocked.example/", nil)
		}, want: http.StatusNoContent},
		{name: "unrelated query ignored", request: func() *http.Request {
			return httptest.NewRequest(http.MethodGet, "/search?q=blocked.example", nil)
		}, want: http.StatusNoContent},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, test.request())
			if response.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", response.Code, test.want, response.Body.String())
			}
			if test.want == http.StatusForbidden && !strings.Contains(response.Body.String(), "Custom deny") {
				t.Fatalf("configured rejection message missing: %s", response.Body.String())
			}
		})
	}
}

func TestBlocklistMiddlewareRestoresJSONBody(t *testing.T) {
	testServerBlocklist(t, blocklist.Source{ID: "domain_test", Type: blocklist.DomainType}, "blocked.example\n")
	cfg := &config.ServerConfig{}
	cfg.Server.Security.Blocklists.Enabled = true
	cfg.Server.Security.Blocklists.LogBlocked = false
	var got string
	handler := blocklistMiddleware(cfg)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Errorf("decode downstream body: %v", err)
		}
		got = body["url"]
		writer.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"url":"https://safe.example/"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || got != "https://safe.example/" {
		t.Fatalf("downstream body was not preserved: status=%d url=%q", response.Code, got)
	}
}
