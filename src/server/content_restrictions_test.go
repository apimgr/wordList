package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/words"
)

func TestRequestContentRestrictionsApplyAcrossWordRoutes(t *testing.T) {
	handler := testServer(t)
	allowed := "abdomen"
	allowedCode, ok := words.DiceCodeByWord(allowed)
	if !ok {
		t.Fatalf("test word %q has no dice code", allowed)
	}
	denied := make(map[string]struct{}, words.Count()-1)
	for _, word := range words.All() {
		if word == allowed {
			continue
		}
		code, ok := words.DiceCodeByWord(word)
		if !ok {
			t.Fatalf("test word %q has no dice code", word)
		}
		denied["word:"+code] = struct{}{}
	}
	if _, restricted := denied["word:"+allowedCode]; restricted {
		t.Fatalf("test fixture unexpectedly denies allowed word %q (%s)", allowed, allowedCode)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request = request.WithContext(context.WithValue(request.Context(), contentRestrictionContextKey{}, denied))
	visible := requestWordPool(request)
	if len(visible) != 1 || visible[0] != allowed {
		t.Fatalf("requestWordPool() = %v, want [%s]", visible, allowed)
	}
	tests := []struct {
		name  string
		path  string
		check func(*testing.T, *httptest.ResponseRecorder)
	}{
		{name: "word page", path: "/api/v1/words?per_page=1000", check: func(t *testing.T, response *httptest.ResponseRecorder) {
			var body struct {
				Data struct {
					Words []string `json:"words"`
					Total int      `json:"total"`
				} `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusOK {
				t.Fatalf("word response status/body = %d %s (%v)", response.Code, response.Body.String(), err)
			}
			if body.Data.Total != 1 || len(body.Data.Words) != 1 || body.Data.Words[0] != allowed {
				t.Fatalf("visible words = %#v, total=%d body=%s", body.Data.Words, body.Data.Total, response.Body.String())
			}
		}},
		{name: "restricted dice", path: "/api/v1/dice/11111", check: func(t *testing.T, response *httptest.ResponseRecorder) {
			if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "abacus") {
				t.Fatalf("restricted dice response = %d %s", response.Code, response.Body.String())
			}
		}},
		{name: "random", path: "/api/v1/random/3", check: func(t *testing.T, response *httptest.ResponseRecorder) {
			var body struct {
				Data struct {
					Words []string `json:"words"`
				} `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusOK {
				t.Fatalf("random response status/body = %d %s (%v)", response.Code, response.Body.String(), err)
			}
			if len(body.Data.Words) != 3 {
				t.Fatalf("random result = %#v", body.Data.Words)
			}
			for _, word := range body.Data.Words {
				if word != allowed {
					t.Fatalf("random endpoint returned restricted word %q", word)
				}
			}
		}},
		{name: "passphrase", path: "/api/v1/passphrase/3", check: func(t *testing.T, response *httptest.ResponseRecorder) {
			var body struct {
				Data struct {
					Words []string `json:"words"`
				} `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusOK {
				t.Fatalf("passphrase response status/body = %d %s (%v)", response.Code, response.Body.String(), err)
			}
			if len(body.Data.Words) != 3 {
				t.Fatalf("passphrase words = %#v", body.Data.Words)
			}
			for _, word := range body.Data.Words {
				if strings.ToLower(word) != allowed {
					t.Fatalf("passphrase endpoint returned restricted word %q", word)
				}
			}
		}},
		{name: "search page", path: "/search?q=abacus", check: func(t *testing.T, response *httptest.ResponseRecorder) {
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "words-results-grid") {
				t.Fatalf("search page returned restricted word: status=%d", response.Code)
			}
		}},
		{name: "filtered dice code", path: "/api/v1/dice/" + allowedCode, check: func(t *testing.T, response *httptest.ResponseRecorder) {
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), allowed) {
				t.Fatalf("allowed dice response = %d %s", response.Code, response.Body.String())
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.RemoteAddr = "192.0.2.44:1234"
			request = request.WithContext(context.WithValue(request.Context(), contentRestrictionContextKey{}, denied))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			test.check(t, response)
		})
	}
}

func TestDeniedContentIDsCombineSelectors(t *testing.T) {
	denied := deniedContentIDs(map[string][]string{
		"US":      {"word:11111"},
		"UNKNOWN": {"word:22222"},
		"TOR":     {"word:33333"},
	}, "US", "TOR")
	if len(denied) != 2 {
		t.Fatalf("combined denied IDs = %#v", denied)
	}
	if _, ok := denied["word:11111"]; !ok {
		t.Fatal("country restriction was not included")
	}
	if _, ok := denied["word:33333"]; !ok {
		t.Fatal("Tor restriction was not included")
	}
	if _, ok := denied["word:22222"]; ok {
		t.Fatal("unmatched selector was applied")
	}
}

func TestGeoIPContentSelectorUsesUnknownAndFailsOpen(t *testing.T) {
	previous := geoIPManager()
	SetGeoIPManager(nil)
	t.Cleanup(func() { SetGeoIPManager(previous) })
	cfg := &config.ServerConfig{}
	public := httptest.NewRequest(http.MethodGet, "/", nil)
	public.RemoteAddr = "8.8.8.8:443"
	selector, _, _, succeeded := geoIPContentSelector(cfg, public)
	if succeeded || selector != "" {
		t.Fatalf("missing database selector = %q, succeeded=%v; want fail-open", selector, succeeded)
	}
	internal := httptest.NewRequest(http.MethodGet, "/", nil)
	internal.RemoteAddr = "127.0.0.1:443"
	selector, _, countryPolicyApplies, succeeded := geoIPContentSelector(cfg, internal)
	if !succeeded || selector != "UNKNOWN" || countryPolicyApplies {
		t.Fatalf("internal selector = %q, country policy=%v, succeeded=%v", selector, countryPolicyApplies, succeeded)
	}
}

func TestEmptyContentPolicyReturnsLocalizedServiceUnavailable(t *testing.T) {
	handler := testServer(t)
	denied := make(map[string]struct{}, words.Count())
	for _, word := range words.All() {
		code, ok := words.DiceCodeByWord(word)
		if !ok {
			t.Fatalf("test word %q has no dice code", word)
		}
		denied["word:"+code] = struct{}{}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/random", nil)
	request.RemoteAddr = "192.0.2.45:1234"
	request = request.WithContext(context.WithValue(request.Context(), contentRestrictionContextKey{}, denied))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "No words are available under the current content policy.") {
		t.Fatalf("empty-policy response = %d %s", response.Code, response.Body.String())
	}
}

func TestMCPDispatchPreservesContentRestrictions(t *testing.T) {
	handler, _ := testTokenServer(t)
	denied := map[string]struct{}{"word:11111": {}}
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":"restricted","method":"tools/call","params":{"name":"getDiceByCode","arguments":{"code":"11111"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	request.RemoteAddr = "192.0.2.46:1234"
	request = request.WithContext(context.WithValue(request.Context(), contentRestrictionContextKey{}, denied))
	request.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/call")
	request.Header.Set("Mcp-Name", "getDiceByCode")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"isError": true`) || strings.Contains(response.Body.String(), "abacus") {
		t.Fatalf("MCP content restriction response = %d %s", response.Code, response.Body.String())
	}
}
