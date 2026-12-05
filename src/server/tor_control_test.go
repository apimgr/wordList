package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/go-chi/chi/v5"
)

func TestTorAddressRegenerationAuditMasksAddresses(t *testing.T) {
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	SetAuditLogger(logger)
	SetAuditCategories(true, true, true, true)
	t.Cleanup(func() {
		SetAuditLogger(nil)
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})

	request := httptest.NewRequest(http.MethodPost, "/server/tor/regenerate", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	recordTorAddressRegenerated(request, "abcdefgh12345678.onion", "zyxwvuts87654321.onion")

	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var event audit.Entry
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatalf("decode audit entry: %v", err)
	}
	if event.Event != "config.tor_address_regenerated" || event.Actor.Type != "operator" || event.Actor.IP != "127.0.0.1" || event.Source != "cli" || event.Details["old_address_prefix"] != "abcdefgh" || event.Details["new_address_prefix"] != "zyxwvuts" {
		t.Fatalf("Tor regeneration audit entry = %#v", event)
	}
	if strings.Contains(string(data), "12345678") || strings.Contains(string(data), "87654321") {
		t.Fatalf("audit entry exposed the full onion address: %s", data)
	}
}

func TestTorControlRoutesRequireLoopbackPeer(t *testing.T) {
	handler, token := testTorControlRouter()
	for _, test := range []struct {
		name       string
		remoteAddr string
		token      string
		wantStatus int
	}{
		{name: "IPv4 loopback and operator token", remoteAddr: "127.0.0.1:12345", token: token, wantStatus: http.StatusOK},
		{name: "IPv6 loopback and operator token", remoteAddr: "[::1]:12345", token: token, wantStatus: http.StatusOK},
		{name: "missing operator token", remoteAddr: "127.0.0.1:12345", wantStatus: http.StatusNotFound},
		{name: "wrong operator token", remoteAddr: "127.0.0.1:12345", token: "wrong", wantStatus: http.StatusNotFound},
		{name: "remote peer with operator token", remoteAddr: "192.0.2.1:12345", token: token, wantStatus: http.StatusNotFound},
		{name: "invalid peer", remoteAddr: "not-an-address", token: token, wantStatus: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/tor/status", nil)
			request.RemoteAddr = test.remoteAddr
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", response.Code, test.wantStatus, response.Body.String())
			}
			if test.wantStatus == http.StatusOK {
				var envelope struct {
					OK   bool            `json:"ok"`
					Data json.RawMessage `json:"data"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || !envelope.OK || len(envelope.Data) == 0 {
					t.Fatalf("loopback response is not enveloped: status=%d body=%s err=%v", response.Code, response.Body.String(), err)
				}
			}
		})
	}
}

func testTorControlRouter() (http.Handler, string) {
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	cfg := &config.ServerConfig{}
	cfg.Secrets.Server.Token = token
	router := chi.NewRouter()
	router.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	registerTorControlRoutes(router, cfg)
	return router, token
}

func TestTorValidationMessagesUseRequestLanguage(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Tor.MaxCircuits = 0
	cfg.Server.Tor.VirtualPort = 0
	cfg.Server.Tor.MaxStreamsPerCircuit = 0
	request := httptest.NewRequest(http.MethodPost, "/server/tor/validate?lang=es", nil)
	response := httptest.NewRecorder()
	torValidateHandler(cfg).ServeHTTP(response, request)
	var body struct {
		Data struct {
			Errors []struct {
				Field   string `json:"field"`
				Message string `json:"message"`
			} `json:"errors"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body.Data.Errors) != 3 {
		t.Fatalf("localized Tor validation response = %d %q", response.Code, response.Body.String())
	}
	want := []string{
		i18n.TranslateFormat("es", "error.range", map[string]string{"minimum": "1", "maximum": "128"}),
		i18n.TranslateFormat("es", "error.range", map[string]string{"minimum": "1", "maximum": "65535"}),
		i18n.TranslateFormat("es", "error.range", map[string]string{"minimum": "10", "maximum": "500"}),
	}
	for index, message := range want {
		if body.Data.Errors[index].Message != message {
			t.Errorf("Tor validation message %d = %q, want %q", index, body.Data.Errors[index].Message, message)
		}
	}
}

func TestTorControlRejectsMethodMismatchAndUnknownFields(t *testing.T) {
	handler, token := testTorControlRouter()
	request := httptest.NewRequest(http.MethodGet, "/server/tor/validate", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("method mismatch status = %d, want 404", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/server/tor/vanity/start", strings.NewReader(`{"prefix":"ab","unexpected":true}`))
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d, want 400; body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK      bool            `json:"ok"`
		Error   string          `json:"error"`
		Details json.RawMessage `json:"details"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if envelope.OK || envelope.Error != "BAD_REQUEST" {
		t.Fatalf("error envelope = %#v, want BAD_REQUEST", envelope)
	}
	if len(envelope.Details) != 0 {
		t.Fatalf("error duplicated its HTTP status or added unnecessary details: %s", envelope.Details)
	}
}
