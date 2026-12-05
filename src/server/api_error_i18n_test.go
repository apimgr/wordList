package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/common/i18n"
)

func TestAPIErrorUsesRequestLanguageAndHidesUnknownDetails(t *testing.T) {
	for _, test := range []struct {
		name    string
		status  int
		code    string
		message string
		want    string
	}{
		{
			name:   "known English text is translated",
			status: http.StatusMethodNotAllowed, code: "REQUEST_FAILED",
			message: "Method not allowed.", want: i18n.Translate("es", "error.method_not_allowed"),
		},
		{
			name:   "unknown internal text is replaced",
			status: http.StatusInternalServerError, code: "SERVER_ERROR",
			message: "private transport detail at /srv/private/key.pem", want: i18n.Translate("es", "error.bad_request"),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/test?lang=es", nil)
			handler := failedAuthenticationTimingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeAPIErrorCode(w, test.status, test.code, test.message)
			}))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if got := response.Header().Get("Content-Language"); got != "es" {
				t.Fatalf("Content-Language = %q, want es", got)
			}
			var body struct {
				Message string `json:"message"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Message != test.want {
				t.Fatalf("message = %q, want %q", body.Message, test.want)
			}
			if strings.Contains(body.Message, "private transport detail") {
				t.Fatalf("response exposed internal detail: %q", body.Message)
			}
		})
	}
}

func TestRouterAPIErrorUsesRequestedLanguage(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/does-not-exist?lang=es", nil)
	response := httptest.NewRecorder()
	testServer(t).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNotFound)
	}
	if got := response.Header().Get("Content-Language"); got != "es" {
		t.Fatalf("Content-Language = %q, want es", got)
	}
	var body struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if want := i18n.Translate("es", "error.not_found"); body.Message != want {
		t.Fatalf("message = %q, want %q", body.Message, want)
	}
}

func TestServerErrorKeysUseRequestedLanguage(t *testing.T) {
	tests := []struct {
		name string
		key  string
	}{
		{name: "server route", key: "errors.count_range"},
		{name: "authentication rate limit", key: "errors.failed_authentication_rate_limited"},
		{name: "IP policy", key: "errors.ip_blocklist_unavailable"},
		{name: "MCP request", key: "errors.invalid_mcp_body"},
		{name: "browser report", key: "errors.unsupported_report_content_type"},
		{name: "homepage content", key: "errors.homepage_content_invalid"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/test?lang=es", nil)
			response := httptest.NewRecorder()
			writeAPIErrorKey(response, request, http.StatusBadRequest, test.key, nil)
			if got := response.Header().Get("Content-Language"); got != "es" {
				t.Fatalf("Content-Language = %q, want es", got)
			}
			var body struct {
				Message string `json:"message"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if want := i18n.Translate("es", test.key); body.Message != want {
				t.Fatalf("message = %q, want %q", body.Message, want)
			}
			if body.Message == i18n.Translate("en", test.key) {
				t.Fatalf("message for %s was not localized: %q", test.key, body.Message)
			}
		})
	}
}
