package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSRFFailureReturnsCanonicalNoStoreError(t *testing.T) {
	handler, _ := testTokenServer(t)
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/create", strings.NewReader("name=primary"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || response.Header().Get("Content-Type") != "application/json; charset=utf-8" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("CSRF failure status/headers = %d/%q/%q", response.Code, response.Header().Get("Content-Type"), response.Header().Get("Cache-Control"))
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body["ok"] != false || body["error"] != "CSRF_FAILED" || body["message"] != "CSRF token validation failed." || body["request_id"] == "" {
		t.Fatalf("CSRF error body = %q; want canonical error with request ID", strings.TrimSpace(response.Body.String()))
	}
	spanishRequest := httptest.NewRequest(http.MethodPost, "/server/preferences/token/create?lang=es", strings.NewReader("name=primary"))
	spanishRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	spanishResponse := httptest.NewRecorder()
	handler.ServeHTTP(spanishResponse, spanishRequest)
	if err := json.Unmarshal(spanishResponse.Body.Bytes(), &body); err != nil || body["ok"] != false || body["error"] != "CSRF_FAILED" || body["message"] != "Falló la validación del token CSRF." || body["request_id"] == "" {
		t.Fatalf("Spanish CSRF error body = %q; want canonical error with request ID", strings.TrimSpace(spanishResponse.Body.String()))
	}
}
