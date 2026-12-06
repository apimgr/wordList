package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCSRFFailureReturnsCanonicalNoStoreError(t *testing.T) {
	handler, _ := testTokenServer(t)
	postInvalidCSRF := func(language string) *httptest.ResponseRecorder {
		pageRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens?lang="+language, nil)
		page := httptest.NewRecorder()
		handler.ServeHTTP(page, pageRequest)
		var csrf *http.Cookie
		for _, cookie := range page.Result().Cookies() {
			if cookie.Name == "csrf_token" {
				csrf = cookie
			}
		}
		if csrf == nil {
			t.Fatal("token page did not issue a CSRF cookie")
		}
		form := url.Values{"name": {"primary"}, "csrf_token": {"invalid"}}
		request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/create?lang="+language, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(csrf)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	var body map[string]any
	response := postInvalidCSRF("en")
	if response.Code != http.StatusForbidden || response.Header().Get("Content-Type") != "application/json; charset=utf-8" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("CSRF failure status/headers = %d/%q/%q", response.Code, response.Header().Get("Content-Type"), response.Header().Get("Cache-Control"))
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body["ok"] != false || body["error"] != "CSRF_FAILED" || body["message"] != "CSRF token validation failed." || body["request_id"] == "" {
		t.Fatalf("CSRF error body = %q; want canonical error with request ID", strings.TrimSpace(response.Body.String()))
	}
	spanishResponse := postInvalidCSRF("es")
	if err := json.Unmarshal(spanishResponse.Body.Bytes(), &body); err != nil || body["ok"] != false || body["error"] != "CSRF_FAILED" || body["message"] != "Falló la validación del token CSRF." || body["request_id"] == "" {
		t.Fatalf("Spanish CSRF error body = %q; want canonical error with request ID", strings.TrimSpace(spanishResponse.Body.String()))
	}
}
