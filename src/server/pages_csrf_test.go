package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestCSRFSignedTokenCanonicalEncodingAndOwnerBinding(t *testing.T) {
	secret := bytes.Repeat([]byte{3}, 32)
	nonce := bytes.Repeat([]byte{9}, 32)
	token := base64.RawURLEncoding.EncodeToString(append(nonce, csrfTokenMAC(secret, "owner-a", nonce)...))
	if len(token) != 86 || !validCSRFCookie(token, [][]byte{secret}, "owner-a") {
		t.Fatalf("valid CSRF token was rejected: %q", token)
	}
	if validCSRFCookie(token, [][]byte{secret}, "owner-b") {
		t.Fatal("CSRF token was accepted for a different owner cookie")
	}
	if validCSRFCookie(token+"=", [][]byte{secret}, "owner-a") {
		t.Fatal("noncanonical padded CSRF token was accepted")
	}
	modified := token[:len(token)-1] + map[bool]string{true: "A", false: "B"}[token[len(token)-1] == 'A']
	if validCSRFCookie(modified, [][]byte{secret}, "owner-a") {
		t.Fatal("modified CSRF signature was accepted")
	}
}

func TestCSRFValidationUsesCurrentOwnerCookieAndBypassesSpecifiedContexts(t *testing.T) {
	_, store := testTokenServer(t)
	secret, _, err := store.HMACSecretsForValidation(context.Background(), "csrf_token_secret", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{4}, 32)
	token := base64.RawURLEncoding.EncodeToString(append(nonce, csrfTokenMAC(secret, "owner-a", nonce)...))
	newRequest := func(path, owner string) *http.Request {
		form := "csrf_token=" + token
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request = request.WithContext(context.WithValue(request.Context(), csrfStoreContextKey{}, store))
		request.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
		if owner != "" {
			request.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: owner})
		}
		return request
	}
	if !csrfValid(newRequest("/server/preferences", "owner-a")) {
		t.Fatal("valid owner-bound CSRF token was rejected")
	}
	if csrfValid(newRequest("/server/preferences", "owner-b")) {
		t.Fatal("CSRF token was accepted for another owner's cookie")
	}
	if !csrfValid(newRequest("/api/v1/server/contact", "")) {
		t.Fatal("backend route was subjected to frontend CSRF validation")
	}
	bearerRequest := newRequest("/server/preferences", "owner-b")
	bearerRequest.Header.Set("Authorization", "Bearer cli-token")
	if !csrfValid(bearerRequest) {
		t.Fatal("Bearer-authenticated request was subjected to frontend CSRF validation")
	}
	configEnabled := true
	exemptRequest := newRequest("/hooks/provider", "owner-b")
	exemptRequest = exemptRequest.WithContext(context.WithValue(exemptRequest.Context(), csrfConfigContextKey{}, &config.ServerConfig{
		Server: config.ServerSectionConfig{CSRF: config.CSRFConfig{Enabled: &configEnabled, ExemptPaths: []string{"/hooks/*"}}},
	}))
	if !csrfValid(exemptRequest) {
		t.Fatal("configured frontend CSRF exemption was ignored")
	}
}

func TestOwnerTokenViewCookieIsSignedAndSingleUse(t *testing.T) {
	_, store := testTokenServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	request = request.WithContext(context.WithValue(request.Context(), csrfStoreContextKey{}, store))
	request = request.WithContext(context.WithValue(request.Context(), csrfConfigContextKey{}, &config.ServerConfig{}))
	response := httptest.NewRecorder()
	setOwnerTokenViewCookie(response, request, nil, "550e8400-e29b-41d4-a716-446655440000")
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != ownerTokenViewCookieName {
		t.Fatalf("token-view cookie was not issued: %#v", cookies)
	}
	if !validOwnerTokenViewCookie(request, store, cookies[0].Value) {
		t.Fatal("signed token-view cookie was rejected")
	}
	if validOwnerTokenViewCookie(request, store, cookies[0].Value) {
		t.Fatal("token-view cookie was consumed more than once")
	}
	if validOwnerTokenViewCookie(request, store, "550e8400-e29b-41d4-a716-446655440000.invalid") {
		t.Fatal("tampered token-view cookie was accepted")
	}
	if validOwnerTokenViewCookie(request, store, "550e8400e29b41d4a716446655440000.invalid") {
		t.Fatal("noncanonical token-view target was accepted")
	}
}
