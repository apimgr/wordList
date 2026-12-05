package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
)

func TestConsentAuditPreservesIPAndResolvesOwner(t *testing.T) {
	_, store := testTokenServer(t)
	ownerID, token, err := store.CreateOwnerToken(context.Background(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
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
	request := httptest.NewRequest("POST", "https://example.test/server/consent", nil)
	request.RemoteAddr = "192.0.2.137:443"
	request.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: token})
	request = request.WithContext(context.WithValue(request.Context(), csrfStoreContextKey{}, store))
	recordConsentUpdate(request, &config.ServerConfig{Server: config.ServerSectionConfig{Privacy: config.PrivacyConfig{Consent: config.PrivacyConsentConfig{Policy: config.PrivacyConsentPolicy{Version: "policy-7"}}}}}, consentState{Essential: true, Preferences: true})
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("consent audit event count = %d, want 3", len(lines))
	}
	for _, line := range lines {
		var entry audit.Entry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Event != "compliance.consent_updated" || entry.Actor.Type != "owner" || entry.Actor.ID != ownerID || entry.Actor.IP != "192.0.2.137" || entry.Details["policy_version"] != "policy-7" || strings.Contains(line, token) {
			t.Fatalf("unexpected consent audit entry: %s", line)
		}
	}
}

func TestPreferencesResetAuditsConsentErasure(t *testing.T) {
	handler, _ := testTokenServer(t)
	csrfCookie := csrfCookieForOwner(t, handler, nil)
	values := url.Values{"csrf_token": {csrfCookie.Value}, "action": {"reset"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	consentJSON, err := json.Marshal(consentState{Essential: true, Preferences: true, Analytics: true, Timestamp: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consentJSON))})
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
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("reset status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(strings.TrimSpace(string(data)), "\n") + 1; got != 3 {
		t.Fatalf("consent events after reset = %d, want 3", got)
	}
}

func TestConsentAuditUsesTorIdentityAndAnonymousActor(t *testing.T) {
	if got := consentAuditIP(&http.Request{RemoteAddr: "tor:123456"}); got != "tor:123456" {
		t.Fatalf("Tor circuit identity = %q", got)
	}
	request := httptest.NewRequest("GET", "https://example.test/", nil)
	request.RemoteAddr = "2001:db8:abcd:1234::42"
	if got := consentAuditIP(request); got != "2001:db8:abcd:1234::42" {
		t.Fatalf("consent audit IP = %q", got)
	}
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
	torRequest := httptest.NewRequest("POST", "https://example.test/server/consent", nil)
	torRequest.RemoteAddr = "tor:123456"
	recordConsentUpdate(torRequest, &config.ServerConfig{}, consentState{Essential: true})
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var entry audit.Entry
	if err := json.Unmarshal([]byte(strings.SplitN(string(data), "\n", 2)[0]), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Actor.Type != "anonymous" || entry.Actor.ID != "" || entry.Actor.IP != "tor:123456" {
		t.Fatalf("anonymous Tor audit actor = %#v", entry.Actor)
	}
}
