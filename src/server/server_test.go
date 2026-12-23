package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/audit"
	commonhttp "github.com/apimgr/wordList/src/common/httputil"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/mode"
	"github.com/apimgr/wordList/src/words"
	xhtml "golang.org/x/net/html"
)

func testServer(t *testing.T) http.Handler {
	t.Helper()
	if err := words.Load(); err != nil {
		t.Fatalf("words.Load() error = %v", err)
	}
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{
			Port:    "64851",
			Address: "0.0.0.0",
			Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{Preferences: config.PrivacyCookieConfig{Enabled: true}}},
		},
		WebUI: config.WebUIConfig{Theme: "dark"},
		WebRobots: config.WebRobotsConfig{
			Allow: []string{"/", "/api"},
			Deny:  []string{"/admin"},
		},
		WebSecurity: config.WebSecurityConfig{
			Admin: "security@example.com",
			CORS:  "*",
		},
	}
	cfg.Server.Pages.Contact = testContactPageConfig()
	cfg.Secrets.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	return browserTestHandler(NewWithStore(cfg, "test", store).Handler, store)
}

func TestSecurityReportStatusLabelsAreLocalized(t *testing.T) {
	statuses := []string{"received", "triaged", "confirmed", "patching", "disclosed", "wont_fix"}
	for _, language := range i18n.Codes() {
		for _, status := range statuses {
			got := securityReportStatusLabel(language, status)
			if got == "" || strings.HasPrefix(got, "page.security_status_") {
				t.Errorf("securityReportStatusLabel(%q, %q) = %q", language, status, got)
			}
			if language != "en" && got == securityReportStatusLabel("en", status) {
				t.Errorf("security status %q fell back to English for %s", status, language)
			}
		}
		for _, key := range []string{"page.security_report_status_label", "page.security_report_maintainer_update", "page.security_report_disclosure_date"} {
			got := i18n.Translate(language, key)
			if got == "" || strings.HasPrefix(got, key) {
				t.Errorf("translation %s/%s = %q", language, key, got)
			}
		}
	}
}

func TestSecurityPolicyPageAndAPIMirrorUseConfiguredOrDefaultPolicy(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Address: "0.0.0.0", Port: "64851"}, Web: config.WebConfig{Security: config.WebSecurityConfig{}}}
	handler := browserTestHandler(New(cfg, "test").Handler)
	page := doRequest(t, handler, http.MethodGet, "/server/security/policy")
	api := doRequest(t, handler, http.MethodGet, "/api/v1/server/security/policy")
	if page.Code != http.StatusOK || api.Code != http.StatusOK {
		t.Fatalf("default security policy page/API status = %d/%d", page.Code, api.Code)
	}
	var response struct {
		Data struct {
			Policy string `json:"policy"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	for _, section := range []string{"Scope", "Out of scope", "Coordinated disclosure", "Safe harbor"} {
		if !strings.Contains(page.Body.String(), section) || !strings.Contains(response.Data.Policy, "## "+section) {
			t.Errorf("default policy omits %q from page or API: policy=%q", section, response.Data.Policy)
		}
	}
	if !strings.Contains(response.Data.Policy, "example.com") {
		t.Errorf("default policy does not resolve the request host: %q", response.Data.Policy)
	}
	cfg.Web.Security.Policy = "## Operator policy\nReport issues privately."
	page = doRequest(t, handler, http.MethodGet, "/server/security/policy")
	api = doRequest(t, handler, http.MethodGet, "/api/v1/server/security/policy")
	if !strings.Contains(page.Body.String(), "Operator policy") || json.Unmarshal(api.Body.Bytes(), &response) != nil || response.Data.Policy != cfg.Web.Security.Policy {
		t.Errorf("configured policy differs between page and API: page=%q API=%q", page.Body.String(), response.Data.Policy)
	}
}

func TestSecurityExpiryRenewsOneYearByDefault(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.FixedZone("test", -5*60*60))
	want := now.UTC().AddDate(1, 0, 0)
	if got := securityExpiry(&config.ServerConfig{}, now); !got.Equal(want) {
		t.Errorf("default security expiry = %s, want %s", got, want)
	}
	cfg := &config.ServerConfig{Web: config.WebConfig{Security: config.WebSecurityConfig{Expires: "2099-01-01T00:00:00-05:00"}}}
	if got := securityExpiry(cfg, now); got.Format(time.RFC3339) != "2099-01-01T05:00:00Z" {
		t.Errorf("configured security expiry = %s", got.Format(time.RFC3339))
	}
}

func TestSecurityReportNotificationUsesCiphertextAttachmentWithoutProjectPGP(t *testing.T) {
	ciphertext := []byte("WORDLIST-SECURITY-REPORT/1\naes-256-gcm\nENCRYPTED-CIPHERTEXT\n")
	fallbackBody, attachments := securityReportNotificationPayload("en", "sec_0123456789abcdef", ciphertext, false)
	if !strings.Contains(fallbackBody, "no project PGP key") || strings.Contains(fallbackBody, "ENCRYPTED-CIPHERTEXT") {
		t.Fatalf("AES fallback body contains ciphertext or omits warning: %q", fallbackBody)
	}
	if len(attachments) != 1 || attachments[0].Filename != "sec_0123456789abcdef.encrypted" || string(attachments[0].Data) != string(ciphertext) {
		t.Fatalf("AES fallback attachments = %#v", attachments)
	}
	ciphertext[0] = 'X'
	if attachments[0].Data[0] != 'W' {
		t.Fatal("attachment shares mutable ciphertext storage")
	}
	pgpBody, pgpAttachments := securityReportNotificationPayload("en", "sec_0123456789abcdef", []byte("PGP-ARMORED-CIPHERTEXT"), true)
	if !strings.Contains(pgpBody, "PGP-ARMORED-CIPHERTEXT") || len(pgpAttachments) != 0 {
		t.Fatalf("PGP notification body/attachments = %q / %#v", pgpBody, pgpAttachments)
	}
}

func browserTestHandler(handler http.Handler, stores ...*database.Store) http.Handler {
	if len(stores) != 0 && stores[0] != nil {
		if err := stores[0].EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "test security-store initialization failed", http.StatusServiceUnavailable)
			})
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.UserAgent() == "" || strings.Contains(strings.ToLower(request.UserAgent()), "go-http-client/") {
			request = request.Clone(request.Context())
			request.Header = request.Header.Clone()
			request.Header.Set("User-Agent", "Mozilla/5.0 (compatible; wordList-test)")
		}
		request = refreshLegacyTestCSRF(handler, request)
		handler.ServeHTTP(w, request)
	})
}

func refreshLegacyTestCSRF(handler http.Handler, request *http.Request) *http.Request {
	if request.Method == http.MethodGet || request.Method == http.MethodHead || request.Method == http.MethodOptions {
		return request
	}
	cookie, err := request.Cookie("csrf_token")
	if err != nil || len(cookie.Value) == 86 {
		return request
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return request
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return request
	}
	posted := request.Header.Get("X-CSRF-Token")
	if posted == "" {
		posted = values.Get("csrf_token")
	}
	if posted == "" || posted != cookie.Value {
		return request
	}
	bootstrap := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	bootstrap.Host = request.Host
	bootstrap.Header.Set("User-Agent", "Mozilla/5.0 (compatible; wordList-test)")
	for _, existing := range request.Cookies() {
		if existing.Name != "csrf_token" {
			bootstrap.AddCookie(existing)
		}
	}
	bootstrapResponse := httptest.NewRecorder()
	handler.ServeHTTP(bootstrapResponse, bootstrap)
	var current *http.Cookie
	for _, issued := range bootstrapResponse.Result().Cookies() {
		if issued.Name == "csrf_token" {
			current = issued
			break
		}
	}
	if current == nil || current.Value == "" {
		return request
	}
	existingCookies := request.Cookies()
	request = request.Clone(request.Context())
	request.Header = request.Header.Clone()
	request.Header.Del("Cookie")
	for _, existing := range existingCookies {
		if existing.Name != "csrf_token" {
			request.AddCookie(existing)
		}
	}
	request.AddCookie(current)
	if request.Header.Get("X-CSRF-Token") == cookie.Value {
		request.Header.Set("X-CSRF-Token", current.Value)
	}
	if values.Get("csrf_token") == cookie.Value {
		values.Set("csrf_token", current.Value)
		encoded := values.Encode()
		request.Body = io.NopCloser(strings.NewReader(encoded))
		request.ContentLength = int64(len(encoded))
	}
	return request
}

func doRequest(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if strings.HasPrefix(path, "/api") {
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "wordList-test/1.0")
	} else {
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; wordList-test)")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func addAcceptedPreferenceConsent(t *testing.T, request *http.Request) {
	t.Helper()
	value, err := json.Marshal(consentState{Essential: true, Preferences: true, Timestamp: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(value))})
}

func setCoreHealthSnapshotForTest(t *testing.T, checks checksInfo) {
	t.Helper()
	coreChecksMu.Lock()
	previous := coreChecksSnapshot
	coreChecksSnapshot = checks
	coreChecksMu.Unlock()
	t.Cleanup(func() {
		coreChecksMu.Lock()
		coreChecksSnapshot = previous
		coreChecksMu.Unlock()
	})
}

func testTokenServer(t *testing.T) (http.Handler, *database.Store) {
	t.Helper()
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{
			Port: "64851", Address: "0.0.0.0",
			RateLimit: config.RateLimitConfig{
				AuthFailures: config.AuthFailureRateLimitConfig{
					Requests: 1000000, Window: 900, PrefixRequests: 1000000, GlobalRequests: 1000000,
				},
			},
			Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{Preferences: config.PrivacyCookieConfig{Enabled: true}}},
		},
		WebUI:       config.WebUIConfig{Theme: "dark"},
		WebSecurity: config.WebSecurityConfig{CORS: "*"},
	}
	cfg.Server.Pages.Contact = testContactPageConfig()
	cfg.Secrets.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	cfg.Secrets.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return browserTestHandler(NewWithStore(cfg, "test", store).Handler, store), store
}

func csrfCookieForOwner(t *testing.T, handler http.Handler, owner *http.Cookie) *http.Cookie {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	if owner != nil {
		request.AddCookie(owner)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "csrf_token" && cookie.Value != "" {
			return cookie
		}
	}
	t.Fatal("token page did not issue an owner-bound CSRF cookie")
	return nil
}

func testBrowserHandlerWithStore(t *testing.T, cfg *config.ServerConfig) http.Handler {
	t.Helper()
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if len(cfg.Secrets.EncryptionKey) != 32 {
		cfg.Secrets.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	}
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	return browserTestHandler(NewWithStore(cfg, "test", store).Handler, store)
}

func testContactPageConfig() config.ContactPageConfig {
	return config.ContactPageConfig{
		Enabled: true,
		Captcha: "simple",
		Antispam: config.ContactAntispamConfig{
			Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 12 * 60 * 60,
			PerIP: 5, PerEmail: 3, Global: 60, Window: "1h", MaxLinks: 10, RejectMarkup: true,
			Strikes: 3, BanHours: 24, ReviewMinSeconds: 2, ReviewMaxSeconds: 15 * 60, DuplicateWindowHours: 24,
		},
	}
}

func setContactChallengeAnswer(t *testing.T, store *database.Store, id, answer string) {
	t.Helper()
	digest := sha256.Sum256([]byte(answer))
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE captcha_challenges SET answer_hash=? WHERE id=?`, hex.EncodeToString(digest[:]), id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func contactHiddenValue(body, name string) string {
	marker := `name="` + name + `" value="`
	start := strings.Index(body, marker)
	if start < 0 {
		return ""
	}
	start += len(marker)
	end := strings.IndexByte(body[start:], '"')
	if end < 0 {
		return ""
	}
	return body[start : start+end]
}

func TestAuthFailureLimiterLocksClientWithoutResettingOnSuccess(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{}
	cfg.Server.RateLimit.AuthFailures = config.AuthFailureRateLimitConfig{Requests: 2, Window: 900, PrefixRequests: 20, GlobalRequests: 1000}
	cfg.Secrets.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	handler := newDynamicRateLimitMiddleware(cfg, store)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer invalid-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for attempt := 0; attempt < 2; attempt++ {
		request := httptest.NewRequest(http.MethodGet, "/protected", nil)
		request.RemoteAddr = "192.0.2.44:1234"
		request.Header.Set("Authorization", "Bearer invalid-token")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("failed auth attempt %d status = %d", attempt+1, response.Code)
		}
	}
	valid := httptest.NewRequest(http.MethodGet, "/protected", nil)
	valid.RemoteAddr = "192.0.2.44:4321"
	valid.Header.Set("Authorization", "Bearer "+cfg.Secrets.Server.Token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, valid)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("valid request during lockout status/header = %d/%q", response.Code, response.Header().Get("Retry-After"))
	}
}

func TestAuthFailurePrefixBudgetAndHMACCounterKeys(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{}
	cfg.Server.RateLimit.AuthFailures = config.AuthFailureRateLimitConfig{Requests: 10, Window: 900, PrefixRequests: 1, GlobalRequests: 100}
	cfg.Secrets.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	_, token, err := store.CreateOwnerToken(context.Background(), cfg.Secrets.EncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := authFailureMiddleware(cfg, store)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	invalid := token[:12] + strings.Repeat("x", len(token)-12)
	malformed := httptest.NewRequest(http.MethodGet, "/protected", nil)
	malformed.RemoteAddr = "192.0.2.50:1000"
	malformed.Header.Set("Authorization", "Bearer "+token[:8])
	malformedResponse := httptest.NewRecorder()
	handler.ServeHTTP(malformedResponse, malformed)
	if malformedResponse.Code != http.StatusNoContent {
		t.Fatalf("short owner-token candidate spent a prefix budget: status = %d", malformedResponse.Code)
	}
	for attempt, ip := range []string{"192.0.2.51:1000", "192.0.2.52:1000"} {
		request := httptest.NewRequest(http.MethodGet, "/protected", nil)
		request.RemoteAddr = ip
		request.Header.Set("Authorization", "Bearer "+invalid)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := http.StatusNoContent
		if attempt == 1 {
			want = http.StatusTooManyRequests
		}
		if response.Code != want {
			t.Fatalf("prefix attempt %d status = %d, want %d", attempt+1, response.Code, want)
		}
	}
	valid := httptest.NewRequest(http.MethodGet, "/protected", nil)
	valid.RemoteAddr = "192.0.2.53:1000"
	valid.Header.Set("Authorization", "Bearer "+token)
	validResponse := httptest.NewRecorder()
	handler.ServeHTTP(validResponse, valid)
	if validResponse.Code != http.StatusNoContent {
		t.Fatalf("valid token after prefix exhaustion status = %d", validResponse.Code)
	}
	rows, err := store.ReadDB().Query(`SELECT key FROM rate_limits`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close rate-limit key rows: %v", err)
		}
	}()
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(key, "192.0.2.51") || strings.Contains(key, "192.0.2.52") || strings.Contains(key, token[:8]) || strings.Contains(key, invalid) {
			t.Fatalf("rate-limit key exposed an IP or token prefix: %q", key)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestAuthFailureGlobalBudgetCountsMalformedBearerAndAllowsValidToken(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{}
	cfg.Server.RateLimit.AuthFailures = config.AuthFailureRateLimitConfig{Requests: 10, Window: 900, PrefixRequests: 10, GlobalRequests: 1}
	cfg.Secrets.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	_, token, err := store.CreateOwnerToken(context.Background(), cfg.Secrets.EncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := authFailureMiddleware(cfg, store)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	first := httptest.NewRequest(http.MethodGet, "/protected", nil)
	first.RemoteAddr = "192.0.2.61:1000"
	first.Header.Set("Authorization", "Bearer fabricated")
	firstResponse := httptest.NewRecorder()
	handler.ServeHTTP(firstResponse, first)
	if firstResponse.Code != http.StatusNoContent {
		t.Fatalf("first invalid token status = %d", firstResponse.Code)
	}
	second := httptest.NewRequest(http.MethodGet, "/protected", nil)
	second.RemoteAddr = "192.0.2.62:1000"
	second.Header.Set("Authorization", "Bearer")
	secondResponse := httptest.NewRecorder()
	handler.ServeHTTP(secondResponse, second)
	if secondResponse.Code != http.StatusTooManyRequests {
		t.Fatalf("second malformed bearer status = %d, want 429", secondResponse.Code)
	}
	valid := httptest.NewRequest(http.MethodGet, "/protected", nil)
	valid.RemoteAddr = "192.0.2.63:1000"
	valid.Header.Set("Authorization", "Bearer "+token)
	validResponse := httptest.NewRecorder()
	handler.ServeHTTP(validResponse, valid)
	if validResponse.Code != http.StatusNoContent {
		t.Fatalf("valid token after global exhaustion status = %d", validResponse.Code)
	}
}

func TestOwnerTokenIssueRestoreAndOneUseReveal(t *testing.T) {
	handler, _ := testTokenServer(t)
	get := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Use an existing token") {
		t.Fatalf("token page status/body = %d %s", page.Code, page.Body.String())
	}
	var csrf *http.Cookie
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("token page did not issue a CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf.Value}}
	create := httptest.NewRequest(http.MethodPost, "/server/preferences/token/create", strings.NewReader(form.Encode()))
	create.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	create.AddCookie(csrf)
	created := httptest.NewRecorder()
	handler.ServeHTTP(created, create)
	if created.Code != http.StatusSeeOther {
		t.Fatalf("create status = %d, body %s", created.Code, created.Body.String())
	}
	var ownerCookie, viewCookie *http.Cookie
	for _, cookie := range created.Result().Cookies() {
		switch cookie.Name {
		case ownerTokenCookieName:
			ownerCookie = cookie
		case ownerTokenViewCookieName:
			viewCookie = cookie
		}
	}
	if ownerCookie == nil || !ownerCookie.HttpOnly || ownerCookie.SameSite != http.SameSiteStrictMode || !strings.HasPrefix(ownerCookie.Value, "own_") {
		t.Fatalf("owner cookie attributes/value are invalid: %#v", ownerCookie)
	}
	if viewCookie == nil || !strings.HasPrefix(viewCookie.Value, "primary.") || viewCookie.MaxAge != 60 {
		t.Fatalf("one-use view cookie is invalid: %#v", viewCookie)
	}
	token := ownerCookie.Value
	reveal := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	reveal.AddCookie(ownerCookie)
	reveal.AddCookie(viewCookie)
	revealed := httptest.NewRecorder()
	handler.ServeHTTP(revealed, reveal)
	if revealed.Code != http.StatusOK || !strings.Contains(revealed.Body.String(), token) || revealed.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("revealed response omitted token or no-store: status=%d", revealed.Code)
	}
	if strings.Contains(revealed.Body.String(), `data-copy="`+token+`"`) || !strings.Contains(revealed.Body.String(), `class="copy-value" tabindex="0">`+token+`</p>`) {
		t.Fatal("revealed credential must be copied from its visible copy-value element")
	}
	reload := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	reload.AddCookie(ownerCookie)
	masked := httptest.NewRecorder()
	handler.ServeHTTP(masked, reload)
	if strings.Contains(masked.Body.String(), token) || !strings.Contains(masked.Body.String(), token[len(token)-4:]) {
		t.Fatal("token page did not return to the masked value after reveal")
	}
	csrf = csrfCookieForOwner(t, handler, ownerCookie)
	rotateForm := url.Values{"csrf_token": {csrf.Value}}
	rotateRequest := httptest.NewRequest(http.MethodPost, "/server/preferences/token/rotate", strings.NewReader(rotateForm.Encode()))
	rotateRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rotateRequest.AddCookie(csrf)
	rotateRequest.AddCookie(ownerCookie)
	rotateResponse := httptest.NewRecorder()
	handler.ServeHTTP(rotateResponse, rotateRequest)
	if rotateResponse.Code != http.StatusSeeOther {
		t.Fatalf("web rotate status = %d", rotateResponse.Code)
	}
	for _, cookie := range rotateResponse.Result().Cookies() {
		if cookie.Name == ownerTokenCookieName {
			ownerCookie = cookie
		}
	}
	if ownerCookie == nil || ownerCookie.Value == token {
		t.Fatal("web rotation did not replace the owner cookie")
	}
	csrf = csrfCookieForOwner(t, handler, ownerCookie)
	revokeForm := url.Values{"csrf_token": {csrf.Value}, "confirm": {ownerCookie.Value[len(ownerCookie.Value)-4:]}}
	revokeRequest := httptest.NewRequest(http.MethodPost, "/server/preferences/token/revoke", strings.NewReader(revokeForm.Encode()))
	revokeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokeRequest.AddCookie(csrf)
	revokeRequest.AddCookie(ownerCookie)
	revoked := httptest.NewRecorder()
	handler.ServeHTTP(revoked, revokeRequest)
	if revoked.Code != http.StatusSeeOther || revoked.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("web revoke status/clear-site-data = %d %q", revoked.Code, revoked.Header().Get("Clear-Site-Data"))
	}
}

func TestOwnerTokenRestoreMergesSavedOwner(t *testing.T) {
	handler, store := testTokenServer(t)
	key := []byte("0123456789abcdef0123456789abcdef")
	sourceOwner, sourcePrimary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	destinationOwner, destinationPrimary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	csrf := csrfCookieForOwner(t, handler, &http.Cookie{Name: ownerTokenCookieName, Value: sourcePrimary})
	form := url.Values{"csrf_token": {csrf.Value}, "token": {destinationPrimary}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrf)
	request.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: sourcePrimary})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "notice=merged&resources=0") {
		t.Fatalf("owner merge restore status/location = %d %q; body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var ownerCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == ownerTokenCookieName && cookie.Value == destinationPrimary {
			ownerCookie = cookie
		}
	}
	if ownerCookie == nil {
		t.Fatalf("restore did not set destination owner cookie: %#v", response.Result().Cookies())
	}
	for _, token := range []string{sourcePrimary, destinationPrimary} {
		record, err := store.AuthenticateToken(context.Background(), token)
		if err != nil || record.OwnerID != destinationOwner {
			t.Fatalf("restored token owner = %#v, %v", record, err)
		}
	}
	if _, err := store.Owner(context.Background(), sourceOwner); !errors.Is(err, database.ErrInvalidToken) {
		t.Fatalf("source owner remains after restore merge: %v", err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens?notice=merged&resources=0", nil)
	pageRequest.Header.Set("Accept-Language", "es")
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "0 elementos") {
		t.Fatalf("merge notice missing from token page: status=%d body=%s", page.Code, page.Body.String())
	}
}

func TestOwnerTokenRestoreMergeLimitKeepsBothOwners(t *testing.T) {
	handler, store := testTokenServer(t)
	key := []byte("0123456789abcdef0123456789abcdef")
	sourceOwner, sourcePrimary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	destinationOwner, destinationPrimary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 24; index++ {
		if _, _, err := store.CreateLinkedToken(context.Background(), key, destinationOwner, "destination-"+strconv.Itoa(index), nil, 25); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := store.CreateLinkedToken(context.Background(), key, sourceOwner, "one", nil, 10); err != nil {
		t.Fatal(err)
	}
	csrf := csrfCookieForOwner(t, handler, &http.Cookie{Name: ownerTokenCookieName, Value: sourcePrimary})
	form := url.Values{"csrf_token": {csrf.Value}, "token": {destinationPrimary}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept-Language", "fr")
	request.AddCookie(csrf)
	request.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: sourcePrimary})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "limite de 25 jetons liés") || !strings.Contains(response.Body.String(), "26") {
		t.Fatalf("over-limit restore status/body = %d %s", response.Code, response.Body.String())
	}
	if _, err := store.AuthenticateToken(context.Background(), sourcePrimary); err != nil {
		t.Fatalf("source token was changed after refused merge: %v", err)
	}
	if _, err := store.Owner(context.Background(), sourceOwner); err != nil {
		t.Fatalf("source owner was deleted after refused merge: %v", err)
	}
}

func TestOwnerTokenAPIUsesBearerOnly(t *testing.T) {
	handler, _ := testTokenServer(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
	request.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("cookie-only API issue status = %d, body %s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	token := envelope.Data["owner_token"]
	if !strings.HasPrefix(token, "own_") || len(token) != 36 {
		t.Fatalf("API owner_token has invalid format")
	}
	cookieOnlyReveal := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary/reveal", nil)
	cookieOnlyReveal.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: token})
	cookieOnlyResponse := httptest.NewRecorder()
	handler.ServeHTTP(cookieOnlyResponse, cookieOnlyReveal)
	if cookieOnlyResponse.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-only API management status = %d, want 401", cookieOnlyResponse.Code)
	}
	conflict := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
	conflict.Header.Set("Authorization", "Bearer "+token)
	conflictResponse := httptest.NewRecorder()
	handler.ServeHTTP(conflictResponse, conflict)
	if conflictResponse.Code != http.StatusConflict {
		t.Fatalf("valid bearer token issue status = %d, want 409", conflictResponse.Code)
	}
	reveal := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary/reveal", nil)
	reveal.Header.Set("Authorization", "Bearer "+token)
	revealed := httptest.NewRecorder()
	handler.ServeHTTP(revealed, reveal)
	if revealed.Code != http.StatusOK || !strings.Contains(revealed.Body.String(), token) {
		t.Fatalf("API reveal status/body = %d %s", revealed.Code, revealed.Body.String())
	}
	rotate := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary/rotate", nil)
	rotate.Header.Set("Authorization", "Bearer "+token)
	rotated := httptest.NewRecorder()
	handler.ServeHTTP(rotated, rotate)
	if rotated.Code != http.StatusOK {
		t.Fatalf("API rotate status/body = %d %s", rotated.Code, rotated.Body.String())
	}
	var rotatedEnvelope struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &rotatedEnvelope); err != nil {
		t.Fatal(err)
	}
	newToken := rotatedEnvelope.Data["owner_token"]
	if newToken == "" || newToken == token {
		t.Fatal("API rotation did not return a new token")
	}
	deleteOwner := httptest.NewRequest(http.MethodDelete, "/api/v1/server/preferences/tokens/primary", strings.NewReader(`{"confirm":"`+newToken[len(newToken)-4:]+`"}`))
	deleteOwner.Header.Set("Authorization", "Bearer "+newToken)
	deleteOwner.Header.Set("Content-Type", "application/json")
	deleted := httptest.NewRecorder()
	handler.ServeHTTP(deleted, deleteOwner)
	if deleted.Code != http.StatusOK || !strings.Contains(deleted.Body.String(), `"tokens": 1`) || !strings.Contains(deleted.Body.String(), `"resources": 0`) {
		t.Fatalf("API revoke status/body = %d %s", deleted.Code, deleted.Body.String())
	}
}

func TestAutodiscoverReturnsVersionAndPublicOrigins(t *testing.T) {
	t.Setenv("DOMAIN", "example.test,www.example.test")
	handler := testServer(t)
	request := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	request.Host = "example.test:64851"
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("autodiscover status = %d, body %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool                   `json:"ok"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data["name"] != "wordList" || envelope.Data["version"] != "test" {
		t.Fatalf("unexpected discovery envelope: %#v", envelope)
	}
	api, ok := envelope.Data["api"].(map[string]interface{})
	if !ok || api["current_version"] != "v1" {
		t.Fatalf("API version missing from discovery: %#v", envelope.Data["api"])
	}
	urls, ok := envelope.Data["urls"].([]interface{})
	if !ok || len(urls) != 2 || urls[0] != "http://example.test:64851" || urls[1] != "http://www.example.test:64851" {
		t.Fatalf("discovery URLs = %#v", envelope.Data["urls"])
	}
	for _, omitted := range []string{"onion", "i2p"} {
		if _, ok := envelope.Data[omitted]; ok {
			t.Errorf("discovery unexpectedly includes unconfigured %s address", omitted)
		}
	}
}

func TestAuthCheckAPIReportsTokenKindWithoutEchoingToken(t *testing.T) {
	handler, _ := testTokenServer(t)
	ownerRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
	ownerResponse := httptest.NewRecorder()
	handler.ServeHTTP(ownerResponse, ownerRequest)
	var issue struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(ownerResponse.Body.Bytes(), &issue); err != nil {
		t.Fatal(err)
	}
	ownerToken := issue.Data["owner_token"]
	var authenticationFailureMessage string
	for _, test := range []struct {
		name   string
		token  string
		status int
		kind   string
	}{
		{name: "operator", token: "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV", status: http.StatusOK, kind: "operator"},
		{name: "owner", token: ownerToken, status: http.StatusOK, kind: "owner"},
		{name: "missing", status: http.StatusUnauthorized},
		{name: "invalid", token: "adm_invalid", status: http.StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			if test.token != "" && strings.Contains(response.Body.String(), test.token) {
				t.Fatal("response echoed the bearer token")
			}
			if test.name == "missing" || test.name == "invalid" {
				var result struct {
					Message string `json:"message"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if test.name == "missing" {
					authenticationFailureMessage = result.Message
				} else if result.Message == "" || result.Message != authenticationFailureMessage {
					t.Fatalf("authentication failure message = %q, missing-token message = %q", result.Message, authenticationFailureMessage)
				}
			}
			if test.kind != "" {
				var result struct {
					Data struct {
						Kind string `json:"kind"`
					} `json:"data"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Data.Kind != test.kind {
					t.Fatalf("response %s reports kind %q, want %q; unmarshal error %v", response.Body.String(), result.Data.Kind, test.kind, err)
				}
			}
		})
	}
}

func TestLinkedTokenAPIManagement(t *testing.T) {
	handler, _ := testTokenServer(t)
	issue := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
	issued := httptest.NewRecorder()
	handler.ServeHTTP(issued, issue)
	var primaryEnvelope struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &primaryEnvelope); err != nil {
		t.Fatal(err)
	}
	primary := primaryEnvelope.Data["owner_token"]
	create := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(`{"name":"automation","expires":"7d"}`))
	create.Header.Set("Authorization", "Bearer "+primary)
	create.Header.Set("Content-Type", "application/json")
	created := httptest.NewRecorder()
	handler.ServeHTTP(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("linked create status/body = %d %s", created.Code, created.Body.String())
	}
	var linkedEnvelope struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &linkedEnvelope); err != nil {
		t.Fatal(err)
	}
	if linkedEnvelope.Data["scope"] != "read-write" {
		t.Fatalf("omitted linked-token scope = %v, want read-write", linkedEnvelope.Data["scope"])
	}
	invalidScope := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(`{"name":"invalid","scope":null}`))
	invalidScope.Header.Set("Authorization", "Bearer "+primary)
	invalidScope.Header.Set("Content-Type", "application/json")
	invalidScopeResponse := httptest.NewRecorder()
	handler.ServeHTTP(invalidScopeResponse, invalidScope)
	if invalidScopeResponse.Code != http.StatusBadRequest {
		t.Fatalf("null linked-token scope status/body = %d %s", invalidScopeResponse.Code, invalidScopeResponse.Body.String())
	}
	linked := linkedEnvelope.Data["linked_token"].(string)
	id := linkedEnvelope.Data["id"].(string)
	if len(id) != 36 || len(linked) != 36 || !strings.HasPrefix(linked, "own_") {
		t.Fatalf("linked token response has invalid id/value")
	}
	readCreate := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(`{"name":"reader","scope":"read"}`))
	readCreate.Header.Set("Authorization", "Bearer "+primary)
	readCreate.Header.Set("Content-Type", "application/json")
	readCreated := httptest.NewRecorder()
	handler.ServeHTTP(readCreated, readCreate)
	var readEnvelope struct {
		Data map[string]interface{} `json:"data"`
	}
	if readCreated.Code != http.StatusCreated || json.Unmarshal(readCreated.Body.Bytes(), &readEnvelope) != nil || readEnvelope.Data["scope"] != "read" {
		t.Fatalf("read-scope token create status/body = %d %s", readCreated.Code, readCreated.Body.String())
	}
	readToken := readEnvelope.Data["linked_token"].(string)
	globalCreate := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(`{"name":"global","scope":"global"}`))
	globalCreate.Header.Set("Authorization", "Bearer "+primary)
	globalCreate.Header.Set("Content-Type", "application/json")
	globalCreated := httptest.NewRecorder()
	handler.ServeHTTP(globalCreated, globalCreate)
	if globalCreated.Code != http.StatusBadRequest {
		t.Fatalf("global linked-token create status/body = %d %s; want 400", globalCreated.Code, globalCreated.Body.String())
	}
	readRequest := httptest.NewRequest(http.MethodGet, "/api/v1/count", nil)
	readRequest.Header.Set("Authorization", "Bearer "+readToken)
	readResponse := httptest.NewRecorder()
	handler.ServeHTTP(readResponse, readRequest)
	if readResponse.Code != http.StatusOK {
		t.Fatalf("read scope GET status/body = %d %s", readResponse.Code, readResponse.Body.String())
	}
	writeRequest := httptest.NewRequest(http.MethodPost, "/api/v1/generate", strings.NewReader(`{"count":1}`))
	writeRequest.Header.Set("Authorization", "Bearer "+readToken)
	writeResponse := httptest.NewRecorder()
	handler.ServeHTTP(writeResponse, writeRequest)
	if writeResponse.Code != http.StatusForbidden || writeResponse.Header().Get("WWW-Authenticate") != `Bearer error="insufficient_scope"` {
		t.Fatalf("read scope POST status/challenge = %d %q; want 403 insufficient_scope", writeResponse.Code, writeResponse.Header().Get("WWW-Authenticate"))
	}
	list := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	list.Header.Set("Authorization", "Bearer "+primary)
	listed := httptest.NewRecorder()
	handler.ServeHTTP(listed, list)
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), linked) || !strings.Contains(listed.Body.String(), "automation") {
		t.Fatalf("token list leaked raw token or omitted metadata: %d %s", listed.Code, listed.Body.String())
	}
	linkedList := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	linkedList.Header.Set("Authorization", "Bearer "+linked)
	linkedDenied := httptest.NewRecorder()
	handler.ServeHTTP(linkedDenied, linkedList)
	if linkedDenied.Code != http.StatusForbidden {
		t.Fatalf("linked token management status = %d, want 403", linkedDenied.Code)
	}
	reveal := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/"+id+"/reveal", nil)
	reveal.Header.Set("Authorization", "Bearer "+primary)
	revealed := httptest.NewRecorder()
	handler.ServeHTTP(revealed, reveal)
	if revealed.Code != http.StatusOK || !strings.Contains(revealed.Body.String(), linked) {
		t.Fatalf("linked reveal status/body = %d %s", revealed.Code, revealed.Body.String())
	}
	rotate := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/"+id+"/rotate", nil)
	rotate.Header.Set("Authorization", "Bearer "+primary)
	rotated := httptest.NewRecorder()
	handler.ServeHTTP(rotated, rotate)
	var rotatedEnvelope struct {
		Data map[string]interface{} `json:"data"`
	}
	if rotated.Code != http.StatusOK || json.Unmarshal(rotated.Body.Bytes(), &rotatedEnvelope) != nil {
		t.Fatalf("linked rotate status/body = %d %s", rotated.Code, rotated.Body.String())
	}
	newLinked := rotatedEnvelope.Data["linked_token"].(string)
	if newLinked == linked {
		t.Fatal("linked rotation did not change the token value")
	}
	update := httptest.NewRequest(http.MethodPatch, "/api/v1/server/preferences/tokens/"+id, strings.NewReader(`{"name":"release","expires":"never"}`))
	update.Header.Set("Authorization", "Bearer "+primary)
	update.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	handler.ServeHTTP(updated, update)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "release") {
		t.Fatalf("linked update status/body = %d %s", updated.Code, updated.Body.String())
	}
	revoke := httptest.NewRequest(http.MethodDelete, "/api/v1/server/preferences/tokens/"+id, nil)
	revoke.Header.Set("Authorization", "Bearer "+primary)
	revoked := httptest.NewRecorder()
	handler.ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), "revoked") {
		t.Fatalf("linked revoke status/body = %d %s", revoked.Code, revoked.Body.String())
	}
}

func TestLinkedTokenAPIStrictLimiterCountsEveryAttempt(t *testing.T) {
	handler, _ := testTokenServer(t)
	for attempt := 1; attempt <= strictTokenAttemptLimit+1; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/missing/reveal", nil)
		request.Header.Set("Authorization", "Bearer own_invalid")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if attempt <= strictTokenAttemptLimit {
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("attempt %d status = %d, want unauthorized; body=%s", attempt, response.Code, response.Body.String())
			}
			continue
		}
		var body map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || body["error"] != "RATE_LIMITED" {
			t.Fatalf("limit response = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
		}
	}
}

func TestLinkedTokenAPIStrictLimiterUsesOwnerAcrossClientIPs(t *testing.T) {
	handler, _ := testTokenServer(t)
	issue := httptest.NewRecorder()
	handler.ServeHTTP(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var envelope struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(issue.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	primary := envelope.Data["owner_token"]
	for attempt := 1; attempt <= strictTokenAttemptLimit+1; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/missing/reveal", nil)
		request.Header.Set("Authorization", "Bearer "+primary)
		request.RemoteAddr = "192.0.2." + strconv.Itoa(attempt) + ":1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if attempt <= strictTokenAttemptLimit && response.Code != http.StatusNotFound {
			t.Fatalf("owner attempt %d status = %d, want not found; body=%s", attempt, response.Code, response.Body.String())
		}
		if attempt == strictTokenAttemptLimit+1 && response.Code != http.StatusTooManyRequests {
			t.Fatalf("owner attempt %d status = %d, want rate limited; body=%s", attempt, response.Code, response.Body.String())
		}
	}
}

func TestLinkedTokenStrictLimiterUsesPreviousWindowWeight(t *testing.T) {
	handler, store := testTokenServer(t)
	now := time.Now().UTC().Unix()
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO rate_limits(key,count,prev_count,window_start,updated_at) VALUES (?,?,?,?,?)`, "token-strict:ip:192.0.2.99", 0, strictTokenAttemptLimit, now-1, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/missing/reveal", nil)
	request.Header.Set("Authorization", "Bearer own_invalid")
	request.RemoteAddr = "192.0.2.99:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("first weighted-window attempt status = %d, body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/missing/reveal", nil)
	request.Header.Set("Authorization", "Bearer own_invalid")
	request.RemoteAddr = "192.0.2.99:1234"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("second weighted-window attempt status = %d, want rate limited", response.Code)
	}
}

func TestPrimaryTokenAPIStrictLimiterCountsInvalidAttempts(t *testing.T) {
	handler, _ := testTokenServer(t)
	for attempt := 1; attempt <= strictTokenAttemptLimit+1; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary/reveal", nil)
		request.Header.Set("Authorization", "Bearer own_invalid")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if attempt <= strictTokenAttemptLimit {
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("invalid primary-token attempt %d status = %d, want unauthorized", attempt, response.Code)
			}
			continue
		}
		if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
			t.Fatalf("limited primary-token response = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
		}
	}
}

func TestPrimaryTokenAPIStrictLimiterUsesOwnerAcrossClientIPs(t *testing.T) {
	handler, _ := testTokenServer(t)
	issue := httptest.NewRecorder()
	handler.ServeHTTP(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var envelope struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(issue.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	primary := envelope.Data["owner_token"]
	for attempt := 1; attempt <= strictTokenAttemptLimit+1; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary/reveal", nil)
		request.Header.Set("Authorization", "Bearer "+primary)
		request.RemoteAddr = "192.0.2." + strconv.Itoa(attempt) + ":1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if attempt <= strictTokenAttemptLimit && response.Code != http.StatusOK {
			t.Fatalf("owner primary-token attempt %d status = %d; body=%s", attempt, response.Code, response.Body.String())
		}
		if attempt == strictTokenAttemptLimit+1 && response.Code != http.StatusTooManyRequests {
			t.Fatalf("owner primary-token attempt %d status = %d, want rate limited", attempt, response.Code)
		}
	}
}

func TestPrimaryTokenWebStrictLimiterUsesOwnerCookieAcrossClientIPs(t *testing.T) {
	handler, _ := testTokenServer(t)
	issue := httptest.NewRecorder()
	handler.ServeHTTP(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var envelope struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(issue.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	primary := envelope.Data["owner_token"]
	ownerCookie := &http.Cookie{Name: ownerTokenCookieName, Value: primary}
	csrf := csrfCookieForOwner(t, handler, ownerCookie)
	for attempt := 1; attempt <= strictTokenAttemptLimit+1; attempt++ {
		form := url.Values{"csrf_token": {csrf.Value}, "attempt": {strconv.Itoa(attempt)}}
		request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/reveal", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(csrf)
		request.AddCookie(ownerCookie)
		request.RemoteAddr = "192.0.2." + strconv.Itoa(attempt) + ":1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if attempt <= strictTokenAttemptLimit && response.Code != http.StatusSeeOther {
			t.Fatalf("owner web token attempt %d status = %d; body=%s", attempt, response.Code, response.Body.String())
		}
		if attempt == strictTokenAttemptLimit+1 && response.Code != http.StatusTooManyRequests {
			t.Fatalf("owner web token attempt %d status = %d, want rate limited", attempt, response.Code)
		}
	}
}

func TestPrimaryTokenIssueStrictLimiterCountsEveryAttempt(t *testing.T) {
	handler, _ := testTokenServer(t)
	for attempt := 1; attempt <= strictTokenAttemptLimit+1; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if attempt <= strictTokenAttemptLimit && response.Code != http.StatusCreated {
			t.Fatalf("issue attempt %d status = %d; body=%s", attempt, response.Code, response.Body.String())
		}
		if attempt == strictTokenAttemptLimit+1 && response.Code != http.StatusTooManyRequests {
			t.Fatalf("issue attempt %d status = %d, want rate limited", attempt, response.Code)
		}
	}
}

func TestPrimaryTokenRestoreStrictLimiterCountsInvalidAttempts(t *testing.T) {
	handler, _ := testTokenServer(t)
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil))
	var csrf *http.Cookie
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("token page did not issue a CSRF cookie")
	}
	for attempt := 1; attempt <= strictTokenAttemptLimit+1; attempt++ {
		form := url.Values{"csrf_token": {csrf.Value}, "token": {"own_invalid"}, "attempt": {strconv.Itoa(attempt)}}
		request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(csrf)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if attempt <= strictTokenAttemptLimit && response.Code != http.StatusBadRequest {
			t.Fatalf("invalid restore attempt %d status = %d", attempt, response.Code)
		}
		if attempt == strictTokenAttemptLimit+1 && response.Code != http.StatusTooManyRequests {
			t.Fatalf("restore attempt %d status = %d, want rate limited", attempt, response.Code)
		}
	}
}

func TestInvalidPrimaryTokenRestoreCountsFailedAuthentication(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("LOG_DIR", directory)
	SetSecurityLogConfig(config.LogFileConfig{Filename: "security.jsonl", Format: "json", Rotate: "never", Keep: "none"})
	t.Cleanup(func() { SetSecurityLogConfig(config.LogFileConfig{}) })
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{
			Port: "64851", Address: "127.0.0.1",
			RateLimit: config.RateLimitConfig{AuthFailures: config.AuthFailureRateLimitConfig{Requests: 1, Window: 900, PrefixRequests: 20, GlobalRequests: 1000}},
		},
		WebUI:       config.WebUIConfig{Theme: "dark"},
		WebSecurity: config.WebSecurityConfig{CORS: "*"},
	}
	cfg.Server.Pages.Contact = testContactPageConfig()
	cfg.Secrets.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	cfg.Secrets.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	handler := browserTestHandler(NewWithStore(cfg, "test", store).Handler, store)
	csrf := csrfCookieForOwner(t, handler, nil)
	form := url.Values{"csrf_token": {csrf.Value}, "token": {"own_invalid_restore_value"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "192.0.2.46:1234"
	request.AddCookie(csrf)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid restore status = %d, want 400", response.Code)
	}
	counterKey, err := authFailureCounterKey(context.Background(), store, "192.0.2.46")
	if err != nil {
		t.Fatal(err)
	}
	count, _, err := store.RateLimitCount(context.Background(), counterKey, time.Now().UTC().Unix(), 900)
	if err != nil || count != 1 {
		t.Fatalf("failed-authentication counter = %d, error = %v; want 1", count, err)
	}
	request = httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "192.0.2.46:4321"
	request.AddCookie(csrf)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("restore after auth-failure limit status = %d, want 429", response.Code)
	}
	data, err := os.ReadFile(filepath.Join(directory, "security.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "security.authentication_failed") || !strings.Contains(string(data), "security.rate_limit_exceeded") || strings.Contains(string(data), "own_invalid_restore_value") {
		t.Fatalf("failed restore/rate-limit audit events are missing or include submitted token: %s", data)
	}
	var rateLimited bool
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var entry struct {
			Event  string            `json:"event"`
			Fields map[string]string `json:"fields"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode security log entry: %v", err)
		}
		if entry.Event != "security.rate_limit_exceeded" {
			continue
		}
		rateLimited = true
		if entry.Fields["ip"] != "192.0.2.46" || entry.Fields["endpoint"] != "/server/preferences/token/restore" || entry.Fields["class"] != "authentication_failures" || entry.Fields["limit"] != "1" {
			t.Fatalf("authentication rate-limit audit fields = %#v", entry.Fields)
		}
	}
	if !rateLimited {
		t.Fatal("authentication rate-limit audit event was not written")
	}
}

func TestRestorePrefixBudgetWritesRateLimitAudit(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("LOG_DIR", directory)
	SetSecurityLogConfig(config.LogFileConfig{Filename: "security.jsonl", Format: "json", Rotate: "never", Keep: "none"})
	t.Cleanup(func() { SetSecurityLogConfig(config.LogFileConfig{}) })
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{RateLimit: config.RateLimitConfig{AuthFailures: config.AuthFailureRateLimitConfig{Requests: 100, Window: 900, PrefixRequests: 1, GlobalRequests: 100}}}}
	cfg.Secrets.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	_, validToken, err := store.CreateOwnerToken(context.Background(), cfg.Secrets.EncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	last := byte('0')
	if validToken[len(validToken)-1] == last {
		last = '1'
	}
	fakeToken := validToken[:len(validToken)-1] + string(last)
	for attempt := 0; attempt < 2; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/server/preferences/token/restore", nil)
		request.RemoteAddr = "192.0.2.46:1234"
		if err := recordFailedAuthentication(request, store, cfg, fakeToken); err != nil && attempt != 1 {
			t.Fatalf("first failed restore: %v", err)
		} else if attempt == 1 {
			var budgetErr authFailureBudgetError
			if !errors.As(err, &budgetErr) || budgetErr.limit != 1 {
				t.Fatalf("second failed restore error = %v, want prefix budget limit 1", err)
			}
		}
	}
	data, err := os.ReadFile(filepath.Join(directory, "security.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"event":"security.rate_limit_exceeded"`) || strings.Contains(string(data), fakeToken) {
		t.Fatalf("prefix budget audit missing or contains the submitted credential: %s", data)
	}
}

func TestHelpPageAndAPIUseLocalizedSanitizedContent(t *testing.T) {
	if got := string(helpMarkdownToHTML("[internal](/server/about)", "/wordlist")); !strings.Contains(got, `href="/wordlist/server/about"`) {
		t.Fatalf("help Markdown root link ignored the deployment prefix: %s", got)
	}
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{
			Port: "64851", Address: "0.0.0.0",
			Pages: config.PagesConfig{Help: config.HelpPagesConfig{Content: map[string]any{
				"default": "## Default guide",
				"fr":      "## Guide français\n\n[unsafe](http://example.test) [network](//evil.example/path) [safe](/server/about) [secure](https://docs.example/guide)\n\n<script>alert(1)</script>",
			}}},
		},
		WebUI: config.WebUIConfig{Theme: "dark"},
	}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	handler := browserTestHandler(NewWithStore(cfg, "test", store).Handler, store)

	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/help", nil)
	apiRequest.Header.Set("Accept", "application/json")
	apiRequest.Header.Set("Accept-Language", "fr")
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, apiRequest)
	var apiBody struct {
		Data struct {
			Title   string `json:"title"`
			Content string `json:"content"`
			Format  string `json:"format"`
			Pages   []struct {
				Title string `json:"title"`
				Path  string `json:"path"`
			} `json:"pages"`
		} `json:"data"`
	}
	if apiResponse.Code != http.StatusOK || json.Unmarshal(apiResponse.Body.Bytes(), &apiBody) != nil {
		t.Fatalf("help API response status=%d body=%s", apiResponse.Code, apiResponse.Body.String())
	}
	expectedHelpPages := make([]registeredHubPage, 0)
	for _, registered := range registeredHubPages(cfg) {
		if registered.hub == "help" {
			expectedHelpPages = append(expectedHelpPages, registered)
		}
	}
	if apiBody.Data.Content == "" || apiBody.Data.Format != "markdown" || apiBody.Data.Title == "" || len(apiBody.Data.Pages) != len(expectedHelpPages) {
		t.Fatalf("help API fields = %#v body=%s", apiBody.Data, apiResponse.Body.String())
	}
	for _, expected := range expectedHelpPages {
		count := 0
		for _, page := range apiBody.Data.Pages {
			if page.Path == expected.path {
				count++
			}
		}
		if count != 1 {
			t.Errorf("help API lists registered page %q %d times", expected.path, count)
		}
	}
	jsonPageRequest := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	jsonPageRequest.Header.Set("Accept", "application/json")
	jsonPageRequest.Header.Set("Accept-Language", "fr")
	jsonPageResponse := httptest.NewRecorder()
	handler.ServeHTTP(jsonPageResponse, jsonPageRequest)
	if jsonPageResponse.Code != http.StatusOK || jsonPageResponse.Body.String() != apiResponse.Body.String() {
		t.Fatalf("help page JSON did not match its API pair: page=%s api=%s", jsonPageResponse.Body.String(), apiResponse.Body.String())
	}

	pageRequest := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	pageRequest.Header.Set("Accept-Language", "fr")
	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, pageRequest)
	page := pageResponse.Body.String()
	if pageResponse.Code != http.StatusOK || !strings.Contains(page, `<h3>Guide français</h3>`) || strings.Contains(page, "<script>") || strings.Contains(page, `href="http://example.test"`) || strings.Contains(page, `href="//evil.example/path"`) || !strings.Contains(page, `href="/server/about"`) || !strings.Contains(page, `href="https://docs.example/guide"`) {
		t.Fatalf("localized help page is missing content or contains unsafe Markdown: status=%d body=%s", pageResponse.Code, page)
	}
	footerRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	footerResponse := httptest.NewRecorder()
	handler.ServeHTTP(footerResponse, footerRequest)
	footerStart := strings.Index(footerResponse.Body.String(), "<footer")
	footerEnd := -1
	if footerStart >= 0 {
		footerEnd = strings.Index(footerResponse.Body.String()[footerStart:], "</footer>")
	}
	if footerStart < 0 || footerEnd < 0 {
		t.Fatal("home page is missing its shared footer")
	}
	footer := footerResponse.Body.String()[footerStart : footerStart+footerEnd+len("</footer>")]
	for _, link := range footerHubLinks(cfg, "en") {
		if strings.Count(footer, `href="`+link.URL+`"`) != 1 {
			t.Errorf("footer hub link %q is missing or duplicated", link.URL)
		}
	}
	for _, hub := range []string{"help", "preferences"} {
		hubPath := "/server/" + hub
		hubRequest := httptest.NewRequest(http.MethodGet, hubPath, nil)
		hubRequest.Header.Set("Accept", "text/html")
		hubResponse := httptest.NewRecorder()
		handler.ServeHTTP(hubResponse, hubRequest)
		lastLinkPosition := -1
		for _, registered := range hubLinks(cfg, "en", hub) {
			linkPosition := strings.Index(hubResponse.Body.String(), `href="`+registered.URL+`"`)
			if linkPosition <= lastLinkPosition {
				t.Errorf("hub %q did not render registered links in order: %q", hub, registered.URL)
			}
			lastLinkPosition = linkPosition
		}
	}
}

func TestTorHTMLPrivacyRemovesExternalTargets(t *testing.T) {
	input := []byte(`<!doctype html><html><body><a href="https://clearnet.example/policy">policy</a><a href="mailto:admin@clearnet.example">email</a><a href="http://example.onion/server/about">onion</a><a href="mailto:privacy@example.test">privacy</a><a href="/server/about">about</a><img src="//cdn.example/logo.png"><form action="https://clearnet.example/submit"></form></body></html>`)
	sanitized := stripExternalHTMLLinks(input, "http://example.onion", "privacy@example.test")
	got := sanitized.String()
	for _, leaked := range []string{`href="https://`, `admin@clearnet.example`, `src="//`, `action="https://`} {
		if strings.Contains(got, leaked) {
			t.Fatalf("external target remained in Tor page: %s", got)
		}
	}
	if !strings.Contains(got, `href="/server/about"`) {
		t.Fatalf("same-origin link was removed: %s", got)
	}
	if !strings.Contains(got, `href="http://example.onion/server/about"`) || !strings.Contains(got, `href="mailto:privacy@example.test"`) {
		t.Fatalf("onion origin or configured Tor contact email was removed: %s", got)
	}
}

func TestOverlayHealthStateNormalization(t *testing.T) {
	tests := []struct {
		lifecycle string
		status    string
	}{
		{lifecycle: "disabled", status: "disabled"},
		{lifecycle: "no_provider", status: "disabled"},
		{lifecycle: "starting", status: "starting"},
		{lifecycle: "building", status: "starting"},
		{lifecycle: "running", status: "healthy"},
		{lifecycle: "error", status: "unavailable"},
	}
	for _, test := range tests {
		if got := normalizedI2PStatus(test.lifecycle); got != test.status {
			t.Errorf("normalizedI2PStatus(%q) = %q, want %q", test.lifecycle, got, test.status)
		}
	}
	for _, test := range []struct{ status, lifecycle string }{{"disabled", "disabled"}, {"starting", "starting"}, {"healthy", "running"}, {"unavailable", "error"}} {
		if got := torLifecycleState(test.status); got != test.lifecycle {
			t.Errorf("torLifecycleState(%q) = %q, want %q", test.status, got, test.lifecycle)
		}
	}
}

func TestLinkedTokenWebManagement(t *testing.T) {
	handler, store := testTokenServer(t)
	issue := httptest.NewRecorder()
	handler.ServeHTTP(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var envelope struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(issue.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	primary := envelope.Data["owner_token"]
	ownerCookie := &http.Cookie{Name: ownerTokenCookieName, Value: primary}
	csrf := csrfCookieForOwner(t, handler, ownerCookie)
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		values.Set("csrf_token", csrf.Value)
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(csrf)
		request.AddCookie(ownerCookie)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	created := post("/server/preferences/tokens", url.Values{"name": {"automation"}, "expires": {"never"}})
	if created.Code != http.StatusSeeOther || !strings.Contains(created.Header().Get("Location"), "notice=created#token-") || strings.Contains(created.Header().Get("Location"), "own_") {
		t.Fatalf("linked create redirect = %d %q", created.Code, created.Header().Get("Location"))
	}
	var viewCookie *http.Cookie
	for _, cookie := range created.Result().Cookies() {
		if cookie.Name == ownerTokenViewCookieName {
			viewCookie = cookie
		}
	}
	if viewCookie == nil || strings.HasPrefix(viewCookie.Value, "primary.") || len(strings.Split(viewCookie.Value, ".")) != 4 {
		t.Fatalf("linked token one-use view cookie = %#v", viewCookie)
	}
	id := strings.SplitN(viewCookie.Value, ".", 2)[0]
	owner, err := store.AuthenticateToken(context.Background(), primary)
	if err != nil {
		t.Fatal(err)
	}
	linkedToken, err := store.RevealToken(context.Background(), []byte("0123456789abcdef0123456789abcdef"), owner.OwnerID, id)
	if err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	get.AddCookie(ownerCookie)
	get.AddCookie(viewCookie)
	shown := httptest.NewRecorder()
	handler.ServeHTTP(shown, get)
	if shown.Code != http.StatusOK || shown.Header().Get("Cache-Control") != "no-store" || !strings.Contains(shown.Body.String(), "Shown once, on this page load") || !strings.Contains(shown.Body.String(), linkedToken) {
		t.Fatalf("linked reveal page status/headers/body = %d %q %s", shown.Code, shown.Header().Get("Cache-Control"), shown.Body.String())
	}
	// Rotate returns a replacement value through the same one-use view flow.
	rotated := post("/server/preferences/tokens/"+id+"/rotate", url.Values{})
	if rotated.Code != http.StatusSeeOther || !strings.Contains(rotated.Header().Get("Location"), "notice=rotated#token-"+id) {
		t.Fatalf("linked rotate redirect = %d %q", rotated.Code, rotated.Header().Get("Location"))
	}
	updated := post("/server/preferences/tokens/"+id+"/update", url.Values{"name": {"release"}, "expires": {"keep"}})
	if updated.Code != http.StatusSeeOther || !strings.Contains(updated.Header().Get("Location"), "notice=renamed#token-"+id) {
		t.Fatalf("linked update redirect = %d %q", updated.Code, updated.Header().Get("Location"))
	}
	revoked := post("/server/preferences/tokens/"+id+"/revoke", url.Values{})
	if revoked.Code != http.StatusSeeOther || !strings.Contains(revoked.Header().Get("Location"), "notice=revoked#token-"+id) {
		t.Fatalf("linked revoke redirect = %d %q", revoked.Code, revoked.Header().Get("Location"))
	}
	finalPage := httptest.NewRecorder()
	finalRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	finalRequest.AddCookie(ownerCookie)
	handler.ServeHTTP(finalPage, finalRequest)
	if !strings.Contains(finalPage.Body.String(), "data-status=\"revoked\"") || strings.Contains(finalPage.Body.String(), "/"+id+"/rotate") {
		t.Fatalf("revoked token page status/actions incorrect: %s", finalPage.Body.String())
	}
}

func TestHealthHandler(t *testing.T) {
	h := testServer(t)
	rec := doRequest(t, h, http.MethodGet, "/api/v1/server/healthz")
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	status, ok := body["status"].(string)
	if !ok || healthStatusCode(status) != rec.Code {
		t.Errorf("health status/code = %v/%d", body["status"], rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Error("security headers are missing")
	}
}

func TestHealthCanonicalJSONFieldOrder(t *testing.T) {
	response := healthResponse{
		Project: projectInfo{Name: "app"}, Status: "healthy", Version: "1.0.0", GoVersion: "go1.test",
		Build: buildInfo{Commit: "abc1234", Date: "2026-11-27T12:00:00Z"}, Uptime: "1m", Mode: "production",
		Timestamp: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC), Features: featureInfo{}, Checks: checksInfo{}, Stats: statsInfo{},
	}
	payload, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{`"project"`, `"status"`, `"version"`, `"go_version"`, `"build"`, `"uptime"`, `"mode"`, `"timestamp"`, `"features"`, `"checks"`, `"stats"`}
	previous := -1
	for _, key := range keys {
		position := strings.Index(string(payload), key)
		if position <= previous {
			t.Fatalf("key %s is out of canonical order in %s", key, payload)
		}
		previous = position
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"project", "status", "version", "go_version", "build", "uptime", "mode", "timestamp", "features", "checks", "stats"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("required field %q is missing", key)
		}
	}
}

func TestHealthStatusPrecedence(t *testing.T) {
	SetShuttingDown(false)
	SetMaintenanceHealth(nil)
	t.Cleanup(func() {
		SetShuttingDown(false)
		SetMaintenanceHealth(nil)
	})
	cfg := &config.ServerConfig{}
	features := featureInfo{}
	checks := checksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"}
	tests := []struct {
		name    string
		want    string
		mutate  func()
		pending bool
	}{
		{name: "healthy", want: "healthy"},
		{name: "restart required", want: "restart_required", pending: true},
		{name: "degraded", want: "degraded", mutate: func() { checks.Cache = "error" }},
		{name: "unhealthy", want: "unhealthy", mutate: func() { checks.Database = "error" }, pending: true},
		{name: "maintenance overrides unhealthy", want: "maintenance", mutate: func() { checks.Database = "error"; SetMaintenanceHealth(&MaintenanceHealthState{}) }},
		{name: "shutdown overrides maintenance", want: "shutting_down", mutate: func() { SetMaintenanceHealth(&MaintenanceHealthState{}); SetShuttingDown(true) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			checks = checksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"}
			SetMaintenanceHealth(nil)
			SetShuttingDown(false)
			if test.mutate != nil {
				test.mutate()
			}
			if got := overallHealthStatus(checks, features, cfg, test.pending); got != test.want {
				t.Fatalf("overallHealthStatus() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestHealthAPIDefaultsToJSONForCommandLineClients(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	req.Header.Set("User-Agent", "curl/8.0")
	rec := httptest.NewRecorder()
	New(&config.ServerConfig{}, "test").Handler.ServeHTTP(rec, req)
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("content type = %q, want application/json", rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Body.String(), `"status":`) {
		t.Fatalf("API command-line response is not a JSON health document: %s", rec.Body.String())
	}
}

func TestOptionalRootHealthAlias(t *testing.T) {
	cfg := &config.ServerConfig{}
	disabledSpec, err := servedOpenAPISpec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var disabledDocument struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(disabledSpec, &disabledDocument); err != nil {
		t.Fatal(err)
	}
	if _, exists := disabledDocument.Paths["/healthz"]; exists {
		t.Fatal("disabled root health alias is advertised in OpenAPI")
	}
	handler := browserTestHandler(New(cfg, "test").Handler)
	missing := httptest.NewRecorder()
	handler.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("default root health route status = %d, want %d", missing.Code, http.StatusNotFound)
	}
	cfg.Server.Healthz.Root.Enabled = true
	enabledSpec, err := servedOpenAPISpec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var enabledDocument struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(enabledSpec, &enabledDocument); err != nil {
		t.Fatal(err)
	}
	var healthOperation struct {
		OperationID string `json:"operationId"`
	}
	if err := json.Unmarshal(enabledDocument.Paths["/healthz"]["get"], &healthOperation); err != nil || healthOperation.OperationID != "getRootHealthz" {
		t.Fatalf("enabled root health OpenAPI operation = %q, error = %v", healthOperation.OperationID, err)
	}
	tools, err := mcpTools(cfg)
	if err != nil {
		t.Fatal(err)
	}
	foundRootHealthTool := false
	for _, tool := range tools {
		if tool.Name == "getRootHealthz" && tool.Path == "/healthz" {
			foundRootHealthTool = true
		}
	}
	if !foundRootHealthTool {
		t.Fatal("enabled root health alias is absent from MCP tools")
	}
	swagger := httptest.NewRecorder()
	New(cfg, "test").Handler.ServeHTTP(swagger, httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil))
	if swagger.Code != http.StatusOK || !strings.Contains(swagger.Body.String(), `"/healthz"`) || !strings.Contains(swagger.Body.String(), `"getRootHealthz"`) {
		t.Fatalf("enabled root health alias is absent from the public OpenAPI document: %d %s", swagger.Code, swagger.Body.String())
	}
	arguments, err := json.Marshal(map[string]any{"name": "getRootHealthz", "arguments": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	toolResponse := httptest.NewRecorder()
	toolRequest := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	mcpCallTool(toolResponse, toolRequest, mcpRequest{ID: json.RawMessage("1"), Params: arguments}, New(cfg, "test").Handler, cfg, nil)
	var toolPayload struct {
		Result struct {
			IsError           bool `json:"isError"`
			StructuredContent struct {
				Checks map[string]string `json:"checks"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if toolResponse.Code != http.StatusOK || json.Unmarshal(toolResponse.Body.Bytes(), &toolPayload) != nil || !toolPayload.Result.IsError || toolPayload.Result.StructuredContent.Checks["database"] != "error" {
		t.Fatalf("root health MCP tool did not dispatch to the enabled alias: %d %s", toolResponse.Code, toolResponse.Body.String())
	}
	llms := httptest.NewRecorder()
	llmsHandler(cfg).ServeHTTP(llms, httptest.NewRequest(http.MethodGet, "/llms.txt", nil))
	if llms.Code != http.StatusOK || !strings.Contains(llms.Body.String(), "http://example.com/healthz") || strings.Contains(llms.Body.String(), "/api/v1/healthz") {
		t.Fatalf("llms root health alias URL is incorrect: %d %s", llms.Code, llms.Body.String())
	}
	handler = browserTestHandler(New(cfg, "test").Handler)
	for _, accept := range []string{"application/json", "text/plain", "text/html"} {
		t.Run(accept, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			req.Header.Set("Accept", accept)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("root health status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
			}
			contentType := rec.Header().Get("Content-Type")
			if !strings.Contains(contentType, strings.Split(accept, ";")[0]) {
				t.Fatalf("root health content type = %q, want %q", contentType, accept)
			}
		})
	}
}

func TestHealthCheckLabelsUseTranslationsAndGenericFallback(t *testing.T) {
	if got := healthCheckLabel("fr", "database"); got != "Base de données" {
		t.Fatalf("French database label = %q", got)
	}
	if got := healthCheckLabel("fr", "unknown_component"); got != "Contrôle : unknown_component" {
		t.Fatalf("French fallback label = %q", got)
	}
}

func TestRequiredWellKnownFilesAllowOnlyExactOperatorOverrides(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("DATA_DIR", dataDir)
	overrideDir := filepath.Join(dataDir, "web", ".well-known")
	if err := os.MkdirAll(overrideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"security.txt", "llms.txt"} {
		body := []byte("operator supplied " + name + "\n")
		if err := os.WriteFile(filepath.Join(overrideDir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	security := httptest.NewRecorder()
	securityHandler(nil, nil).ServeHTTP(security, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if security.Code != http.StatusOK || security.Body.String() != "operator supplied security.txt\n" || security.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("security.txt override response = %d %q headers=%v", security.Code, security.Body.String(), security.Header())
	}
	llms := httptest.NewRecorder()
	llmsHandler(&config.ServerConfig{}).ServeHTTP(llms, httptest.NewRequest(http.MethodGet, "/.well-known/llms.txt", nil))
	if llms.Code != http.StatusOK || llms.Body.String() != "operator supplied llms.txt\n" || llms.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("llms.txt override response = %d %q headers=%v", llms.Code, llms.Body.String(), llms.Header())
	}
	if _, _, err := readWellKnownOverride("robots.txt"); err == nil {
		t.Fatal("unsupported well-known file was accepted as an override")
	}
}

func TestRequiredWellKnownFileOverrideRejectsSymlinks(t *testing.T) {
	dataDir := t.TempDir()
	t.Setenv("DATA_DIR", dataDir)
	overrideDir := filepath.Join(dataDir, "web", ".well-known")
	if err := os.MkdirAll(overrideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dataDir, "outside.txt")
	if err := os.WriteFile(target, []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(overrideDir, "security.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, _, err := readWellKnownOverride("security.txt"); err == nil {
		t.Fatal("symlink override was accepted")
	}
}

func TestCheckCoreHealthRequiresDatabaseAndWordList(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCoreHealth(context.Background(), store); err != nil {
		t.Fatalf("healthy core checks: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Probe(context.Background()); err == nil {
		t.Fatal("expected closed database probe to fail")
	}
	if err := CheckCoreHealth(context.Background(), store); err == nil || !strings.Contains(err.Error(), "database health check failed") {
		t.Fatalf("unavailable database check = %v", err)
	}
}

func TestHealthReportsDatabaseFailureAcrossRepresentations(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	handler := browserTestHandler(NewWithStore(&config.ServerConfig{}, "test", store).Handler, store)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	RefreshCoreHealthChecks(context.Background(), store)
	cases := []struct {
		name   string
		path   string
		accept string
		agent  string
	}{
		{name: "API JSON", path: "/api/v1/server/healthz", accept: "application/json"},
		{name: "direct API health alias", path: "/api/healthz", accept: "application/json"},
		{name: "API defaults to JSON for curl", path: "/api/v1/server/healthz", agent: "curl/8"},
		{name: "API text when requested", path: "/api/v1/server/healthz", accept: "text/plain"},
		{name: "server JSON", path: "/server/healthz", accept: "application/json"},
		{name: "server text", path: "/server/healthz", accept: "text/plain"},
		{name: "server HTML", path: "/server/healthz", accept: "text/html"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("Accept", tc.accept)
			req.Header.Set("User-Agent", tc.agent)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
			}
			if tc.accept == "text/plain" {
				want := "Database: Error"
				if strings.HasPrefix(tc.path, "/api/") {
					want = "checks.database: error"
				}
				if !strings.Contains(rec.Body.String(), want) {
					t.Errorf("response does not report database failure: %s", rec.Body.String())
				}
			} else if tc.accept != "text/html" && !strings.Contains(rec.Body.String(), `"database":"error"`) {
				t.Errorf("response does not report database failure: %s", rec.Body.String())
			}
		})
	}
}

func TestAPIRootListsMCPAndRedirectsTrailingSlash(t *testing.T) {
	handler := testServer(t)
	root := doRequest(t, handler, http.MethodGet, "/api/v1")
	var payload struct {
		Data struct {
			Endpoints []string `json:"endpoints"`
		} `json:"data"`
	}
	if root.Code != http.StatusOK || json.Unmarshal(root.Body.Bytes(), &payload) != nil {
		t.Fatalf("API root status/body = %d %s", root.Code, root.Body.String())
	}
	for _, expected := range []string{"/api/v1/server/help/mcp", "/api/v1/server/mcp"} {
		found := false
		for _, endpoint := range payload.Data.Endpoints {
			found = found || endpoint == expected
		}
		if !found {
			t.Errorf("API root endpoint list is missing %q", expected)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/", nil)
	request.Host = "public.example"
	redirect := httptest.NewRecorder()
	handler.ServeHTTP(redirect, request)
	if redirect.Code != http.StatusMovedPermanently || !strings.HasSuffix(redirect.Header().Get("Location"), "/api/v1") {
		t.Fatalf("trailing slash redirect status/location = %d %q", redirect.Code, redirect.Header().Get("Location"))
	}
}

func TestServerRenderedPageShellCoverage(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{Port: "64851", Address: "0.0.0.0", Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{Preferences: config.PrivacyCookieConfig{Enabled: true}}}, Notifications: config.NotificationsConfig{WebUI: config.WebUINotificationConfig{Position: "top-right", Duration: 3, WarningDuration: 5}}},
		WebUI:  config.WebUIConfig{Theme: "dark"},
	}
	cfg.Server.Pages.Contact = testContactPageConfig()
	handler := browserTestHandler(NewWithStore(cfg, "test", store).Handler, store)
	paths := make([]string, 0)
	for _, route := range registeredPageRoutes(cfg) {
		if route.method != http.MethodGet || !route.rendered {
			continue
		}
		path := route.path
		if strings.Contains(path, "{tracking_id}") {
			const statusToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			trackingID, err := store.CreateSecurityReport(context.Background(), []byte("0123456789abcdef0123456789abcdef"), database.SecurityReportSubmission{
				IDWindow: 1, Severity: "low", Component: "page conformance", Body: map[string]any{"summary": "test"},
				Contact: map[string]any{"email": "researcher@example.test"}, CreditPref: "no", StatusToken: statusToken,
			})
			if err != nil {
				t.Fatal(err)
			}
			path = strings.Replace(path, "{tracking_id}", trackingID, 1) + "?token=" + statusToken
		}
		paths = append(paths, path)
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.Header.Set("Accept", "text/html")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK && (path != "/server/healthz" || response.Code != http.StatusServiceUnavailable) {
				t.Fatalf("GET %s status = %d, body %s", path, response.Code, response.Body.String())
			}
			body := response.Body.String()
			if !strings.Contains(body, `<html lang="`) || !strings.Contains(body, `class="theme-dark"`) || !strings.Contains(body, `<main id="main-content" tabindex="-1"`) || !strings.Contains(body, `<h1 class="page-title" tabindex="-1">`) || strings.Count(body, "<h1") != 1 {
				t.Fatalf("GET %s does not use the single-heading shared page shell", path)
			}
			if strings.Contains(body, "{{") || strings.Contains(body, "parse page shell") {
				t.Fatalf("GET %s contains an unrendered template", path)
			}
			if !strings.Contains(body, `id="toast-container"`) || !strings.Contains(body, `data-toast-duration="3"`) || !strings.Contains(body, `data-toast-warning-duration="5"`) || !strings.Contains(body, `/branding/logo?size=200`) || !strings.Contains(body, `/favicon.ico?size=32`) {
				t.Fatalf("GET %s is missing configured toast or branding shell data", path)
			}
			if path == "/server/about" && (!strings.Contains(body, `id="about-version"`) || !strings.Contains(body, `<p>test</p>`)) {
				t.Fatalf("About page does not show the current application version: %s", body)
			}
			assertPageMarkup(t, handler, path, body)
		})
	}
	for _, test := range []struct{ theme, class string }{{"light", "theme-light"}, {"auto", "theme-auto"}} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.AddCookie(&http.Cookie{Name: "theme", Value: test.theme})
		addAcceptedPreferenceConsent(t, request)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if !strings.Contains(response.Body.String(), `class="`+test.class+`"`) {
			t.Errorf("theme %q did not render class %q", test.theme, test.class)
		}
	}
	baselineRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	baselineResponse := httptest.NewRecorder()
	handler.ServeHTTP(baselineResponse, baselineRequest)
	baselineHeader := findHTMLTag(mustParseHTML(t, baselineResponse.Body.String()), "header")
	baselineChildren := headerElementSignatures(baselineHeader)

	cfg.Server.Branding.Content = map[string]config.BrandingContent{
		"header": {Format: "html", Body: `<span id="operator-header">Operator banner</span>`},
	}
	operatorHandler := browserTestHandler(NewWithStore(cfg, "test", store).Handler, store)
	operatorResponse := httptest.NewRecorder()
	operatorHandler.ServeHTTP(operatorResponse, httptest.NewRequest(http.MethodGet, "/", nil))
	operatorHeader := findHTMLTag(mustParseHTML(t, operatorResponse.Body.String()), "header")
	operatorChildren := headerElementSignatures(operatorHeader)
	if len(operatorChildren) != len(baselineChildren)+1 || operatorChildren[len(operatorChildren)-1] != "div " {
		t.Fatalf("operator header content is not the final header child: %v", operatorChildren)
	}
	if !strings.Contains(operatorResponse.Body.String(), `<span id="operator-header">Operator banner</span>`) || !reflect.DeepEqual(operatorChildren[:len(baselineChildren)], baselineChildren) {
		t.Fatalf("operator header fragment changed or displaced shared header elements: %v", operatorChildren)
	}
	assertPageMarkup(t, operatorHandler, "/", operatorResponse.Body.String())
	for _, registered := range registeredHubPages(cfg) {
		hubPath := "/server/" + registered.hub
		hubRequest := httptest.NewRequest(http.MethodGet, hubPath, nil)
		hubRequest.Header.Set("Accept", "text/html")
		hubResponse := httptest.NewRecorder()
		handler.ServeHTTP(hubResponse, hubRequest)
		if hubResponse.Code != http.StatusOK || strings.Count(hubResponse.Body.String(), `href="`+registered.path+`"`) != 1 {
			t.Errorf("registered page %q is not linked exactly once from %q", registered.path, hubPath)
		}
	}
}

func TestAnnouncementsRenderDismissAndVaryOfflineEligibility(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Now().UTC()
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{
			Port: "64851", Address: "0.0.0.0",
			Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{Preferences: config.PrivacyCookieConfig{Enabled: true}}},
		},
		WebUI:   config.WebUIConfig{Theme: "dark"},
		Secrets: config.SecretsConfig{EncryptionKey: []byte("0123456789abcdef0123456789abcdef")},
		Web: config.WebConfig{Announcements: config.AnnouncementsConfig{Enabled: true, Messages: []config.AnnouncementItem{
			{ID: "maintenance-info", Type: "info", Title: "Notice", Message: "Work begins soon.", Start: now.Add(-time.Hour).Format(time.RFC3339), End: now.Add(time.Hour).Format(time.RFC3339)},
			{ID: "maintenance-warning", Type: "warning", Title: "Maintenance", Message: "Service may be unavailable.", Start: now.Add(-time.Hour).Format(time.RFC3339), End: now.Add(time.Hour).Format(time.RFC3339), Dismissible: true},
			{ID: "maintenance-expired", Type: "error", Title: "Expired", Message: "This notice is over.", Start: now.Add(-2 * time.Hour).Format(time.RFC3339), End: now.Add(-time.Hour).Format(time.RFC3339), Dismissible: true},
		}}},
	}
	handler := browserTestHandler(NewWithStore(cfg, "test", store).Handler, store)
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `class="site-banner site-banner-info" role="status"`) || !strings.Contains(body, `class="site-banner site-banner-warning" role="alert"`) || strings.Contains(body, "maintenance-expired") {
		t.Fatalf("active announcements were not rendered in the expected states: status=%d", response.Code)
	}
	if strings.Index(body, `href="#main-content"`) > strings.Index(body, `class="site-banner`) || strings.Index(body, `class="site-banner site-banner-info"`) > strings.Index(body, `class="site-banner site-banner-warning"`) || strings.Index(body, `class="site-banner site-banner-warning"`) > strings.Index(body, `<header class="site-header"`) {
		t.Fatal("announcement banners are not ordered after skip links and before the header")
	}
	if response.Header().Get("X-Offline-Cache") != "public" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("public page cache headers = offline:%q cache-control:%q", response.Header().Get("X-Offline-Cache"), response.Header().Get("Cache-Control"))
	}
	var csrf *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("announcement page did not issue the shared CSRF cookie")
	}

	preferences := httptest.NewRecorder()
	handler.ServeHTTP(preferences, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	if !strings.Contains(preferences.Body.String(), `data-announcement-id="maintenance-warning"`) || strings.Contains(preferences.Body.String(), `class="site-banner-dismiss"`) || strings.Count(preferences.Body.String(), `<form`) != 1 {
		t.Fatal("preferences page must show announcements without adding a dismiss form")
	}

	values := url.Values{"csrf_token": {csrf.Value}, "id": {"maintenance-warning"}, "return_to": {"/server/about?from=notice"}}
	post := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader(values.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(csrf)
	dismissed := httptest.NewRecorder()
	handler.ServeHTTP(dismissed, post)
	if dismissed.Code != http.StatusSeeOther || dismissed.Header().Get("Location") != "/server/about?from=notice" {
		t.Fatalf("dismiss response = %d, location %q", dismissed.Code, dismissed.Header().Get("Location"))
	}
	var dismissedCookie *http.Cookie
	for _, cookie := range dismissed.Result().Cookies() {
		if cookie.Name == "dismissed_announcements" {
			dismissedCookie = cookie
		}
	}
	if dismissedCookie == nil || dismissedCookie.Value != "maintenance-warning" || !dismissedCookie.HttpOnly {
		t.Fatalf("dismissal cookie = %#v", dismissedCookie)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.AddCookie(dismissedCookie)
	request.AddCookie(csrf)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), `data-announcement-id="maintenance-warning"`) || response.Header().Get("X-Offline-Cache") != "" {
		t.Fatal("dismissed or personalized page state was rendered/cached")
	}

	request = httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader(url.Values{
		"csrf_token": {csrf.Value}, "id": {"maintenance-warning"}, "return_to": {"//evil.example/"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrf)
	unsafe := httptest.NewRecorder()
	handler.ServeHTTP(unsafe, request)
	if unsafe.Code != http.StatusSeeOther || unsafe.Header().Get("Location") != "/" {
		t.Fatalf("unsafe return path was not rejected: status=%d location=%q", unsafe.Code, unsafe.Header().Get("Location"))
	}

	for _, path := range []string{"/search", "/generate", "/server/preferences", "/server/preferences/tokens", "/server/docs/graphql"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Header().Get("X-Offline-Cache") != "" {
			t.Errorf("form-bearing page %s was marked as an offline public copy", path)
		}
	}
}

func TestPageErrorShellConformance(t *testing.T) {
	handler := testServer(t)
	request := httptest.NewRequest(http.MethodGet, "/route-that-does-not-exist", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown page status = %d", response.Code)
	}
	assertPageMarkup(t, handler, "/404", response.Body.String())
	errorStore, err := database.OpenSQLite(filepath.Join(t.TempDir(), "errors.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = errorStore.Close() })
	if err := errorStore.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		status int
		key    string
	}{
		{http.StatusBadRequest, "error.invalid_request"},
		{http.StatusForbidden, "error.invalid_request"},
		{http.StatusConflict, "token.exists"},
		{http.StatusInternalServerError, "error.internal"},
		{http.StatusServiceUnavailable, "error.service_unavailable"},
	} {
		t.Run(http.StatusText(test.status), func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/error-conformance", nil)
			request.Header.Set("Accept", "text/html")
			request = request.WithContext(context.WithValue(request.Context(), csrfConfigContextKey{}, &config.ServerConfig{WebUI: config.WebUIConfig{Theme: "dark"}}))
			request = request.WithContext(context.WithValue(request.Context(), csrfStoreContextKey{}, errorStore))
			recorder := httptest.NewRecorder()
			pageError(recorder, &config.ServerConfig{WebUI: config.WebUIConfig{Theme: "dark"}}, request, test.status, test.key)
			if recorder.Code != test.status || !strings.Contains(recorder.Body.String(), `<html lang="`) || !strings.Contains(recorder.Body.String(), `class="theme-`) || !strings.Contains(recorder.Body.String(), `<main id="main-content"`) || strings.Count(recorder.Body.String(), "<h1") != 1 {
				t.Fatalf("error page status/shell mismatch: status=%d body=%s", recorder.Code, recorder.Body.String())
			}
			assertPageMarkup(t, handler, "/404", recorder.Body.String())
		})
	}
}

func TestRecoverMiddlewareReturnsNegotiatedFallback(t *testing.T) {
	for _, test := range []struct {
		name        string
		accept      string
		contentType string
		bodyHas     string
	}{
		{name: "html", accept: "text/html", contentType: "text/html; charset=utf-8", bodyHas: "500 Internal Server Error"},
		{name: "json", accept: "application/json", contentType: "application/json; charset=utf-8", bodyHas: `"error":"SERVER_ERROR"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := recoverMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("partial response"))
				panic("test panic")
			}))
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Accept", test.accept)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusInternalServerError || response.Header().Get("Content-Type") != test.contentType {
				t.Fatalf("fallback status/content type = %d %q", response.Code, response.Header().Get("Content-Type"))
			}
			if strings.Contains(response.Body.String(), "partial response") || !strings.Contains(response.Body.String(), test.bodyHas) {
				t.Fatalf("unexpected fallback response body: %s", response.Body.String())
			}
		})
	}
}

func mustParseHTML(t *testing.T, body string) *xhtml.Node {
	t.Helper()
	document, err := xhtml.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse HTML: %v", err)
	}
	return document
}

func headerElementSignatures(header *xhtml.Node) []string {
	var signatures []string
	if header == nil {
		return signatures
	}
	for child := header.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == xhtml.ElementNode {
			signatures = append(signatures, child.Data+" "+attribute(child, "class"))
		}
	}
	return signatures
}

func assertPageMarkup(t *testing.T, handler http.Handler, path, body string) {
	t.Helper()
	document, err := xhtml.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse %s HTML: %v", path, err)
	}
	bodyNode := findHTMLTag(document, "body")
	var firstElements []string
	if bodyNode != nil {
		for child := bodyNode.FirstChild; child != nil && len(firstElements) < 2; child = child.NextSibling {
			if child.Type == xhtml.ElementNode {
				firstElements = append(firstElements, child.Data+" "+attribute(child, "class")+" "+attribute(child, "href"))
			}
		}
	}
	if len(firstElements) != 2 || firstElements[0] != "a skip-link #main-content" || firstElements[1] != "a skip-link #navigation" {
		t.Errorf("%s must begin with the main-content and navigation skip links; first elements: %v", path, firstElements)
	}
	header := findHTMLTag(document, "header")
	if header == nil || !hasClass(header, "site-header") {
		t.Errorf("%s is missing the shared site header", path)
	} else {
		var headerElements []*xhtml.Node
		for child := header.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == xhtml.ElementNode {
				headerElements = append(headerElements, child)
			}
		}
		validHeader := len(headerElements) == 4 || len(headerElements) == 5
		if validHeader {
			validHeader = headerElements[0].Data == "a" && hasClass(headerElements[0], "site-brand") &&
				headerElements[1].Data == "nav" && hasClass(headerElements[1], "nav-links") &&
				headerElements[2].Data == "label" && hasClass(headerElements[2], "nav-toggle") &&
				headerElements[3].Data == "div" && hasClass(headerElements[3], "site-header-actions")
		}
		if validHeader && len(headerElements) == 5 {
			validHeader = headerElements[4].Data == "div"
		}
		if !validHeader {
			t.Errorf("%s header does not follow the shared brand, navigation, toggle, actions, and optional operator-content order", path)
		}
	}
	mainCount, h1Count, mainContainerCount := 0, 0, 0
	labels := make(map[string]bool)
	internalLinks := make([]string, 0)
	var collectLabels func(*xhtml.Node)
	collectLabels = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "label" {
			for _, attr := range node.Attr {
				if attr.Key == "for" {
					labels[attr.Val] = true
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			collectLabels(child)
		}
	}
	collectLabels(document)
	var walk func(*xhtml.Node)
	walk = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode {
			attrs := make(map[string]string, len(node.Attr))
			for _, attr := range node.Attr {
				attrs[attr.Key] = attr.Val
				if strings.EqualFold(attr.Key, "style") || strings.HasPrefix(strings.ToLower(attr.Key), "on") {
					t.Errorf("%s has forbidden inline attribute %q", path, attr.Key)
				}
			}
			switch node.Data {
			case "main":
				mainCount++
				if hasClass(node, "site-main") {
					for child := node.FirstChild; child != nil; child = child.NextSibling {
						if child.Type == xhtml.ElementNode && hasClass(child, "container") && hasClass(child, "container-md") {
							mainContainerCount++
						}
					}
				}
			case "h1":
				h1Count++
			case "label":
				if attrs["for"] != "" {
					labels[attrs["for"]] = true
				}
			case "img":
				if _, ok := attrs["alt"]; !ok {
					t.Errorf("%s has an image without alt text", path)
				}
			case "script":
				if attrs["src"] == "" && attrs["type"] != "application/ld+json" && node.FirstChild != nil {
					t.Errorf("%s has an inline executable script", path)
				}
			case "style":
				t.Errorf("%s has an inline style element", path)
			case "a":
				if href := attrs["href"]; strings.HasPrefix(href, "/") {
					internalLinks = append(internalLinks, href)
				}
			case "table":
				if !hasClassAncestor(node, "table-wrapper") {
					t.Errorf("%s has a table outside .table-wrapper", path)
				}
				hasHead := false
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					if child.Type == xhtml.ElementNode && child.Data == "thead" {
						hasHead = true
					}
				}
				if !hasHead {
					t.Errorf("%s has a table without a thead", path)
				}
			}
			if node.Data == "input" || node.Data == "select" || node.Data == "textarea" {
				if node.Data == "input" && attrs["type"] == "hidden" {
					// Hidden values do not need visible labels.
				} else if !hasAncestor(node, "label") && (attrs["id"] == "" || !labels[attrs["id"]]) {
					labels["missing:"+attrs["id"]] = true
				}
			}
			if node.Data == "form" && strings.EqualFold(attrs["method"], "post") && !formHasCSRF(node) {
				t.Errorf("%s has a POST form without csrf_token", path)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	if mainCount != 1 || h1Count != 1 {
		t.Errorf("%s has %d main elements and %d h1 elements", path, mainCount, h1Count)
	}
	if mainContainerCount != 1 {
		t.Errorf("%s has %d direct .container.container-md children in .site-main, want 1", path, mainContainerCount)
	}
	for key := range labels {
		if strings.HasPrefix(key, "missing:") && !labels[strings.TrimPrefix(key, "missing:")] {
			t.Errorf("%s has an unlabeled control id=%q", path, strings.TrimPrefix(key, "missing:"))
		}
	}
	for _, href := range internalLinks {
		parsed, err := url.Parse(href)
		if err != nil {
			t.Errorf("%s has invalid internal link %q", path, href)
			continue
		}
		target := parsed.EscapedPath()
		if parsed.RawQuery != "" {
			target += "?" + parsed.RawQuery
		}
		request := httptest.NewRequest(http.MethodGet, target, nil)
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code >= http.StatusBadRequest && (target != "/server/healthz" || response.Code != http.StatusServiceUnavailable) {
			t.Errorf("%s links to unresolved route %q (status %d)", path, href, response.Code)
		}
	}
}

func findHTMLTag(node *xhtml.Node, tag string) *xhtml.Node {
	if node.Type == xhtml.ElementNode && node.Data == tag {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findHTMLTag(child, tag); found != nil {
			return found
		}
	}
	return nil
}

func attribute(node *xhtml.Node, name string) string {
	for _, attr := range node.Attr {
		if attr.Key == name {
			return attr.Val
		}
	}
	return ""
}

func hasAncestor(node *xhtml.Node, tag string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Type == xhtml.ElementNode && parent.Data == tag {
			return true
		}
	}
	return false
}

func hasClassAncestor(node *xhtml.Node, class string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Type != xhtml.ElementNode {
			continue
		}
		for _, attr := range parent.Attr {
			if attr.Key == "class" && strings.Contains(" "+attr.Val+" ", " "+class+" ") {
				return true
			}
		}
	}
	return false
}

func formHasCSRF(form *xhtml.Node) bool {
	var found bool
	var walk func(*xhtml.Node)
	walk = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "input" {
			name, value := "", ""
			for _, attr := range node.Attr {
				if attr.Key == "name" {
					name = attr.Val
				}
				if attr.Key == "value" {
					value = attr.Val
				}
			}
			found = found || (name == "csrf_token" && value != "")
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(form)
	return found
}

func TestRobotsHandler(t *testing.T) {
	h := testServer(t)
	rec := doRequest(t, h, http.MethodGet, "/robots.txt")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Allow: /") || !strings.Contains(body, "Disallow: /admin") {
		t.Errorf("unexpected robots.txt body: %q", body)
	}
}

func TestSecurityHandler(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{Port: "64851", Address: "0.0.0.0"},
		Web:    config.WebConfig{Security: config.WebSecurityConfig{Expires: "2099-01-01T00:00:00Z"}},
		WebSecurity: config.WebSecurityConfig{
			ReportURL: "https://github.com/apimgr/wordList/security/advisories/new", CORS: "*",
		},
	}
	cfg.Server.I18N.DefaultLanguage = "es"
	cfg.Server.I18N.AvailableLanguages = []string{"en", "fr", "es"}
	cfg.Server.Contact.Security.Email = "security@example.com"
	cfg.Server.Pages.Contact = testContactPageConfig()
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	h := browserTestHandler(NewWithStore(cfg, "test", store).Handler, store)
	for _, path := range []string{"/.well-known/security.txt"} {
		rec := doRequest(t, h, http.MethodGet, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, rec.Code)
		}
		body := rec.Body.String()
		for _, expected := range []string{
			"Contact: https://github.com/apimgr/wordList/security/advisories/new",
			"Contact: http://example.com:64851/server/contact?security_id=",
			"Contact: mailto:security@example.com",
			"Preferred-Languages: es, en, fr",
			"Policy: http://example.com:64851/server/security/policy",
			"Expires: 2099-01-01T00:00:00Z",
		} {
			if !strings.Contains(body, expected) {
				t.Errorf("%s missing %q: %q", path, expected, body)
			}
		}
		if strings.Contains(body, "security@example.com") && strings.Index(body, "mailto:") < strings.Index(body, "?security_id=") {
			t.Errorf("%s contacts are not in preference order: %q", path, body)
		}
	}
	if alias := doRequest(t, h, http.MethodGet, "/security.txt"); alias.Code != http.StatusNotFound {
		t.Fatalf("noncanonical security.txt alias status = %d, want 404", alias.Code)
	}
	api := doRequest(t, h, http.MethodGet, "/api/v1/server/security")
	if api.Code != http.StatusOK {
		t.Fatalf("security API status = %d: %s", api.Code, api.Body.String())
	}
	var security struct {
		Data struct {
			Contacts  []map[string]string    `json:"contacts"`
			Expires   string                 `json:"expires"`
			PGP       map[string]interface{} `json:"pgp"`
			PolicyURL string                 `json:"policy_url"`
			ThanksURL string                 `json:"thanks_url"`
			ReportURL string                 `json:"report_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &security); err != nil {
		t.Fatal(err)
	}
	if len(security.Data.Contacts) != 3 || security.Data.Contacts[0]["type"] != "github" || security.Data.Contacts[1]["type"] != "contact_form" || security.Data.Contacts[2]["type"] != "email" {
		t.Errorf("security API contacts have invalid order: %#v", security.Data.Contacts)
	}
	if security.Data.Expires != "2099-01-01T00:00:00Z" || security.Data.PolicyURL != "http://example.com:64851/server/security/policy" || security.Data.ThanksURL != "http://example.com:64851/server/security/thanks" || security.Data.ReportURL != "http://example.com:64851/server/contact" || security.Data.PGP["available"] != false {
		t.Errorf("security API metadata is incomplete: %#v", security.Data)
	}
	html := doRequest(t, h, http.MethodGet, "/server/security")
	if html.Code != http.StatusOK || !strings.Contains(html.Body.String(), "/server/contact?security_id=") {
		t.Errorf("security page is missing the current report contact: status=%d body=%q", html.Code, html.Body.String())
	}
	contactIDStart := strings.Index(html.Body.String(), "/server/contact?security_id=")
	if contactIDStart < 0 {
		t.Fatal("security page did not render a security report contact")
	}
	contactID := strings.SplitN(html.Body.String()[contactIDStart+len("/server/contact?security_id="):], "\"", 2)[0]
	chooser := doRequest(t, h, http.MethodGet, "/server/contact?security_id="+contactID)
	if chooser.Code != http.StatusOK || strings.Contains(chooser.Body.String(), `name="vulnerability_summary"`) || !strings.Contains(chooser.Body.String(), `type=security&amp;security_id=`+contactID) {
		t.Errorf("valid security id did not enable the security chooser option: status=%d", chooser.Code)
	}
	validContact := doRequest(t, h, http.MethodGet, "/server/contact?type=security&security_id="+contactID)
	if validContact.Code != http.StatusOK || !strings.Contains(validContact.Body.String(), `name="vulnerability_summary"`) || !strings.Contains(validContact.Body.String(), `name="security_id" value="`+contactID+`"`) {
		t.Errorf("valid security id did not activate its form: status=%d body=%q", validContact.Code, validContact.Body.String())
	}
	secret, err := store.InstallationSecret(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	previousContactID := rotatingSecurityID(secret, time.Now().Unix()-172800)
	previousContact := doRequest(t, h, http.MethodGet, "/server/contact?type=security&security_id="+previousContactID)
	if previousContact.Code != http.StatusOK || !strings.Contains(previousContact.Body.String(), `name="vulnerability_summary"`) {
		t.Errorf("previous-window security id was rejected: status=%d", previousContact.Code)
	}
	invalidContact := doRequest(t, h, http.MethodGet, "/server/contact?security_id=deadbeefdeadbeef")
	if invalidContact.Code != http.StatusOK || strings.Contains(invalidContact.Body.String(), `name="vulnerability_summary"`) || strings.Contains(invalidContact.Body.String(), `name="security_id" value=`) {
		t.Errorf("invalid security id did not fall back to report mode: status=%d", invalidContact.Code)
	}
}

func TestManifestHandler(t *testing.T) {
	h := testServer(t)
	rec := doRequest(t, h, http.MethodGet, "/manifest.json")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/manifest+json" {
		t.Errorf("Content-Type = %q", ct)
	}
	var manifest struct {
		Name        string   `json:"name"`
		ShortName   string   `json:"short_name"`
		Orientation string   `json:"orientation"`
		Categories  []string `json:"categories"`
		Icons       []struct {
			Src     string `json:"src"`
			Sizes   string `json:"sizes"`
			Purpose string `json:"purpose"`
		} `json:"icons"`
		Shortcuts []struct {
			URL   string `json:"url"`
			Icons []struct {
				Src string `json:"src"`
			} `json:"icons"`
		} `json:"shortcuts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.Orientation != "any" || len(manifest.Categories) != 1 || manifest.Categories[0] != "utilities" {
		t.Errorf("manifest metadata = orientation %q, categories %v", manifest.Orientation, manifest.Categories)
	}
	if manifest.Name != "WordList API" || manifest.ShortName != "WordList API" {
		t.Errorf("manifest names = %q / %q, want IDEA app_name", manifest.Name, manifest.ShortName)
	}
	wantSizes := map[string]bool{"72x72": false, "96x96": false, "128x128": false, "144x144": false, "152x152": false, "192x192": false, "384x384": false, "512x512": false}
	maskable := map[string]bool{"192x192": false, "512x512": false}
	for _, icon := range manifest.Icons {
		iconURL, err := url.Parse(icon.Src)
		if err != nil || iconURL.Query().Get("v") != buildAssetStamp() {
			t.Errorf("manifest icon is missing the current asset stamp: %q", icon.Src)
		}
		if _, ok := wantSizes[icon.Sizes]; ok && icon.Purpose == "" {
			wantSizes[icon.Sizes] = true
		}
		if icon.Purpose == "maskable" {
			maskable[icon.Sizes] = true
		}
		asset := doRequest(t, h, http.MethodGet, icon.Src)
		if asset.Code != http.StatusOK {
			t.Errorf("manifest icon %q status = %d", icon.Src, asset.Code)
		}
	}
	for size, found := range wantSizes {
		if !found {
			t.Errorf("manifest missing regular icon size %s", size)
		}
	}
	for size, found := range maskable {
		if !found {
			t.Errorf("manifest missing maskable icon size %s", size)
		}
	}
	if len(manifest.Shortcuts) != 1 || manifest.Shortcuts[0].URL != "/server/preferences?source=shortcut" {
		t.Errorf("manifest shortcuts = %+v", manifest.Shortcuts)
	} else if len(manifest.Shortcuts[0].Icons) != 1 {
		t.Errorf("manifest shortcut icons = %+v", manifest.Shortcuts[0].Icons)
	} else {
		iconURL, err := url.Parse(manifest.Shortcuts[0].Icons[0].Src)
		if err != nil || iconURL.Query().Get("v") != buildAssetStamp() {
			t.Errorf("manifest shortcut icon is missing the current asset stamp: %q", manifest.Shortcuts[0].Icons[0].Src)
		}
		asset := doRequest(t, h, http.MethodGet, manifest.Shortcuts[0].Icons[0].Src)
		if asset.Code != http.StatusOK {
			t.Errorf("manifest shortcut icon %q status = %d", manifest.Shortcuts[0].Icons[0].Src, asset.Code)
		}
	}
}

func TestAppleStartupImages(t *testing.T) {
	h := testServer(t)
	page := doRequest(t, h, http.MethodGet, "/")
	if page.Code != http.StatusOK {
		t.Fatalf("home page status = %d", page.Code)
	}
	if !strings.Contains(page.Body.String(), `name="apple-mobile-web-app-title" content="WordList API"`) {
		t.Error("Apple web app title does not match IDEA app_name")
	}
	for _, path := range []string{"/static/splash/iphone-1179x2556.png", "/static/splash/iphone-1284x2778.png"} {
		if !strings.Contains(page.Body.String(), path) {
			t.Errorf("home page missing Apple startup image link %q", path)
		}
		asset := doRequest(t, h, http.MethodGet, path)
		if asset.Code != http.StatusOK || !strings.HasPrefix(asset.Header().Get("Content-Type"), "image/png") {
			t.Errorf("Apple startup image %q response = %d %q", path, asset.Code, asset.Header().Get("Content-Type"))
		}
	}
}

func TestOpenAPISpec(t *testing.T) {
	h := testServer(t)
	rec := doRequest(t, h, http.MethodGet, "/api/v1/server/swagger")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"openapi": "3.0.3"`) {
		t.Errorf("response is not an OpenAPI document: %q", rec.Body.String())
	}
}

func TestOpenAPISpecLocalizesRuntimeDescriptions(t *testing.T) {
	response := doRequest(t, testServer(t), http.MethodGet, "/api/v1/server/swagger?lang=es")
	if response.Code != http.StatusOK {
		t.Fatalf("localized OpenAPI status = %d, body = %q", response.Code, response.Body.String())
	}
	vary := strings.Join(response.Header().Values("Vary"), ",")
	if !strings.Contains(vary, "Accept-Language") || !strings.Contains(vary, "Cookie") {
		t.Fatalf("localized OpenAPI Vary = %q", vary)
	}
	var document struct {
		Paths map[string]struct {
			Post struct {
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Properties map[string]struct {
								Description string `json:"description"`
							} `json:"properties"`
						} `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
			} `json:"post"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	scopeDescription := document.Paths["/server/preferences/tokens"].Post.RequestBody.Content["application/json"].Schema.Properties["scope"].Description
	if scopeDescription == "" || scopeDescription == "Immutable linked-token permission scope. The primary token always has global scope." {
		t.Fatalf("runtime OpenAPI scope description was not localized: %q", scopeDescription)
	}
}

func TestGetRoutesSupportHeadAndAdvertiseMethods(t *testing.T) {
	handler := testServer(t)
	for _, path := range []string{"/api/v1/count", "/api/v1/server/preferences", "/api/v1/server/graphql"} {
		get := doRequest(t, handler, http.MethodGet, path)
		head := doRequest(t, handler, http.MethodHead, path)
		if head.Code != get.Code {
			t.Errorf("HEAD %s status = %d, GET status = %d", path, head.Code, get.Code)
		}
		if head.Body.Len() != 0 {
			t.Errorf("HEAD %s response body = %q, want empty", path, head.Body.String())
		}
		if cookies := head.Header().Values("Set-Cookie"); len(cookies) != 0 {
			t.Errorf("HEAD %s set cookies %q", path, cookies)
		}
		if head.Header().Get("Content-Type") != get.Header().Get("Content-Type") {
			t.Errorf("HEAD %s content type = %q, GET content type = %q", path, head.Header().Get("Content-Type"), get.Header().Get("Content-Type"))
		}
		getLength := get.Header().Get("Content-Length")
		if getLength == "" {
			getLength = strconv.Itoa(get.Body.Len())
		}
		if head.Header().Get("Content-Length") != getLength {
			t.Errorf("HEAD %s content length = %q, GET representation length = %q", path, head.Header().Get("Content-Length"), getLength)
		}
	}
	methodNotAllowed := doRequest(t, handler, http.MethodPatch, "/api/v1/count")
	if methodNotAllowed.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH status = %d, want %d", methodNotAllowed.Code, http.StatusMethodNotAllowed)
	}
	allow := methodNotAllowed.Header().Get("Allow")
	if !strings.Contains(allow, http.MethodGet) || !strings.Contains(allow, http.MethodHead) {
		t.Fatalf("Allow header = %q, want GET and HEAD", allow)
	}
}

func TestCORSAllowsHeadPreflight(t *testing.T) {
	h := testServer(t)
	request := httptest.NewRequest(http.MethodOptions, "/api/v1/count", nil)
	request.Header.Set("Origin", "https://client.example")
	request.Header.Set("Access-Control-Request-Method", http.MethodHead)
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, request)

	if recorder.Header().Get("Access-Control-Allow-Methods") == "" || !strings.Contains(recorder.Header().Get("Access-Control-Allow-Methods"), http.MethodHead) {
		t.Fatalf("CORS methods %q do not allow HEAD", recorder.Header().Get("Access-Control-Allow-Methods"))
	}
}

func TestCORSIncludesLearnedWildcardDomain(t *testing.T) {
	t.Setenv("DOMAIN", "")
	learnedDomains.Lock()
	learnedDomains.base = "example.com"
	learnedDomains.wildcard = "*.example.com"
	learnedDomains.window = 5 * time.Minute
	learnedDomains.minimum = 3
	learnedDomains.samples["example.com"] = map[string][]time.Time{
		"www.example.com":  {time.Now()},
		"api.example.com":  {time.Now()},
		"docs.example.com": {time.Now()},
	}
	learnedDomains.Unlock()
	t.Cleanup(clearLearnedDomains)
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		CORS:         config.CORSConfig{AllowedOrigins: []string{"https://configured.example"}},
		URLDetection: config.URLDetectionConfig{Learning: true, LiveReload: true},
	}}
	handler := New(cfg, "test").Handler
	request := httptest.NewRequest(http.MethodOptions, "/api/v1/count", nil)
	request.Header.Set("Origin", "https://shop.example.com")
	request.Header.Set("Access-Control-Request-Method", http.MethodGet)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "https://shop.example.com" {
		t.Fatalf("CORS allow origin = %q, want learned wildcard origin", got)
	}
}

func TestCORSIncludesConfiguredDomainOrigins(t *testing.T) {
	t.Setenv("DOMAIN", "example.com,www.example.com")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		CORS: config.CORSConfig{AllowedOrigins: []string{"https://configured.example"}},
	}}
	handler := New(cfg, "test").Handler
	request := httptest.NewRequest(http.MethodOptions, "/api/v1/count", nil)
	request.Header.Set("Origin", "https://www.example.com")
	request.Header.Set("Access-Control-Request-Method", http.MethodGet)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "https://www.example.com" {
		t.Fatalf("CORS allow origin = %q, want configured DOMAIN origin", got)
	}
}

func TestOpenAPISpecIncludesDirectAliases(t *testing.T) {
	data, err := servedOpenAPISpec()
	if err != nil {
		t.Fatalf("servedOpenAPISpec() error = %v", err)
	}
	var document struct {
		Paths map[string]struct {
			Servers []struct {
				URL string `json:"url"`
			} `json:"servers"`
			Get  json.RawMessage `json:"get"`
			Post json.RawMessage `json:"post"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("decode served OpenAPI: %v", err)
	}
	for path, expected := range map[string]map[string]bool{
		"/api/swagger": {"get": true},
		"/api/graphql": {"get": true, "post": true},
		"/api/healthz": {"get": true},
		"/api/mcp":     {"post": true},
		"/mcp":         {"post": true},
	} {
		item, ok := document.Paths[path]
		if !ok || len(item.Servers) != 1 || item.Servers[0].URL != "/" {
			t.Errorf("OpenAPI path %q lacks its root server override", path)
			continue
		}
		if (len(item.Get) > 0) != expected["get"] || (len(item.Post) > 0) != expected["post"] {
			t.Errorf("OpenAPI path %q methods: GET=%t POST=%t, want GET=%t POST=%t", path, len(item.Get) > 0, len(item.Post) > 0, expected["get"], expected["post"])
		}
	}
}

func TestOpenAPISpecDocumentsLinkedTokenScope(t *testing.T) {
	data, err := servedOpenAPISpec()
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]struct {
			Post struct {
				Description string `json:"description"`
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Properties map[string]struct {
								Type        string   `json:"type"`
								Enum        []string `json:"enum"`
								Default     string   `json:"default"`
								Description string   `json:"description"`
							} `json:"properties"`
						} `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
			} `json:"post"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	create := document.Paths["/server/preferences/tokens"].Post
	scope := create.RequestBody.Content["application/json"].Schema.Properties["scope"]
	if scope.Type != "string" || scope.Default != "read-write" || strings.Join(scope.Enum, ",") != "read,read-write" || !strings.Contains(scope.Description, "global scope") || !strings.Contains(create.Description, "immutable read or read-write scope") {
		t.Fatalf("linked-token OpenAPI scope = %#v; operation description %q", scope, create.Description)
	}
}

func TestOpenAPISpecDocumentsVersionedPreferencesWithoutExposingMCPTools(t *testing.T) {
	data, err := servedOpenAPISpec()
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	for path, method := range map[string]string{
		"/server/preferences":             "post",
		"/server/preferences/sync":        "get",
		"/server/preferences/sync/import": "get",
	} {
		if _, ok := document.Paths[path][method]; !ok {
			t.Errorf("OpenAPI is missing %s %s", method, path)
		}
	}
	var preferencePost struct {
		RequestBody struct {
			Content map[string]struct {
				Schema struct {
					Description          string          `json:"description"`
					AdditionalProperties json.RawMessage `json:"additionalProperties"`
				} `json:"schema"`
			} `json:"content"`
		} `json:"requestBody"`
	}
	if err := json.Unmarshal(document.Paths["/server/preferences"]["post"], &preferencePost); err != nil {
		t.Fatal(err)
	}
	requestSchema := preferencePost.RequestBody.Content["application/json"].Schema
	if len(requestSchema.AdditionalProperties) == 0 || !strings.Contains(requestSchema.Description, "wordList_pref_{key}") {
		t.Fatalf("OpenAPI preferences schema omits app-specific preference support: %#v", requestSchema)
	}
	tools, err := mcpTools()
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools {
		if strings.HasPrefix(tool.Path, "/server/preferences") {
			t.Errorf("cookie-bound preference route was exposed as MCP tool %q", tool.Name)
		}
	}
}

func TestPreferencesAPIGatesWritesUntilConsentAndReportsAppliedValues(t *testing.T) {
	handler := testServer(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"light","lang":"fr-CA","cookie_consent":"forged","consent_form":"1","consent_preferences":"on","consent_analytics":"on","ccpa_opt_out":"on"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Theme           string   `json:"theme"`
			Lang            string   `json:"lang"`
			Applied         []string `json:"applied"`
			Ignored         []string `json:"ignored"`
			ConsentRequired bool     `json:"consent_required"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || !result.OK {
		t.Fatalf("preferences API response status=%d body=%s", response.Code, response.Body.String())
	}
	if result.Data.Theme != "dark" || result.Data.Lang != "en" || len(result.Data.Applied) != 0 || !result.Data.ConsentRequired || !reflect.DeepEqual(result.Data.Ignored, []string{"cookie_consent", "lang", "theme"}) {
		t.Fatalf("unconsented preference result = %+v", result.Data)
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" || cookie.Name == "lang" {
			t.Fatalf("unconsented request wrote preference cookie %q", cookie.Name)
		}
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"light","lang":"fr-CA","cookie_consent":"forged","consent_form":"1","consent_preferences":"on","consent_analytics":"on","ccpa_opt_out":"on"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	addAcceptedPreferenceConsent(t, request)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	result = struct {
		OK   bool `json:"ok"`
		Data struct {
			Theme           string   `json:"theme"`
			Lang            string   `json:"lang"`
			Applied         []string `json:"applied"`
			Ignored         []string `json:"ignored"`
			ConsentRequired bool     `json:"consent_required"`
		} `json:"data"`
	}{}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || !result.OK {
		t.Fatalf("accepted preferences API response status=%d body=%s", response.Code, response.Body.String())
	}
	if result.Data.Theme != "light" || result.Data.Lang != "fr" || !reflect.DeepEqual(result.Data.Applied, []string{"lang", "theme"}) || !reflect.DeepEqual(result.Data.Ignored, []string{"cookie_consent"}) || result.Data.ConsentRequired {
		t.Fatalf("accepted preference result = %+v", result.Data)
	}
}

func TestPreferenceSyncImportCodesAndConsentGate(t *testing.T) {
	handler := testServer(t)
	encoded := base64.RawURLEncoding.EncodeToString([]byte("theme=light&lang=fr"))
	for _, code := range []string{encoded, base64.URLEncoding.EncodeToString([]byte("theme=light&lang=fr")), "theme=light&lang=fr", "https://example.test/server/preferences/sync/import?theme=light&lang=fr"} {
		values, ok := decodePreferenceCode(code)
		if !ok || values.Get("theme") != "light" || values.Get("lang") != "fr" {
			t.Errorf("decoded preference code %q = %v, %t", code, values, ok)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?code="+url.QueryEscape(encoded)+"&theme=dark", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var blocked struct {
		Data struct {
			Theme           string   `json:"theme"`
			Applied         []string `json:"applied"`
			Ignored         []string `json:"ignored"`
			ConsentRequired bool     `json:"consent_required"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &blocked) != nil || blocked.Data.Theme != "dark" || len(blocked.Data.Applied) != 0 || !blocked.Data.ConsentRequired || !reflect.DeepEqual(blocked.Data.Ignored, []string{"lang", "theme"}) {
		t.Fatalf("unconsented sync import status=%d body=%s data=%+v", response.Code, response.Body.String(), blocked.Data)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?code="+url.QueryEscape(encoded)+"&theme=dark", nil)
	request.Header.Set("Accept", "application/json")
	addAcceptedPreferenceConsent(t, request)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" && cookie.Value != "dark" || cookie.Name == "lang" && cookie.Value != "fr" {
			t.Errorf("direct preference parameter did not override code: %#v", cookie)
		}
	}
}

func TestPreferenceSyncExportsDefaultsWhitelistAndRoundTripsAdditively(t *testing.T) {
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{Preferences: config.PrivacyCookieConfig{Enabled: true}}}},
		WebUI:  config.WebUIConfig{Theme: "dark"},
	}
	defaults := httptest.NewRequest(http.MethodGet, "http://example.com/server/preferences/sync", nil)
	defaults.Header.Set("Accept-Language", "fr-CA,fr;q=0.9")
	defaultValues := syncValues(defaults, cfg)
	if defaultValues.Encode() != "lang=fr&theme=dark" {
		t.Fatalf("unconsented export values = %q", defaultValues.Encode())
	}
	source := httptest.NewRequest(http.MethodGet, "http://example.com/server/preferences/sync", nil)
	addAcceptedPreferenceConsent(t, source)
	for _, cookie := range []*http.Cookie{
		{Name: "theme", Value: "light"}, {Name: "lang", Value: "fr"},
		{Name: "wordList_pref_sort", Value: "alpha"}, {Name: "wordList_build", Value: "build"},
		{Name: "cookie_consent", Value: "consent"}, {Name: "ccpa_opt_out", Value: "true"},
		{Name: "csrf_token", Value: "secret"}, {Name: ownerTokenCookieName, Value: "own_secret"},
	} {
		source.AddCookie(cookie)
	}
	query := syncValues(source, cfg).Encode()
	if query != "lang=fr&theme=light&wordList_pref_sort=alpha" {
		t.Fatalf("export included a non-preference cookie or lost a preference: %q", query)
	}
	code := base64.RawURLEncoding.EncodeToString([]byte(query))
	destination := httptest.NewRequest(http.MethodGet, "http://example.com/server/preferences/sync/import", nil)
	addAcceptedPreferenceConsent(t, destination)
	destination.AddCookie(&http.Cookie{Name: "wordList_pref_existing", Value: "keep"})
	response := httptest.NewRecorder()
	result := applySyncValues(response, destination, cfg, code)
	if !reflect.DeepEqual(result.Applied, []string{"lang", "theme", "wordList_pref_sort"}) || len(result.Ignored) != 0 || result.ConsentRequired {
		t.Fatalf("round-trip apply result = %+v", result)
	}
	set := make(map[string]string)
	for _, cookie := range response.Result().Cookies() {
		set[cookie.Name] = cookie.Value
		if cookie.MaxAge < 0 {
			t.Errorf("additive import deleted cookie %q", cookie.Name)
		}
	}
	for name, value := range map[string]string{"lang": "fr", "theme": "light", "wordList_pref_sort": "alpha"} {
		if set[name] != value {
			t.Errorf("round-trip cookie %s = %q, want %q", name, set[name], value)
		}
	}
	if _, deleted := set["wordList_pref_existing"]; deleted {
		t.Fatal("import rewrote a preference absent from the shared code")
	}
}

func TestPreferenceImportDropsControlsAndNeverReportsCode(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{Preferences: config.PrivacyCookieConfig{Enabled: true}}}}}
	request := httptest.NewRequest(http.MethodGet, "http://example.com/server/preferences/sync/import?theme=dark&cookie_consent=forged&wordList_build=old&csrf_token=secret&consent_form=1&consent_preferences=on&consent_analytics=on&ccpa_opt_out=on", nil)
	addAcceptedPreferenceConsent(t, request)
	result := applySyncValues(httptest.NewRecorder(), request, cfg, strings.Repeat("x", 2049))
	if !reflect.DeepEqual(result.Applied, []string{"theme"}) || !reflect.DeepEqual(result.Ignored, []string{"cookie_consent", "wordList_build"}) || result.ConsentRequired {
		t.Fatalf("control and oversized-code handling = %+v", result)
	}
	request = httptest.NewRequest(http.MethodGet, "http://example.com/server/preferences/sync/import", nil)
	addAcceptedPreferenceConsent(t, request)
	payload := base64.RawURLEncoding.EncodeToString([]byte("theme=dark&consent_form=1&consent_preferences=on&consent_analytics=on&ccpa_opt_out=on&csrf_token=secret"))
	result = applySyncValues(httptest.NewRecorder(), request, cfg, payload)
	if !reflect.DeepEqual(result.Applied, []string{"theme"}) || len(result.Ignored) != 0 || result.ConsentRequired {
		t.Fatalf("encoded control fields were not silently excluded: %+v", result)
	}
	parameters := make(url.Values)
	for index := 0; index < 33; index++ {
		parameters.Set("wordList_pref_p"+strings.Repeat("a", index), "x")
	}
	request = httptest.NewRequest(http.MethodGet, "http://example.com/server/preferences/sync/import?"+parameters.Encode(), nil)
	addAcceptedPreferenceConsent(t, request)
	result = applySyncValues(httptest.NewRecorder(), request, cfg, "")
	if len(result.Applied) != 32 || !reflect.DeepEqual(result.Ignored, []string{"wordList_pref_p" + strings.Repeat("a", 32)}) {
		t.Fatalf("32-parameter limit was not applied deterministically: applied=%d ignored=%v", len(result.Applied), result.Ignored)
	}
}

func TestPreferenceRedirectUsesSafeSameOriginFallbacks(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851", Address: "0.0.0.0"}}
	for _, target := range []string{"//evil.example", "/\\evil.example", "/%2f%2fevil.example", "https://evil.example/path", "/search\r\nLocation: https://evil.example"} {
		request := httptest.NewRequest(http.MethodPost, "http://example.com/server/preferences/sync", strings.NewReader(url.Values{"redirect": {target}}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Referer", "http://example.com:64851/search?q=valid")
		if got := safeRedirect(cfg, request, "/"); got != "/search?q=valid" {
			t.Errorf("unsafe redirect %q did not use the same-origin Referer: %q", target, got)
		}
	}
	for _, referer := range []string{"https://evil.example/search", "http://example.com:64851/server/preferences", "http://example.com:64851/server/preferences/sync/import?code=x"} {
		request := httptest.NewRequest(http.MethodPost, "http://example.com/server/preferences/sync", nil)
		request.Header.Set("Referer", referer)
		if got := safeRedirect(cfg, request, "/server/preferences/sync"); got != "/server/preferences/sync" {
			t.Errorf("unsafe Referer %q did not use the route fallback: %q", referer, got)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "http://example.com/server/preferences/sync", strings.NewReader(url.Values{"redirect": {"/search?q=valid"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", "http://example.com:64851/server/preferences")
	if got := safeRedirect(cfg, request, "/"); got != "/search?q=valid" {
		t.Fatalf("valid explicit redirect was rejected because the Referer was unsafe: %q", got)
	}
}

func TestPreferenceResetExpiresAppCookiesAndPreservesCredentials(t *testing.T) {
	handler := testServer(t)
	csrf := "01234567890123456789012345678901"
	form := url.Values{"action": {"reset"}, "csrf_token": {csrf}}
	request := httptest.NewRequest(http.MethodPost, "https://example.com/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	request.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"})
	request.AddCookie(&http.Cookie{Name: ownerTokenViewCookieName, Value: "primary"})
	request.AddCookie(&http.Cookie{Name: "session_id", Value: "session"})
	for _, name := range []string{"theme", "lang", "wordList_pref_sort", "wordList_build", "cookie_consent", "ccpa_opt_out", "flash_notice"} {
		request.AddCookie(&http.Cookie{Name: name, Value: "value"})
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("reset status/clear-site-data = %d %q", response.Code, response.Header().Get("Clear-Site-Data"))
	}
	expired := make(map[string]*http.Cookie)
	for _, cookie := range response.Result().Cookies() {
		expired[cookie.Name] = cookie
	}
	for _, name := range []string{"theme", "lang", "wordList_pref_sort", "wordList_build", "cookie_consent", "ccpa_opt_out", "flash_notice"} {
		cookie := expired[name]
		if cookie == nil || cookie.MaxAge >= 0 || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode || !cookie.Secure {
			t.Errorf("reset did not expire noncredential cookie %q with rule 8 attributes: %#v", name, cookie)
		}
	}
	for _, name := range []string{"csrf_token", ownerTokenCookieName, ownerTokenViewCookieName, "session_id"} {
		if cookie := expired[name]; cookie != nil {
			t.Errorf("reset attempted to delete credential cookie %q: %#v", name, cookie)
		}
	}
}

func TestPreferencesPageCarriesSafeSaveAndCancelTarget(t *testing.T) {
	handler := testServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/preferences?redirect=%2Fserver%2Fabout", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `name="redirect" value="/server/about"`) || !strings.Contains(body, `href="/server/about"`) {
		t.Fatalf("preferences page omitted its safe redirect target: status=%d body=%s", response.Code, body)
	}
}

func TestAPIRandomHandler(t *testing.T) {
	h := testServer(t)

	rec := doRequest(t, h, http.MethodGet, "/api/v1/random")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var body struct {
		Data struct {
			Count int      `json:"count"`
			Words []string `json:"words"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body.Data.Count != 6 {
		t.Errorf("default count = %d, want 6", body.Data.Count)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/random/3")
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body.Data.Count != 3 {
		t.Errorf("count = %d, want 3", body.Data.Count)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/random/3.txt")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q", ct)
	}
}

func TestAPIPassphraseHandler(t *testing.T) {
	h := testServer(t)

	rec := doRequest(t, h, http.MethodGet, "/api/v1/passphrase/4?separator=_&capitalize=false")
	var body struct {
		Data struct {
			Passphrase string `json:"passphrase"`
			WordCount  int    `json:"word_count"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body.Data.WordCount != 4 {
		t.Errorf("word_count = %d, want 4", body.Data.WordCount)
	}
	if !strings.Contains(body.Data.Passphrase, "_") {
		t.Errorf("passphrase does not use custom separator: %q", body.Data.Passphrase)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/passphrase.txt")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestAPISearchHandler(t *testing.T) {
	h := testServer(t)

	all := words.All()
	if len(all) == 0 {
		t.Fatal("no words loaded")
	}
	prefix := all[0][:1]

	rec := doRequest(t, h, http.MethodGet, "/api/v1/search/"+prefix)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var body struct {
		Data struct {
			Count int `json:"count"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body.Data.Count == 0 {
		t.Error("expected search results")
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/search/"+prefix+"?mode=contains&limit=1")
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body.Data.Count > 1 {
		t.Errorf("expected limit to cap results, got %d", body.Data.Count)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/search/"+prefix+".txt")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestAPIAllWordsHandler(t *testing.T) {
	h := testServer(t)

	rec := doRequest(t, h, http.MethodGet, "/api/v1/words?page=1&limit=10")
	var body struct {
		Data struct {
			Words []string `json:"words"`
		} `json:"data"`
		Pagination struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Pages int `json:"pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(body.Data.Words) != 10 {
		t.Errorf("expected 10 words, got %d", len(body.Data.Words))
	}
	if body.Pagination.Page != 1 || body.Pagination.Limit != 10 || body.Pagination.Total < len(body.Data.Words) || body.Pagination.Pages != (body.Pagination.Total+9)/10 {
		t.Errorf("pagination = %#v", body.Pagination)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/words")
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid default-pagination JSON: %v", err)
	}
	if body.Pagination.Page != 1 || body.Pagination.Limit != 250 {
		t.Errorf("default pagination = %#v, want page 1 and limit 250", body.Pagination)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/words?limit=251")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("limit above the specification maximum returned %d", rec.Code)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/words.txt")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestJSONListRoutesUsePaginationEnvelope(t *testing.T) {
	h := testServer(t)
	for _, path := range []string{
		"/api/v1/search/a?page=2&limit=2",
		"/api/v1/letters/a?page=2&limit=2",
		"/api/v1/lengths/5?page=2&limit=2",
		"/api/v1/letters?page=2&limit=2",
	} {
		t.Run(path, func(t *testing.T) {
			rec := doRequest(t, h, http.MethodGet, path)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			var body struct {
				Pagination struct {
					Page  int `json:"page"`
					Limit int `json:"limit"`
					Total int `json:"total"`
					Pages int `json:"pages"`
				} `json:"pagination"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}
			if body.Pagination.Page != 2 || body.Pagination.Limit != 2 || body.Pagination.Pages < 1 || body.Pagination.Total < 1 {
				t.Errorf("pagination = %#v", body.Pagination)
			}
		})
	}
}

func TestAPIByLetterHandler(t *testing.T) {
	h := testServer(t)

	rec := doRequest(t, h, http.MethodGet, "/api/v1/letters/a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/letters/a.txt")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestAPIByLengthHandler(t *testing.T) {
	h := testServer(t)

	rec := doRequest(t, h, http.MethodGet, "/api/v1/lengths/5")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/lengths/notanumber")
	if !strings.Contains(rec.Body.String(), "length must be between 1 and 100") {
		t.Errorf("expected length validation error, got %q", rec.Body.String())
	}

	rec = doRequest(t, h, http.MethodGet, "/api/v1/lengths/notanumber.txt")
	if !strings.Contains(rec.Body.String(), "length must be between 1 and 100") {
		t.Errorf("expected invalid length text, got %q", rec.Body.String())
	}
}

func TestAPIStatsLettersCountHandlers(t *testing.T) {
	h := testServer(t)

	for _, path := range []string{"/api/v1/stats", "/api/v1/letters", "/api/v1/count", "/api/v1/count.txt"} {
		rec := doRequest(t, h, http.MethodGet, path)
		if rec.Code != http.StatusOK {
			t.Errorf("%s status = %d", path, rec.Code)
		}
	}
}

func TestAPISearchMissingQuery(t *testing.T) {
	h := testServer(t)
	// chi requires a non-empty path segment, so this exercises the empty-query branch indirectly
	rec := doRequest(t, h, http.MethodGet, "/api/v1/search/%20")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestWebPageHandlers(t *testing.T) {
	h := testServer(t)
	for _, path := range []string{"/", "/generate", "/search", "/server/docs/swagger", "/server/docs/graphql", "/server/about", "/server/help", "/server/privacy", "/server/terms", "/server/healthz", "/server/dpo", "/server/security", "/server/security/policy", "/server/security/thanks", "/server/help/mcp", "/server/preferences", "/server/preferences/sync", "/server/contact"} {
		rec := doRequest(t, h, http.MethodGet, path)
		if rec.Code != http.StatusOK && (path != "/server/healthz" || rec.Code != http.StatusServiceUnavailable) {
			t.Errorf("%s status = %d", path, rec.Code)
		}
	}
}

func TestMCPTransportAuthenticationAndAliases(t *testing.T) {
	handler, _ := testTokenServer(t)
	for _, path := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
			request.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Accept", "text/html")
			request.Header.Set("Mcp-Session-Id", "legacy-session")
			request.Header.Set("Last-Event-ID", "legacy-event")
			request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
			request.Header.Set("Mcp-Method", "tools/list")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
				t.Fatalf("tools/list status/content type = %d %q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			var payload struct {
				JSONRPC string `json:"jsonrpc"`
				Result  struct {
					Tools []struct {
						Name string `json:"name"`
					} `json:"tools"`
				} `json:"result"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if response.Header().Get("Mcp-Session-Id") != "" || payload.JSONRPC != "2.0" {
				t.Fatalf("MCP response echoed a legacy session or was not JSON-RPC: headers=%v jsonrpc=%q", response.Header(), payload.JSONRPC)
			}
			foundDice, foundTokenManagement := false, false
			for _, tool := range payload.Result.Tools {
				foundDice = foundDice || tool.Name == "getDiceByCode"
				foundTokenManagement = foundTokenManagement || strings.Contains(tool.Name, "PreferencesTokens") || tool.Name == "postServerMcp"
			}
			if !foundDice || foundTokenManagement {
				t.Fatalf("tools/list included expected API tools: dice=%v token-management=%v", foundDice, foundTokenManagement)
			}
		})
	}
}

func TestMCPRejectsLegacyTransportMethodsAsJSON(t *testing.T) {
	handler, _ := testTokenServer(t)
	for _, path := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		for _, method := range []string{http.MethodGet, http.MethodDelete} {
			t.Run(method+" "+path, func(t *testing.T) {
				request := httptest.NewRequest(method, path, nil)
				request.Header.Set("Accept", "text/html")
				request.Header.Set("Mcp-Session-Id", "legacy-session")
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				if response.Code != http.StatusMethodNotAllowed {
					t.Fatalf("status = %d, want 405: %s", response.Code, response.Body.String())
				}
				if response.Header().Get("Content-Type") != "application/json; charset=utf-8" || !strings.Contains(response.Body.String(), `"ok":false`) {
					t.Fatalf("method error was not canonical JSON: headers=%v body=%s", response.Header(), response.Body.String())
				}
				if response.Header().Get("Mcp-Session-Id") != "" {
					t.Fatalf("method error echoed legacy session: %v", response.Header())
				}
			})
		}
	}
}

func TestMCPRequiresJSONContentType(t *testing.T) {
	handler, _ := testTokenServer(t)
	for _, test := range []struct {
		name        string
		contentType string
		wantStatus  int
	}{
		{name: "missing", wantStatus: http.StatusUnsupportedMediaType},
		{name: "text", contentType: "text/plain", wantStatus: http.StatusUnsupportedMediaType},
		{name: "ambiguous", contentType: "text/plain; note=application/json", wantStatus: http.StatusUnsupportedMediaType},
		{name: "malformed", contentType: "application/json; charset=\"", wantStatus: http.StatusUnsupportedMediaType},
		{name: "json charset", contentType: "application/json; charset=utf-8", wantStatus: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
			request.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
			request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
			request.Header.Set("Mcp-Method", "tools/list")
			if test.contentType != "" {
				request.Header.Set("Content-Type", test.contentType)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.wantStatus, response.Body.String())
			}
			if test.wantStatus == http.StatusUnsupportedMediaType {
				if response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
					t.Errorf("unsupported media type response Content-Type = %q", response.Header().Get("Content-Type"))
				}
				var payload map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil || payload["ok"] != false {
					t.Errorf("unsupported media type response is not a canonical JSON error: %s (decode error %v)", response.Body.String(), err)
				}
			}
		})
	}
}

func TestMCPReadsProtocolVersionFromParamsMetadata(t *testing.T) {
	handler, _ := testTokenServer(t)
	for _, test := range []struct {
		name       string
		body       string
		wantStatus int
	}{
		{
			name:       "protocol metadata in params",
			body:       `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
			wantStatus: http.StatusOK,
		},
		{
			name:       "obsolete top-level protocol metadata",
			body:       `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "missing client capabilities",
			body:       `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
			wantStatus: http.StatusBadRequest,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
			request.Header.Set("Mcp-Method", "tools/list")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.wantStatus, response.Body.String())
			}
			if test.wantStatus == http.StatusOK {
				var payload struct {
					Meta map[string]map[string]string `json:"_meta"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
					t.Fatalf("decode MCP response metadata: %v", err)
				}
				serverInfo := payload.Meta["io.modelcontextprotocol/serverInfo"]
				if serverInfo["name"] != "WordList API" || serverInfo["version"] == "" {
					t.Errorf("MCP server identity metadata = %#v", serverInfo)
				}
			}
			if test.wantStatus == http.StatusBadRequest && !strings.Contains(response.Body.String(), `"code":-32020`) {
				t.Fatalf("protocol metadata validation error = %s", response.Body.String())
			}
		})
	}
}

func TestMCPRejectedRequestIsAuditedWithMCPSource(t *testing.T) {
	logDir := t.TempDir()
	logger, err := audit.Open(logDir)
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

	request := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	request.RemoteAddr = "192.0.2.10:4567"
	response := httptest.NewRecorder()
	mcpHandler(&config.ServerConfig{}, nil, nil)(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("rejected MCP method status = %d", response.Code)
	}
	if response.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("rejected MCP method Allow header = %q, want POST", response.Header().Get("Allow"))
	}

	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Event  string `json:"event"`
		Source string `json:"source"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(data), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Event != "security.suspicious_activity" || entry.Source != "mcp" {
		t.Fatalf("MCP rejection audit entry = %#v", entry)
	}
}

func TestMCPNotificationReturnsAcceptedWithoutBody(t *testing.T) {
	handler, _ := testTokenServer(t)
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"ping","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	request.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "ping")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || response.Body.Len() != 0 {
		t.Fatalf("notification status/body = %d %q", response.Code, response.Body.String())
	}
}

func TestMCPHelpAPIReflectsLiveRegistry(t *testing.T) {
	handler, _ := testTokenServer(t)
	response := doRequest(t, handler, http.MethodGet, "/api/v1/server/help/mcp")
	if response.Code != http.StatusOK {
		t.Fatalf("MCP help API status/body = %d %s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			Enabled bool     `json:"enabled"`
			URL     string   `json:"url"`
			Aliases []string `json:"aliases"`
			Tools   []struct {
				Name string `json:"name"`
			} `json:"tools"`
			Project string `json:"project"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Data.Enabled || !strings.HasSuffix(payload.Data.URL, "/api/v1/server/mcp") || len(payload.Data.Aliases) != 2 || len(payload.Data.Tools) == 0 || payload.Data.Project == "" {
		t.Fatalf("MCP help API data is incomplete: %+v", payload.Data)
	}
	found := false
	for _, tool := range payload.Data.Tools {
		found = found || tool.Name == "getDiceByCode"
	}
	if !found {
		t.Fatal("MCP help API does not reflect the MCP tool registry")
	}
}

func TestMCPHelpUsesConfiguredProjectMarkdown(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851"}}
	cfg.Server.Pages.Help.MCP = "Use **getPassphraseByCount** for a custom prompt."
	handler := browserTestHandler(New(cfg, "test").Handler)
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "<strong>getPassphraseByCount</strong>") {
		t.Fatalf("configured MCP help page status/body = %d %s", page.Code, page.Body.String())
	}
	api := doRequest(t, handler, http.MethodGet, "/api/v1/server/help/mcp")
	var payload struct {
		Data struct {
			Project string `json:"project"`
		} `json:"data"`
	}
	if api.Code != http.StatusOK || json.Unmarshal(api.Body.Bytes(), &payload) != nil || payload.Data.Project != cfg.Server.Pages.Help.MCP {
		t.Fatalf("configured MCP help API status/body = %d %s", api.Code, api.Body.String())
	}
}

func TestMCPHelpPageHasResolvedConnectionExamplesAndSections(t *testing.T) {
	handler, _ := testTokenServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil)
	request.Host = "public.example"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("MCP help page status = %d", response.Code)
	}
	body := response.Body.String()
	for _, section := range []string{`id="overview"`, `id="endpoint"`, `id="authentication"`, `id="connect"`, `id="tools"`, `id="limits"`, `id="troubleshooting"`, `id="project"`} {
		if !strings.Contains(body, section) {
			t.Errorf("MCP help page is missing section %s", section)
		}
	}
	for _, value := range []string{"http://public.example:64851/api/v1/server/mcp", "http://public.example:64851/api/mcp", "claude mcp add --transport http wordList", "Authorization: Bearer $MCP_TOKEN", "Accept: application/json, text/event-stream", "io.modelcontextprotocol/clientCapabilities", "getDiceByCode"} {
		if !strings.Contains(body, value) {
			index := strings.Index(body, "api/v1/server/mcp")
			context := "not present"
			if index >= 0 {
				start := max(0, index-80)
				end := min(len(body), index+len("api/v1/server/mcp")+24)
				context = body[start:end]
			}
			t.Errorf("MCP help page is missing live connection content %q; endpoint context: %s", value, context)
		}
	}
	if strings.Contains(body, "getPassphrase") {
		t.Fatal("MCP help page documents the sensitive passphrase operation as a tool")
	}
	if strings.Contains(body, "{url}") || strings.Contains(body, "{project_name}") {
		t.Fatal("MCP help page contains unresolved connection placeholders")
	}
	if !strings.Contains(body, `class="data-table"`) || !strings.Contains(body, `scope="col">Tool</th>`) || !strings.Contains(body, `scope="col">Description</th>`) {
		t.Fatal("MCP tool registry is missing its required table headers")
	}
	if strings.Count(body, `data-js-copy`) < 6 || strings.Count(body, `data-copy="`) < 6 {
		t.Fatal("MCP connection URLs and examples are missing copy controls")
	}
	localizedRequest := httptest.NewRequest(http.MethodGet, "/server/help/mcp?lang=es", nil)
	localizedRequest.Header.Set("Accept", "text/html")
	addAcceptedPreferenceConsent(t, localizedRequest)
	localizedResponse := httptest.NewRecorder()
	handler.ServeHTTP(localizedResponse, localizedRequest)
	localized := localizedResponse
	if !strings.Contains(localized.Body.String(), "Autenticación") {
		t.Fatal("MCP help page did not translate its section headings")
	}
}

func TestMarkdownToHTMLDisablesRawHTMLAndSanitizesLinks(t *testing.T) {
	rendered := string(markdownToHTML("**safe** <script>alert(1)</script> [bad](javascript:alert(1))"))
	if !strings.Contains(rendered, "<strong>safe</strong>") || strings.Contains(rendered, "<script") || strings.Contains(rendered, "javascript:") {
		t.Fatalf("markdown was not safely rendered: %s", rendered)
	}
}

func TestMCPToolCallDispatchesToAPI(t *testing.T) {
	handler, _ := testTokenServer(t)
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":"dice","method":"tools/call","params":{"name":"getDiceByCode","arguments":{"code":"11111"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	request.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/call")
	request.Header.Set("Mcp-Name", "getDiceByCode")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "abacus") || strings.Contains(response.Body.String(), `"isError": true`) {
		t.Fatalf("MCP tool call status/body = %d %s", response.Code, response.Body.String())
	}
}

func TestLinkedTokenScopesFilterMCPToolsAndRejectWrites(t *testing.T) {
	tools, err := mcpTools(nil)
	if err != nil {
		t.Fatal(err)
	}
	readTools := filterMCPToolsForScope(tools, false, "read")
	if len(readTools) == 0 {
		t.Fatal("read scope received no MCP tools")
	}
	for _, tool := range readTools {
		if tool.Method != http.MethodGet {
			t.Errorf("read scope received write MCP tool %q (%s)", tool.Name, tool.Method)
		}
	}
	for _, tool := range tools {
		if tool.Method != http.MethodGet {
			t.Errorf("this project exposes an ineligible write operation %q (%s)", tool.Name, tool.Method)
		}
	}
	writeCandidate := mcpTool{Name: "writeCandidate", Method: http.MethodPost}
	if filtered := filterMCPToolsForScope([]mcpTool{writeCandidate}, false, "read"); len(filtered) != 0 {
		t.Fatalf("read scope received an eligible write candidate: %#v", filtered)
	}
	operatorCandidate := mcpTool{Name: "operatorCandidate", Method: http.MethodGet, Operator: true}
	if filtered := filterMCPTools([]mcpTool{operatorCandidate}, false); len(filtered) != 0 {
		t.Fatalf("non-operator received an operator-only tool: %#v", filtered)
	}
	if filtered := filterMCPTools([]mcpTool{operatorCandidate}, true); len(filtered) != 1 || filtered[0].Name != operatorCandidate.Name {
		t.Fatalf("operator did not receive the operator-only tool: %#v", filtered)
	}
	if selected, ok := mcpToolForCaller([]mcpTool{operatorCandidate}, operatorCandidate.Name, false); ok || selected != nil {
		t.Fatalf("non-operator selected an operator-only tool: %#v, %v", selected, ok)
	}
	if selected, ok := mcpToolForCaller([]mcpTool{operatorCandidate}, operatorCandidate.Name, true); !ok || selected.Name != operatorCandidate.Name {
		t.Fatalf("operator could not select an operator-only tool: %#v, %v", selected, ok)
	}
}

func TestMCPAPIRootToolUsesCanonicalPath(t *testing.T) {
	handler, _ := testTokenServer(t)
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"getApiRoot","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	request.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/call")
	request.Header.Set("Mcp-Name", "getApiRoot")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var payload struct {
		Result struct {
			StructuredContent struct {
				Data struct {
					Service string `json:"service"`
				} `json:"data"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &payload) != nil || payload.Result.StructuredContent.Data.Service != "wordList" {
		t.Fatalf("API root MCP tool status/body = %d %s", response.Code, response.Body.String())
	}
}

func TestMCPRejectsMalformedConfiguredOperatorToken(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Secrets.Server.Token = "operator-custom-token"
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer operator-custom-token")
	if validAuthorizationToken(request, cfg, nil) || mcpOperatorToken(cfg, request) {
		t.Fatal("malformed configured operator token was accepted")
	}
}

func TestMCPAcceptsOwnerAndLinkedTokensButIgnoresCookies(t *testing.T) {
	handler, _ := testTokenServer(t)
	issue := httptest.NewRecorder()
	handler.ServeHTTP(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var primaryPayload struct {
		Data map[string]string `json:"data"`
	}
	if issue.Code != http.StatusCreated || json.Unmarshal(issue.Body.Bytes(), &primaryPayload) != nil {
		t.Fatalf("issue primary token status/body = %d %s", issue.Code, issue.Body.String())
	}
	primary := primaryPayload.Data["owner_token"]
	createLinked := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(`{"name":"mcp","expires":"7d","scope":"read"}`))
	createLinked.Header.Set("Authorization", "Bearer "+primary)
	createLinked.Header.Set("Content-Type", "application/json")
	linkedResponse := httptest.NewRecorder()
	handler.ServeHTTP(linkedResponse, createLinked)
	var linkedPayload struct {
		Data map[string]string `json:"data"`
	}
	if linkedResponse.Code != http.StatusCreated || json.Unmarshal(linkedResponse.Body.Bytes(), &linkedPayload) != nil {
		t.Fatalf("create linked token status/body = %d %s", linkedResponse.Code, linkedResponse.Body.String())
	}
	linked := linkedPayload.Data["linked_token"]
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	request.Header.Set("Authorization", "Bearer "+linked)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/list")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "getDiceByCode") {
		t.Fatalf("linked-token tools/list status/body = %d %s", response.Code, response.Body.String())
	}
	call := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"getDiceByCode","arguments":{"code":"11111"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	call.Header.Set("Authorization", "Bearer "+linked)
	call.Header.Set("Content-Type", "application/json")
	call.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	call.Header.Set("Mcp-Method", "tools/call")
	call.Header.Set("Mcp-Name", "getDiceByCode")
	callResponse := httptest.NewRecorder()
	handler.ServeHTTP(callResponse, call)
	if callResponse.Code != http.StatusOK || !strings.Contains(callResponse.Body.String(), "abacus") || strings.Contains(callResponse.Body.String(), `"isError": true`) {
		t.Fatalf("read-scoped linked-token tools/call status/body = %d %s", callResponse.Code, callResponse.Body.String())
	}
	cookieOnly := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	cookieOnly.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: primary})
	cookieOnly.Header.Set("Content-Type", "application/json")
	cookieOnly.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	cookieOnly.Header.Set("Mcp-Method", "tools/list")
	cookieResponse := httptest.NewRecorder()
	handler.ServeHTTP(cookieResponse, cookieOnly)
	if cookieResponse.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-only MCP request status = %d", cookieResponse.Code)
	}
}

func TestMCPOriginNormalization(t *testing.T) {
	for _, value := range []string{"HTTPS://Example.COM:443", "https://example.com"} {
		origin, ok := normalizeMCPOrigin(value)
		if !ok || origin != "https://example.com" {
			t.Errorf("normalizeMCPOrigin(%q) = %q, %v", value, origin, ok)
		}
	}
	for _, value := range []string{"null", "https://example.com/path", "ftp://example.com", "https://user@example.com"} {
		if origin, ok := normalizeMCPOrigin(value); ok {
			t.Errorf("normalizeMCPOrigin(%q) unexpectedly accepted %q", value, origin)
		}
	}
}

func TestMCPOriginUsesResolvedCORSAllowList(t *testing.T) {
	t.Setenv("DOMAIN", "primary.example,secondary.example")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		CORS: config.CORSConfig{AllowedOrigins: []string{"https://explicit.example"}},
	}}
	request := httptest.NewRequest(http.MethodPost, "http://request.example/mcp", nil)
	for _, origin := range []string{"https://explicit.example", "https://secondary.example"} {
		request.Header.Set("Origin", origin)
		if !mcpOriginAllowed(cfg, request) {
			t.Errorf("MCP rejected resolved CORS origin %q", origin)
		}
	}
	request.Header.Set("Origin", "https://unlisted.example")
	if mcpOriginAllowed(cfg, request) {
		t.Fatal("MCP accepted an origin outside the resolved CORS allow-list")
	}
	cfg.Server.CORS.AllowedOrigins = []string{""}
	request.Header.Set("Origin", "https://secondary.example")
	if mcpOriginAllowed(cfg, request) {
		t.Fatal("MCP accepted a DOMAIN origin after explicit CORS disablement")
	}
}

func TestMCPValidationOrderAndErrors(t *testing.T) {
	handler, _ := testTokenServer(t)
	unauthorized := httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader("not json"))
	unauthorizedResponse := httptest.NewRecorder()
	handler.ServeHTTP(unauthorizedResponse, unauthorized)
	if unauthorizedResponse.Code != http.StatusUnauthorized || unauthorizedResponse.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("unauthorized MCP status/challenge = %d %q", unauthorizedResponse.Code, unauthorizedResponse.Header().Get("WWW-Authenticate"))
	}
	malformed := httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader("not json"))
	malformed.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	malformed.Header.Set("Content-Type", "application/json")
	malformedResponse := httptest.NewRecorder()
	handler.ServeHTTP(malformedResponse, malformed)
	if malformedResponse.Code != http.StatusBadRequest || !strings.Contains(malformedResponse.Body.String(), `"ok":false`) || strings.Contains(malformedResponse.Body.String(), `"jsonrpc"`) {
		t.Fatalf("unparsed MCP request status/body = %d %s", malformedResponse.Code, malformedResponse.Body.String())
	}
	localizedInvalidShape := httptest.NewRequest(http.MethodPost, "/mcp?lang=es", strings.NewReader(`[]`))
	localizedInvalidShape.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	localizedInvalidShape.Header.Set("Content-Type", "application/json")
	localizedInvalidShape.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	localizedInvalidShape.Header.Set("Mcp-Method", "tools/list")
	localizedInvalidShapeResponse := httptest.NewRecorder()
	handler.ServeHTTP(localizedInvalidShapeResponse, localizedInvalidShape)
	var localizedError struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if localizedInvalidShapeResponse.Code != http.StatusBadRequest || json.Unmarshal(localizedInvalidShapeResponse.Body.Bytes(), &localizedError) != nil || localizedError.Error.Message != i18n.Translate("es", "error.validation") {
		t.Fatalf("localized MCP validation error = %d %q", localizedInvalidShapeResponse.Code, localizedInvalidShapeResponse.Body.String())
	}
	localizedNotification := httptest.NewRequest(http.MethodPost, "/mcp?lang=es", strings.NewReader(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"unknown_tool","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	localizedNotification.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	localizedNotification.Header.Set("Content-Type", "application/json")
	localizedNotification.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	localizedNotification.Header.Set("Mcp-Method", "tools/call")
	localizedNotification.Header.Set("Mcp-Name", "unknown_tool")
	localizedNotificationResponse := httptest.NewRecorder()
	handler.ServeHTTP(localizedNotificationResponse, localizedNotification)
	if localizedNotificationResponse.Code != http.StatusNotFound || localizedNotificationResponse.Header().Get("Content-Language") != "es" || json.Unmarshal(localizedNotificationResponse.Body.Bytes(), &localizedError) != nil || localizedError.Error.Message != i18n.Translate("es", "error.not_found") {
		t.Fatalf("localized MCP notification error = %d %v %q", localizedNotificationResponse.Code, localizedNotificationResponse.Header(), localizedNotificationResponse.Body.String())
	}
	origin := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("not json"))
	origin.Header.Set("Origin", "https://attacker.example")
	origin.Header.Set("Content-Type", "application/json")
	originResponse := httptest.NewRecorder()
	handler.ServeHTTP(originResponse, origin)
	if originResponse.Code != http.StatusForbidden {
		t.Fatalf("disallowed-origin MCP status = %d", originResponse.Code)
	}
	legacy := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	legacy.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	legacy.Header.Set("Content-Type", "application/json")
	legacyResponse := httptest.NewRecorder()
	handler.ServeHTTP(legacyResponse, legacy)
	if legacyResponse.Code != http.StatusBadRequest || !strings.Contains(legacyResponse.Body.String(), `"code":-32022`) {
		t.Fatalf("legacy initialize status/body = %d %s", legacyResponse.Code, legacyResponse.Body.String())
	}
	missingVersion := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	missingVersion.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	missingVersion.Header.Set("Content-Type", "application/json")
	missingVersion.Header.Set("Mcp-Method", "tools/list")
	missingVersionResponse := httptest.NewRecorder()
	handler.ServeHTTP(missingVersionResponse, missingVersion)
	if missingVersionResponse.Code != http.StatusBadRequest || !strings.Contains(missingVersionResponse.Body.String(), `"code":-32020`) {
		t.Fatalf("missing protocol-version header status/body = %d %s", missingVersionResponse.Code, missingVersionResponse.Body.String())
	}
	unknown := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"unknown/method","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	unknown.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	unknown.Header.Set("Content-Type", "application/json")
	unknown.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	unknown.Header.Set("Mcp-Method", "unknown/method")
	unknownResponse := httptest.NewRecorder()
	handler.ServeHTTP(unknownResponse, unknown)
	if unknownResponse.Code != http.StatusNotFound || !strings.Contains(unknownResponse.Body.String(), `"code":-32601`) {
		t.Fatalf("unknown MCP method status/body = %d %s", unknownResponse.Code, unknownResponse.Body.String())
	}
	resourceWithoutName := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"wordlist://stats","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	resourceWithoutName.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	resourceWithoutName.Header.Set("Content-Type", "application/json")
	resourceWithoutName.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	resourceWithoutName.Header.Set("Mcp-Method", "resources/read")
	resourceResponse := httptest.NewRecorder()
	handler.ServeHTTP(resourceResponse, resourceWithoutName)
	if resourceResponse.Code != http.StatusBadRequest || !strings.Contains(resourceResponse.Body.String(), `"code":-32020`) {
		t.Fatalf("resource read missing name header status/body = %d %s", resourceResponse.Code, resourceResponse.Body.String())
	}
}

func TestMCPRejectsInvalidJSONRPCRequestShapes(t *testing.T) {
	handler, _ := testTokenServer(t)
	requestBodies := []string{
		`[]`,
		`{"jsonrpc":"1.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
		`{"jsonrpc":"2.0","id":null,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
		`{"jsonrpc":"2.0","id":1,"method":2,"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":true,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`,
	}
	for _, body := range requestBodies {
		request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer adm_0123456789ABCDEFGHIJKLMNOPQRSTUV")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
		request.Header.Set("Mcp-Method", "tools/list")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"code":-32600`) {
			t.Errorf("invalid JSON-RPC request status/body = %d %s", response.Code, response.Body.String())
		}
	}
	if id := mcpID(json.RawMessage("9007199254740993")); id != json.Number("9007199254740993") {
		t.Fatalf("large MCP request ID was not preserved: %#v", id)
	}
}

func TestMCPOperationsUseMatchingRateLimitClass(t *testing.T) {
	settings := config.RateLimitConfig{
		Read:   config.RateLimitClassConfig{Requests: 11, Window: 12},
		Write:  config.RateLimitClassConfig{Requests: 21, Window: 22},
		Health: config.RateLimitClassConfig{Requests: 31, Window: 32},
	}
	tests := []struct {
		name      string
		method    string
		path      string
		protocol  string
		tool      string
		wantClass string
		wantLimit int
	}{
		{name: "ordinary read", method: http.MethodGet, path: "/dice/11111", wantClass: "read", wantLimit: 11},
		{name: "tool read", method: http.MethodPost, path: "/mcp", protocol: "tools/call", tool: "getDiceByCode", wantClass: "read", wantLimit: 11},
		{name: "health tool", method: http.MethodPost, path: "/mcp", protocol: "tools/call", tool: "getServerHealthz", wantClass: "health", wantLimit: 31},
		{name: "tools list", method: http.MethodPost, path: "/mcp", protocol: "tools/list", wantClass: "read", wantLimit: 11},
		{name: "unknown tool", method: http.MethodPost, path: "/mcp", protocol: "tools/call", tool: "unknown", wantClass: "write", wantLimit: 21},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, nil)
			request.Header.Set("Mcp-Method", test.protocol)
			if test.tool != "" {
				request.Header.Set("Mcp-Name", test.tool)
			}
			class, limits := rateLimitClass(nil, request, settings)
			if class != test.wantClass || limits.Requests != test.wantLimit {
				t.Fatalf("rateLimitClass() = %q/%d, want %q/%d", class, limits.Requests, test.wantClass, test.wantLimit)
			}
		})
	}
}

func TestMCPRequestsUseSharedRateLimitAndAuditSource(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	logDir := t.TempDir()
	logger, err := audit.Open(logDir)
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

	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Port:    "64851",
		Address: "127.0.0.1",
		RateLimit: config.RateLimitConfig{
			Read:   config.RateLimitClassConfig{Requests: 1, Window: 60},
			Write:  config.RateLimitClassConfig{Requests: 1, Window: 60},
			Health: config.RateLimitClassConfig{Requests: 1, Window: 60},
		},
	}}
	cfg.Secrets.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	handler := NewWithStore(cfg, "test", store).Handler
	requestMCP := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
		request.RemoteAddr = "192.0.2.55:3456"
		request.Header.Set("Authorization", "Bearer "+cfg.Secrets.Server.Token)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
		request.Header.Set("Mcp-Method", "tools/list")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if response := requestMCP(); response.Code != http.StatusOK {
		t.Fatalf("first MCP request status/body = %d %s", response.Code, response.Body.String())
	}
	limited := requestMCP()
	if limited.Code != http.StatusTooManyRequests || limited.Header().Get("Retry-After") == "" {
		t.Fatalf("rate-limited MCP response = %d, Retry-After=%q, body=%s", limited.Code, limited.Header().Get("Retry-After"), limited.Body.String())
	}

	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var event struct {
		Event   string         `json:"event"`
		Source  string         `json:"source"`
		Actor   audit.Actor    `json:"actor"`
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(data), &event); err != nil {
		t.Fatal(err)
	}
	if event.Event != "security.rate_limit_exceeded" || event.Source != "mcp" || event.Actor.IP != "192.0.2.55" || event.Details["endpoint"] != "/api/v1/server/mcp" || event.Details["limit"] != float64(1) {
		t.Fatalf("MCP rate-limit audit event = %#v", event)
	}
}

func TestMCPToolAnnotationsFollowHTTPMethods(t *testing.T) {
	tests := []struct {
		method      string
		readOnly    bool
		destructive bool
		idempotent  bool
	}{
		{method: http.MethodGet, readOnly: true},
		{method: http.MethodPost},
		{method: http.MethodPatch},
		{method: http.MethodPut, idempotent: true},
		{method: http.MethodDelete, destructive: true, idempotent: true},
	}
	for _, test := range tests {
		t.Run(test.method, func(t *testing.T) {
			annotations := mcpToolAnnotations(test.method)
			if annotations["readOnlyHint"] != test.readOnly || annotations["destructiveHint"] != test.destructive || annotations["idempotentHint"] != test.idempotent {
				t.Fatalf("%s annotations = %#v", test.method, annotations)
			}
		})
	}
}

func TestMCPHeaderNameDecodingAndOpenAPIToolIDs(t *testing.T) {
	decoded, ok := mcpHeaderName("=?base64?5pel5pys?=")
	if !ok || decoded != "日本" {
		t.Fatalf("mcpHeaderName() = %q, %v", decoded, ok)
	}
	for _, value := range []string{
		"=?UTF-8?Q?caf=C3=A9?=",
		"=?base64?%%%?=",
		"日本",
		" name",
		"name ",
		"line\nbreak",
	} {
		if decoded, ok := mcpHeaderName(value); ok {
			t.Errorf("mcpHeaderName(%q) accepted unsafe or noncanonical value as %q", value, decoded)
		}
	}
	tools, err := mcpTools()
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]struct{}, len(tools))
	for _, tool := range tools {
		if tool.Name == "" {
			t.Fatal("MCP tool has no OpenAPI operationId")
		}
		if tool.Operation["x-mcpEligible"] != true {
			t.Errorf("MCP tool %q lacks its route-definition eligibility marker", tool.Name)
		}
		if tool.Method == http.MethodGet && tool.Annotations["readOnlyHint"] != true {
			t.Errorf("GET MCP tool %q is not marked read-only", tool.Name)
		}
		if _, exists := names[tool.Name]; exists {
			t.Fatalf("duplicate MCP tool name %q", tool.Name)
		}
		names[tool.Name] = struct{}{}
	}
	for _, eligible := range []string{"getCount", "getDiceByCode", "getRandom", "getWords", "getServerHealthz"} {
		if _, exists := names[eligible]; !exists {
			t.Errorf("route-definition eligible operation %q is missing from MCP", eligible)
		}
	}
	for _, ineligible := range []string{"getPassphrase", "postServerContact", "getServerPreferencesSyncImport", "getServerPreferencesTokens", "postServerMcp"} {
		if _, exists := names[ineligible]; exists {
			t.Errorf("route-definition ineligible operation %q was exposed as an MCP tool", ineligible)
		}
	}
	for _, machineOnly := range []string{"checkServerAuth", "getAutodiscover"} {
		if _, exists := names[machineOnly]; exists {
			t.Errorf("machine-only operation %q was exposed as an MCP tool", machineOnly)
		}
	}
}

func TestDiceCodeAPI(t *testing.T) {
	h := testServer(t)
	rec := doRequest(t, h, http.MethodGet, "/api/v1/dice/11111")
	var result struct {
		Data struct {
			Word string `json:"word"`
		} `json:"data"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &result) != nil || result.Data.Word != "abacus" {
		t.Fatalf("dice lookup response = %d %q", rec.Code, rec.Body.String())
	}
	rec = doRequest(t, h, http.MethodGet, "/api/v1/dice/77777")
	if rec.Code != http.StatusNotFound {
		t.Errorf("invalid dice code status = %d", rec.Code)
	}
}

func TestGenerateFormAndPrivacyHeaders(t *testing.T) {
	h := testServer(t)
	get := doRequest(t, h, http.MethodGet, "/generate")
	var csrf string
	for _, cookie := range get.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie.Value
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/generate", strings.NewReader("csrf_token="+csrf+"&count=4&separator=&capitalize=false"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "51.7 bits · 4") {
		t.Fatalf("generation response = %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Error("generated passphrase response is missing privacy headers")
	}
	if !strings.Contains(rec.Body.String(), `class="code-content copy-value">`) || strings.Contains(rec.Body.String(), `data-copy="`) {
		t.Error("generated passphrase must be copied from visible text without a data-copy credential attribute")
	}

	arabicRequest := httptest.NewRequest(http.MethodPost, "/generate", strings.NewReader("csrf_token="+csrf+"&count=4&separator=&capitalize=false"))
	arabicRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	arabicRequest.Header.Set("Accept-Language", "ar")
	arabicRequest.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	arabicResponse := httptest.NewRecorder()
	h.ServeHTTP(arabicResponse, arabicRequest)
	if arabicResponse.Code != http.StatusOK || !strings.Contains(arabicResponse.Body.String(), i18n.Translate("ar", "generate.entropy_unit")) || strings.Contains(arabicResponse.Body.String(), " bits · 4") {
		t.Fatalf("Arabic generation response = %d %q", arabicResponse.Code, arabicResponse.Body.String())
	}
}

func TestGraphQLAndServiceWorkerRoutes(t *testing.T) {
	h := testServer(t)
	docsPage := doRequest(t, h, http.MethodGet, "/server/docs/graphql")
	if docsPage.Code != http.StatusOK || !strings.Contains(docsPage.Body.String(), `href="/api/v1/server/graphql"`) || !strings.Contains(docsPage.Body.String(), `data-graphiql`) || !strings.Contains(docsPage.Body.String(), `/static/js/docs-graphiql.js`) || !strings.Contains(docsPage.Body.String(), `/static/js/app.js`) || strings.Contains(docsPage.Body.String(), `data-app-script=`) || !strings.Contains(docsPage.Body.String(), `/static/vendor/graphiql/style.css`) || strings.Contains(docsPage.Body.String(), "https://unpkg.com") || strings.Contains(docsPage.Body.String(), "https://esm.sh") {
		t.Fatalf("GraphQL docs page is missing its no-JavaScript endpoint link: %d %s", docsPage.Code, docsPage.Body.String())
	}
	swaggerPage := doRequest(t, h, http.MethodGet, "/server/docs/swagger")
	if swaggerPage.Code != http.StatusOK || !strings.Contains(swaggerPage.Body.String(), `data-swagger-ui`) || !strings.Contains(swaggerPage.Body.String(), `/static/vendor/swagger-ui/swagger-ui-bundle.js`) || !strings.Contains(swaggerPage.Body.String(), `/static/vendor/swagger-ui/swagger-ui-standalone-preset.js`) || !strings.Contains(swaggerPage.Body.String(), `/static/js/docs-swagger.js`) || !strings.Contains(swaggerPage.Body.String(), `/static/js/app.js`) || !strings.Contains(swaggerPage.Body.String(), `href="/api/v1/server/swagger"`) || strings.Contains(swaggerPage.Body.String(), "https://unpkg.com") || strings.Contains(swaggerPage.Body.String(), "https://esm.sh") {
		t.Fatalf("Swagger docs page is missing its local interactive UI or no-JavaScript link: %d %s", swaggerPage.Code, swaggerPage.Body.String())
	}
	for _, path := range []string{
		"/static/js/app.js", "/static/js/docs-swagger.js", "/static/js/docs-graphiql.js",
		"/static/css/swagger-theme.css", "/static/css/graphql-theme.css",
		"/static/graphql-themes.json",
		"/static/vendor/swagger-ui/swagger-ui-bundle.js", "/static/vendor/swagger-ui/swagger-ui-standalone-preset.js",
		"/static/vendor/swagger-ui/swagger-ui.css", "/static/vendor/graphiql/graphiql-vendor.mjs", "/static/vendor/graphiql/style.css",
		"/static/vendor/graphiql/editor.worker.js", "/static/vendor/graphiql/json.worker.js", "/static/vendor/graphiql/graphql.worker.js",
	} {
		asset := doRequest(t, h, http.MethodGet, path)
		if asset.Code != http.StatusOK || strings.TrimSpace(asset.Body.String()) == "" {
			t.Errorf("interactive documentation asset %s: status=%d", path, asset.Code)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ count { count } }"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/plain")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var response struct {
		Data map[string]map[string]interface{} `json:"data"`
	}
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json; charset=utf-8" || json.Unmarshal(rec.Body.Bytes(), &response) != nil || response.Data["count"]["count"] != float64(7776) {
		t.Fatalf("GraphQL response = %d %q", rec.Code, rec.Body.String())
	}
	get := doRequest(t, h, http.MethodGet, "/api/v1/server/graphql?query=query%20Example%20%7B%20total%3A%20count%20%7B%20count%20%7D%20%7D&variables=%7B%7D&operationName=Example")
	var getResponse struct {
		Data map[string]map[string]interface{} `json:"data"`
	}
	if get.Code != http.StatusOK || json.Unmarshal(get.Body.Bytes(), &getResponse) != nil || getResponse.Data["total"]["count"] != float64(7776) {
		t.Fatalf("GraphQL GET response = %d %q", get.Code, get.Body.String())
	}
	usage := doRequest(t, h, http.MethodGet, "/api/graphql")
	if usage.Code != http.StatusOK || !strings.Contains(usage.Body.String(), "query parameter") {
		t.Fatalf("GraphQL usage response = %d %q", usage.Code, usage.Body.String())
	}
	spanishUsage := doRequest(t, h, http.MethodGet, "/api/graphql?lang=es")
	if spanishUsage.Code != http.StatusOK || !strings.Contains(spanishUsage.Body.String(), i18n.Translate("es", "graphql.errors.query_hint")) {
		t.Fatalf("localized GraphQL usage response = %d %q", spanishUsage.Code, spanishUsage.Body.String())
	}
	mutation := httptest.NewRequest(http.MethodGet, "/api/graphql?query=mutation%20%7B%20count%20%7B%20count%20%7D%20%7D", nil)
	mutationResponse := httptest.NewRecorder()
	h.ServeHTTP(mutationResponse, mutation)
	if mutationResponse.Code != http.StatusOK || !strings.Contains(mutationResponse.Body.String(), "Schema is not configured for mutations") {
		t.Fatalf("GraphQL mutation response = %d %q", mutationResponse.Code, mutationResponse.Body.String())
	}

	invalid := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ unrelated_words }"}`))
	invalid.Header.Set("Content-Type", "application/json")
	invalidResponse := httptest.NewRecorder()
	h.ServeHTTP(invalidResponse, invalid)
	var errorResponse struct {
		Data   interface{} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if invalidResponse.Code != http.StatusOK || json.Unmarshal(invalidResponse.Body.Bytes(), &errorResponse) != nil || errorResponse.Data != nil || len(errorResponse.Errors) != 1 || !strings.Contains(errorResponse.Errors[0].Message, `Cannot query field "unrelated_words"`) {
		t.Fatalf("GraphQL validation error = %d %q", invalidResponse.Code, invalidResponse.Body.String())
	}

	localizedInvalid := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql?lang=es", strings.NewReader(`{"query":"{ unrelated_words }"}`))
	localizedInvalid.Header.Set("Content-Type", "application/json")
	localizedInvalidResponse := httptest.NewRecorder()
	h.ServeHTTP(localizedInvalidResponse, localizedInvalid)
	if localizedInvalidResponse.Code != http.StatusOK || json.Unmarshal(localizedInvalidResponse.Body.Bytes(), &errorResponse) != nil || len(errorResponse.Errors) != 1 || errorResponse.Errors[0].Message != i18n.Translate("es", "graphql.errors.validation") {
		t.Fatalf("localized GraphQL validation error = %d %q", localizedInvalidResponse.Code, localizedInvalidResponse.Body.String())
	}

	introspectionRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ __schema { queryType { name } } stats { totalWords } }"}`))
	introspectionRequest.Header.Set("Content-Type", "application/json")
	introspectionResponse := httptest.NewRecorder()
	h.ServeHTTP(introspectionResponse, introspectionRequest)
	var schemaResponse struct {
		Data struct {
			Schema struct {
				QueryType struct {
					Name string `json:"name"`
				} `json:"queryType"`
			} `json:"__schema"`
			Stats struct {
				TotalWords int `json:"totalWords"`
			} `json:"stats"`
		} `json:"data"`
	}
	if introspectionResponse.Code != http.StatusOK || json.Unmarshal(introspectionResponse.Body.Bytes(), &schemaResponse) != nil || schemaResponse.Data.Schema.QueryType.Name != "Query" || schemaResponse.Data.Stats.TotalWords != 7776 {
		t.Fatalf("GraphQL introspection/schema response = %d %q", introspectionResponse.Code, introspectionResponse.Body.String())
	}

	rec = doRequest(t, h, http.MethodGet, "/sw.js")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CACHE_NAME") {
		t.Fatalf("service worker response = %d", rec.Code)
	}
}

func TestDocumentationPagesUseConfiguredAPIVersion(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Address: "0.0.0.0", Port: "64851", APIVersion: "v2", BaseURL: "/wordlist"}}
	handler := browserTestHandler(New(cfg, "test").Handler)
	for _, test := range []struct {
		path, want string
	}{
		{path: "/wordlist/server/docs/graphql", want: "/wordlist/api/v2/server/graphql"},
		{path: "/wordlist/server/docs/swagger", want: "/wordlist/api/v2/server/swagger"},
	} {
		response := doRequest(t, handler, http.MethodGet, test.path)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.want) || strings.Contains(response.Body.String(), "/api/v1/server/") {
			t.Errorf("documentation route %s did not use configured API version: status=%d body=%s", test.path, response.Code, response.Body.String())
		}
	}
}

func TestPublicNavigationUsesTheSameLinksInBothLayouts(t *testing.T) {
	handler := testServer(t)
	response := doRequest(t, handler, http.MethodGet, "/")
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("home status = %d", response.Code)
	}
	parsed, err := xhtml.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse public navigation document: %v", err)
	}
	var find func(*xhtml.Node, func(*xhtml.Node) bool) *xhtml.Node
	find = func(node *xhtml.Node, match func(*xhtml.Node) bool) *xhtml.Node {
		if node == nil {
			return nil
		}
		if match(node) {
			return node
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if found := find(child, match); found != nil {
				return found
			}
		}
		return nil
	}
	bodyNode := find(parsed, func(node *xhtml.Node) bool { return node.Type == xhtml.ElementNode && node.Data == "body" })
	if bodyNode == nil {
		t.Fatal("document does not contain body")
	}
	byID := func(id string) *xhtml.Node {
		return find(bodyNode, func(node *xhtml.Node) bool {
			if node.Type != xhtml.ElementNode {
				return false
			}
			for _, attribute := range node.Attr {
				if attribute.Key == "id" && attribute.Val == id {
					return true
				}
			}
			return false
		})
	}
	classMatch := func(class string) func(*xhtml.Node) bool {
		return func(node *xhtml.Node) bool {
			if node.Type != xhtml.ElementNode {
				return false
			}
			for _, attribute := range node.Attr {
				if attribute.Key == "class" {
					for _, candidate := range strings.Fields(attribute.Val) {
						if candidate == class {
							return true
						}
					}
				}
			}
			return false
		}
	}
	checkbox := strings.Index(body, `id="nav-toggle"`)
	header := strings.Index(body, `<header class="site-header">`)
	main := strings.Index(body, `<main id="main-content"`)
	mainEnd := strings.Index(body, `</main>`)
	panel := strings.Index(body, `<nav class="nav-panel" id="nav-panel"`)
	overlay := strings.Index(body, `class="nav-overlay"`)
	if checkbox < 0 || header < 0 || main < 0 || mainEnd < 0 || panel < 0 || overlay < 0 || checkbox >= header || header >= main || mainEnd >= panel || panel >= overlay {
		t.Fatalf("navigation checkbox, header, main, drawer and overlay are not ordered as body siblings")
	}
	for name, node := range map[string]*xhtml.Node{
		"navigation checkbox": byID("nav-toggle"),
		"header":              find(bodyNode, classMatch("site-header")),
		"main":                byID("main-content"),
		"drawer":              byID("nav-panel"),
		"overlay":             find(bodyNode, classMatch("nav-overlay")),
	} {
		if node == nil || node.Parent != bodyNode {
			t.Errorf("%s is not a direct child of body", name)
		}
	}
	navHrefs := func(nav *xhtml.Node) []string {
		var hrefs []string
		var collect func(*xhtml.Node)
		collect = func(node *xhtml.Node) {
			if node.Type == xhtml.ElementNode && node.Data == "a" && classMatch("nav-link")(node) {
				for _, attribute := range node.Attr {
					if attribute.Key == "href" {
						hrefs = append(hrefs, attribute.Val)
					}
				}
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				collect(child)
			}
		}
		collect(nav)
		return hrefs
	}
	desktopNav, drawerNav := byID("navigation"), byID("nav-panel")
	if desktopNav == nil || drawerNav == nil || !reflect.DeepEqual(navHrefs(desktopNav), navHrefs(drawerNav)) || len(navHrefs(desktopNav)) != 3 {
		t.Fatalf("desktop and drawer navigation links differ: desktop=%v drawer=%v", navHrefs(desktopNav), navHrefs(drawerNav))
	}
	if !strings.Contains(body, `class="theme-button"`) {
		t.Fatal("theme control does not use the documented theme-button component")
	}
	if !strings.Contains(body, `class="theme-toggle-form" method="post"`) || !strings.Contains(body, `name="csrf_token" value="`) {
		t.Fatal("theme control does not use the no-JavaScript CSRF-protected POST form")
	}
	script := doRequest(t, handler, http.MethodGet, "/static/js/app.js")
	for _, required := range []string{"nav-collapsed", "ResizeObserver", "event.key === \"Escape\"", "navigationPanel.inert", "navigationInput.setAttribute(\"aria-expanded\"", "panelFocusables()[0]?.focus()"} {
		if !strings.Contains(script.Body.String(), required) {
			t.Errorf("navigation enhancement is missing %q", required)
		}
	}
}

func TestPublicNavigationCurrentStateAndPreferencesHeaderException(t *testing.T) {
	handler := testServer(t)
	findByID := func(root *xhtml.Node, id string) *xhtml.Node {
		var result *xhtml.Node
		var visit func(*xhtml.Node)
		visit = func(node *xhtml.Node) {
			if result != nil || node == nil {
				return
			}
			if node.Type == xhtml.ElementNode && attribute(node, "id") == id {
				result = node
				return
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				visit(child)
			}
		}
		visit(root)
		return result
	}
	elementChildren := func(node *xhtml.Node) []*xhtml.Node {
		var children []*xhtml.Node
		if node != nil {
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				if child.Type == xhtml.ElementNode {
					children = append(children, child)
				}
			}
		}
		return children
	}
	for _, test := range []struct {
		path    string
		current string
	}{{"/", "/"}, {"/generate", "/generate"}, {"/search", "/search"}} {
		response := doRequest(t, handler, http.MethodGet, test.path)
		document, err := xhtml.Parse(strings.NewReader(response.Body.String()))
		if err != nil {
			t.Fatalf("parse %s: %v", test.path, err)
		}
		for _, id := range []string{"navigation", "nav-panel"} {
			nav := findByID(document, id)
			currentCount := 0
			var visit func(*xhtml.Node)
			visit = func(node *xhtml.Node) {
				if node.Type == xhtml.ElementNode && node.Data == "a" && hasClass(node, "nav-link") {
					classNames := strings.Fields(attribute(node, "class"))
					for _, className := range classNames {
						if className == "active" {
							t.Errorf("%s %s uses forbidden active class", test.path, id)
						}
					}
					if attribute(node, "aria-current") == "page" {
						currentCount++
						if attribute(node, "href") != test.current {
							t.Errorf("%s %s marks %q current", test.path, id, attribute(node, "href"))
						}
					}
				}
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					visit(child)
				}
			}
			if nav != nil {
				visit(nav)
			}
			if currentCount != 1 {
				t.Errorf("%s %s current-link count = %d, want 1", test.path, id, currentCount)
			}
		}
	}

	response := doRequest(t, handler, http.MethodGet, "/server/preferences")
	document, err := xhtml.Parse(strings.NewReader(response.Body.String()))
	if err != nil {
		t.Fatalf("parse preferences page: %v", err)
	}
	header := findHTMLTag(document, "header")
	var actions *xhtml.Node
	walkElements(header, func(node *xhtml.Node) {
		if hasClass(node, "site-header-actions") {
			actions = node
		}
	})
	if actions == nil || len(elementChildren(actions)) != 1 {
		t.Fatal("preferences header actions must contain only the preferences link")
	}
	link := elementChildren(actions)[0]
	if link.Data != "a" || !hasClass(link, "site-header-link") || attribute(link, "aria-label") == "" || !hasClassInTree(link, "icon") {
		t.Fatal("preferences header link must be an accessible icon-only link")
	}
	if strings.Contains(response.Body.String(), `class="theme-toggle-form"`) || !strings.Contains(response.Body.String(), `id="preferred-theme"`) {
		t.Fatal("preferences page must omit the header toggle and keep its own theme control")
	}
}

func TestTextBrowsersReceiveNoJavaScriptPages(t *testing.T) {
	handler := testServer(t)
	for _, test := range []struct {
		path       string
		wantMarkup string
	}{
		{path: "/generate", wantMarkup: `method="post" action="/generate"`},
		{path: "/server/docs/swagger", wantMarkup: `href="/api/v1/server/swagger"`},
		{path: "/server/docs/graphql", wantMarkup: `method="get" action="/api/v1/server/graphql"`},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.Header.Set("User-Agent", "Lynx/2.8.9")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		body := response.Body.String()
		withoutStructuredData := strings.ReplaceAll(body, `<script type="application/ld+json">`, "")
		if response.Code != http.StatusOK || !strings.Contains(body, test.wantMarkup) || strings.Count(body, "<main ") != 1 || strings.Contains(withoutStructuredData, "<script") || strings.Contains(body, "data-offline-title") || strings.Contains(body, "<noscript") || !strings.Contains(strings.Join(response.Header().Values("Vary"), ","), "User-Agent") {
			t.Errorf("text browser page %s = status %d, headers=%v, body=%s", test.path, response.Code, response.Header(), body)
		}
	}
	for _, userAgent := range []string{"w3m/0.5.3", "Links 2.29", "Links/2.29", "ELinks/0.18", "Browsh/1.8", "Carbonyl/0.0.0", "NetSurf/3.11"} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.Header.Set("User-Agent", userAgent)
		if !isTextBrowser(request) {
			t.Errorf("isTextBrowser(%q) = false", userAgent)
		}
	}
}

func TestServiceWorkerUpdateWaitsForUserApproval(t *testing.T) {
	handler := testServer(t)
	worker := doRequest(t, handler, http.MethodGet, "/sw.js")
	if worker.Code != http.StatusOK || !strings.Contains(worker.Body.String(), "const CACHE_VERSION = 'test'") || !strings.Contains(worker.Body.String(), "const CACHE_NAME = `wordlist-cache-${CACHE_VERSION}`") || strings.Contains(worker.Body.String(), "__PROJECT_VERSION__") || !strings.Contains(worker.Body.String(), "new URL(`${path}?v=${CACHE_VERSION}`") || !strings.Contains(worker.Body.String(), "static/css/common.css") || !strings.Contains(worker.Body.String(), "static/css/components.css") || !strings.Contains(worker.Body.String(), "static/css/public.css") || strings.Contains(worker.Body.String(), "manifest.json") || !strings.Contains(worker.Body.String(), "if (!self.registration.active) await self.skipWaiting();") || !strings.Contains(worker.Body.String(), "event.data?.type === 'SKIP_WAITING'") || !strings.Contains(worker.Body.String(), "event.data?.type === 'OFFLINE_VARIANT'") || !strings.Contains(worker.Body.String(), "offlineKey(variant, url)") || !strings.Contains(worker.Body.String(), "currentVariant(cache)") || !strings.Contains(worker.Body.String(), "await cache.put(marker, new Response(variant, {") || !strings.Contains(worker.Body.String(), "X-Offline-Variant-Updated-At") || !strings.Contains(worker.Body.String(), "deleteOfflineCopies(cache, url)") || !strings.Contains(worker.Body.String(), "NAV_TIMEOUT_MS = 8000") || !strings.Contains(worker.Body.String(), "fetchNavigation(request)") || !strings.Contains(worker.Body.String(), "offlineFallbackResponse(url)") || !strings.Contains(worker.Body.String(), "self.navigator.onLine === false") || !strings.Contains(worker.Body.String(), "http-equiv=\"refresh\" content=\"10\"") || !strings.Contains(worker.Body.String(), "strings.reload") || !strings.Contains(worker.Body.String(), "status: 504") || strings.Contains(worker.Body.String(), "__wordlist_offline_theme") {
		t.Fatalf("service worker install/update lifecycle is incorrect: %d %s", worker.Code, worker.Body.String())
	}
	developmentWorker := serviceWorkerHandler(&config.ServerConfig{Server: config.ServerSectionConfig{Mode: "development"}})
	fixtureRequest := httptest.NewRequest(http.MethodGet, "/sw.js?e2e-waiting-handover=1", nil)
	fixtureResponse := httptest.NewRecorder()
	developmentWorker.ServeHTTP(fixtureResponse, fixtureRequest)
	if fixtureResponse.Code != http.StatusOK || !strings.Contains(fixtureResponse.Body.String(), "E2E update handover fixture") {
		t.Fatalf("development E2E worker update fixture was not returned: %d", fixtureResponse.Code)
	}
	runtimeCSSStart := strings.Index(worker.Body.String(), "if (localPath === '/static/css/runtime.css')")
	staticAssetStart := strings.Index(worker.Body.String(), "if (localPath.startsWith('/static/'))")
	if runtimeCSSStart < 0 || staticAssetStart <= runtimeCSSStart || !strings.Contains(worker.Body.String()[runtimeCSSStart:staticAssetStart], "})().catch(() => new Response('', { status: 504, statusText: 'Gateway Timeout' }))") {
		t.Fatal("runtime CSS service worker branch must end with a guaranteed 504 response")
	}
	app := doRequest(t, handler, http.MethodGet, "/static/js/app.js")
	if app.Code != http.StatusOK || !strings.Contains(app.Body.String(), "controllerchange") || !strings.Contains(app.Body.String(), "waiting.postMessage({ type: \"SKIP_WAITING\" })") || !strings.Contains(app.Body.String(), "}, 5000)") || !strings.Contains(app.Body.String(), "wordList_recovered") || !strings.Contains(app.Body.String(), "document.title = pageRoot.dataset.offlineTitle") || !strings.Contains(app.Body.String(), "offline-indicator") || !strings.Contains(app.Body.String(), "offlineReload") || !strings.Contains(app.Body.String(), "updateLabels.updateAvailable") || !strings.Contains(app.Body.String(), "updateLabels.updateNow") || !strings.Contains(app.Body.String(), "updateLabels.updateLater") {
		t.Fatalf("page update approval and bounded reload behavior is missing: %d %s", app.Code, app.Body.String())
	}
	for _, name := range []string{"common.css", "components.css", "public.css"} {
		stylesheet := doRequest(t, handler, http.MethodGet, "/static/css/"+name)
		if stylesheet.Code != http.StatusOK || strings.TrimSpace(stylesheet.Body.String()) == "" {
			t.Fatalf("static stylesheet %s was not served: %d", name, stylesheet.Code)
		}
	}
	page := doRequest(t, handler, http.MethodGet, "/")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="update-notice"`) || !strings.Contains(page.Body.String(), "Update now") || !strings.Contains(page.Body.String(), `data-update-available="A new version is ready."`) || !strings.Contains(page.Body.String(), `data-update-now="Update now"`) || !strings.Contains(page.Body.String(), `data-update-later="Later"`) || !strings.Contains(page.Body.String(), `data-offline-title="Offline"`) || !strings.Contains(page.Body.String(), `data-offline-heading="You are offline"`) || !strings.Contains(page.Body.String(), `data-offline-message="This page could not be loaded and no cached copy is available. Check your connection and try again."`) || !strings.Contains(page.Body.String(), `data-offline-reload="Reload"`) || !strings.Contains(page.Body.String(), `id="offline-indicator"`) || !strings.Contains(page.Body.String(), `id="toast-container"`) || !strings.Contains(page.Body.String(), `data-toast-duration=`) || strings.Contains(page.Body.String(), `<body data-toast-`) {
		t.Fatalf("localized update controls are missing from the page shell: %d", page.Code)
	}
	commonCSS := strings.Index(page.Body.String(), "/static/css/common.css")
	componentsCSS := strings.Index(page.Body.String(), "/static/css/components.css")
	publicCSS := strings.Index(page.Body.String(), "/static/css/public.css")
	if commonCSS < 0 || componentsCSS <= commonCSS || publicCSS <= componentsCSS {
		t.Fatalf("stylesheets are missing or out of order: common=%d components=%d public=%d", commonCSS, componentsCSS, publicCSS)
	}
}

func TestPublicPageOfflineCacheMarkerVariesPreferencesAndExcludesPrivateState(t *testing.T) {
	handler := testServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Accept-Language", "fr")
	public := httptest.NewRecorder()
	handler.ServeHTTP(public, request)
	if public.Code != http.StatusOK || public.Header().Get("X-Offline-Cache") != "public" || !regexp.MustCompile(`^dark\.fr\.[a-f0-9]{16}$`).MatchString(public.Header().Get("X-Offline-Variant")) || public.Header().Get("Cache-Control") != "no-store" || !strings.Contains(strings.Join(public.Header().Values("Vary"), ","), "Cookie") || !strings.Contains(strings.Join(public.Header().Values("Vary"), ","), "Accept-Language") || !strings.Contains(public.Body.String(), `lang="fr"`) || !strings.Contains(public.Body.String(), `name="offline-variant" content="`+public.Header().Get("X-Offline-Variant")+`"`) {
		t.Fatalf("anonymous public page cache response = %d, headers=%v", public.Code, public.Header())
	}
	for _, cookie := range []*http.Cookie{{Name: "theme", Value: "light"}, {Name: "lang", Value: "fr"}, {Name: "csrf_token", Value: "csrf-token"}, {Name: "cookie_consent", Value: "consented"}} {
		request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
		request.AddCookie(cookie)
		if cookie.Name == "theme" || cookie.Name == "lang" {
			addAcceptedPreferenceConsent(t, request)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Header().Get("X-Offline-Cache") != "public" {
			t.Errorf("page with shared %s cookie was not eligible for variant caching", cookie.Name)
		}
	}
	request = httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.AddCookie(&http.Cookie{Name: "wordList_build", Value: buildAssetStamp()})
	buildCookieResponse := httptest.NewRecorder()
	handler.ServeHTTP(buildCookieResponse, request)
	if buildCookieResponse.Header().Get("X-Offline-Cache") != "public" {
		t.Error("page with the current build stamp cookie was not eligible for variant caching")
	}
	request = httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.AddCookie(&http.Cookie{Name: "wordList_build", Value: "stale-build"})
	staleBuildCookieResponse := httptest.NewRecorder()
	handler.ServeHTTP(staleBuildCookieResponse, request)
	if staleBuildCookieResponse.Header().Get("X-Offline-Cache") != "" {
		t.Error("page with a stale build stamp cookie was marked public")
	}
	for _, cookie := range []*http.Cookie{
		{Name: ownerTokenCookieName, Value: "owner-token"},
		{Name: "dismissed_announcements", Value: "maintenance-1"},
		{Name: "ccpa_opt_out", Value: "true"},
	} {
		request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Header().Get("X-Offline-Cache") != "" {
			t.Errorf("page with private/render-specific %s cookie was marked public", cookie.Name)
		}
	}
	request = httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("Authorization", "Bearer token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("X-Offline-Cache") != "" {
		t.Error("page with Authorization header was marked public")
	}
	missing := doRequest(t, handler, http.MethodGet, "/offline.html")
	if missing.Code != http.StatusNotFound {
		t.Fatalf("static offline route status = %d, want 404", missing.Code)
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	handler := newRateLimitMiddleware(1, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/", nil))
	if first.Code != http.StatusNoContent {
		t.Fatalf("first request status = %d", first.Code)
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/", nil))
	if second.Code != http.StatusTooManyRequests || second.Header().Get("Retry-After") == "" {
		t.Fatalf("second request status = %d", second.Code)
	}
}

func TestInMemoryRateLimitRejectsNewIdentitiesAtCapacity(t *testing.T) {
	now := time.Now().UTC()
	clients := make(map[string]rateWindow, 10000)
	for index := range 10000 {
		clients[strconv.Itoa(index)] = rateWindow{count: 1, start: now}
	}
	if _, _, accepted := incrementInMemoryRateLimit(clients, "overflow", now, time.Minute); accepted {
		t.Fatal("new identity was admitted after reaching the in-memory limiter capacity")
	}
	clients["expired"] = rateWindow{count: 1, start: now.Add(-2 * time.Minute)}
	delete(clients, "9999")
	if _, _, accepted := incrementInMemoryRateLimit(clients, "replacement", now, time.Minute); !accepted {
		t.Fatal("new identity was rejected after expired limiter entries were pruned")
	}
}

func TestPersistentRateLimitsUseTokenIdentityAndGlobalBurst(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := &config.ServerConfig{}
	cfg.Secrets.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	cfg.Server.RateLimit = config.RateLimitConfig{
		Read:        config.RateLimitClassConfig{Requests: 10, Window: 60},
		Write:       config.RateLimitClassConfig{Requests: 10, Window: 60},
		Health:      config.RateLimitClassConfig{Requests: 10, Window: 60},
		GlobalBurst: 1,
	}
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	firstLimiter := newDynamicRateLimitMiddleware(cfg, store)(endpoint)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/words", nil)
	request.RemoteAddr = "192.0.2.44:3456"
	request.Header.Set("Authorization", "Bearer "+cfg.Secrets.Server.Token)
	first := httptest.NewRecorder()
	firstLimiter.ServeHTTP(first, request)
	if first.Code != http.StatusNoContent {
		t.Fatalf("first token request status = %d", first.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/words", nil)
	request.RemoteAddr = "192.0.2.44:3456"
	anonymous := httptest.NewRecorder()
	firstLimiter.ServeHTTP(anonymous, request)
	if anonymous.Code != http.StatusNoContent {
		t.Fatalf("same-IP anonymous request shared token bucket: %d", anonymous.Code)
	}
	secondLimiter := newDynamicRateLimitMiddleware(cfg, store)(endpoint)
	request = httptest.NewRequest(http.MethodGet, "/api/v1/words", nil)
	request.RemoteAddr = "192.0.2.44:3456"
	request.Header.Set("Authorization", "Bearer "+cfg.Secrets.Server.Token)
	limited := httptest.NewRecorder()
	secondLimiter.ServeHTTP(limited, request)
	if limited.Code != http.StatusTooManyRequests || limited.Header().Get("Retry-After") == "" {
		t.Fatalf("persistent token global-burst response = %d, Retry-After=%q", limited.Code, limited.Header().Get("Retry-After"))
	}
}

func TestResolveClientIPUsesTrustedProxyChain(t *testing.T) {
	peer := httptest.NewRequest(http.MethodGet, "http://example.test", nil)
	peer.RemoteAddr = "203.0.113.9:8080"
	peer.Header.Set("X-Forwarded-For", "198.51.100.8, 10.0.0.4")
	untrusted := &config.ServerConfig{}
	if got, ok := resolveClientIP(untrusted, peer); !ok || got.String() != "203.0.113.9" {
		t.Fatalf("untrusted proxy header resolved to %v, %v", got, ok)
	}

	trusted := &config.ServerConfig{Server: config.ServerSectionConfig{TrustedProxies: config.TrustedProxyConfig{Additional: []string{"203.0.113.9/32"}}}}
	if got, ok := resolveClientIP(trusted, peer); !ok || got.String() != "198.51.100.8" {
		t.Fatalf("trusted X-Forwarded-For chain resolved to %v, %v", got, ok)
	}
}

func TestResolveClientIPSupportsPinnedForwardedAndIPv4MappedPeer(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://example.test", nil)
	request.RemoteAddr = "[::ffff:203.0.113.9]:8080"
	request.Header.Set("X-Forwarded-For", "192.0.2.1")
	request.Header.Set("Forwarded", `for="198.51.100.9:443";proto=https, for=10.0.0.4`)
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{TrustedProxies: config.TrustedProxyConfig{
		Additional: []string{"203.0.113.9/32"}, ClientIPHeader: "Forwarded",
	}}}
	if got, ok := resolveClientIP(cfg, request); !ok || got.String() != "198.51.100.9" {
		t.Fatalf("pinned Forwarded chain resolved to %v, %v", got, ok)
	}

	cfg.Server.TrustedProxies.Additional = nil
	request.Header.Del("Forwarded")
	if got, ok := resolveClientIP(cfg, request); !ok || got.String() != "203.0.113.9" {
		t.Fatalf("IPv4-mapped peer normalized to %v, %v", got, ok)
	}
}

func TestResolveClientIPSkipsProxyDNSLookupWithoutHeaders(t *testing.T) {
	originalLookup := lookupTrustedProxyDNS
	t.Cleanup(func() { lookupTrustedProxyDNS = originalLookup })
	lookups := 0
	lookupTrustedProxyDNS = func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		return nil, nil
	}
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{TrustedProxies: config.TrustedProxyConfig{Additional: []string{"proxy.example.test"}}}}
	request := httptest.NewRequest(http.MethodGet, "http://example.test", nil)
	request.RemoteAddr = "203.0.113.9:8080"
	if got, ok := resolveClientIP(cfg, request); !ok || got.String() != "203.0.113.9" {
		t.Fatalf("direct client IP = %v, %v", got, ok)
	}
	if lookups != 0 {
		t.Fatalf("proxy DNS lookups without forwarding headers = %d", lookups)
	}
}

func TestResolveClientIPFallsThroughInvalidAutomaticHeader(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://example.test", nil)
	request.RemoteAddr = "203.0.113.9:8080"
	request.Header.Set("X-Forwarded-For", "unknown")
	request.Header.Set("CF-Connecting-IP", "198.51.100.17")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{TrustedProxies: config.TrustedProxyConfig{Additional: []string{"203.0.113.9/32"}}}}
	if got, ok := resolveClientIP(cfg, request); !ok || got.String() != "198.51.100.17" {
		t.Fatalf("invalid X-Forwarded-For fallback = %v, %v", got, ok)
	}
}

func TestSSRCSRFAndPreferenceSave(t *testing.T) {
	h := testServer(t)
	withoutToken := doRequest(t, h, http.MethodPost, "/server/preferences")
	if withoutToken.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF token status = %d, want 403", withoutToken.Code)
	}
	page := doRequest(t, h, http.MethodGet, "/server/preferences")
	var token string
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			token = cookie.Value
			if cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
				t.Fatalf("CSRF cookie attributes = HttpOnly:%t SameSite:%d, want readable and Strict", cookie.HttpOnly, cookie.SameSite)
			}
		}
	}
	if token == "" || !strings.Contains(page.Body.String(), `name="csrf_token"`) {
		t.Fatal("preferences page did not render a CSRF token")
	}
	csrfFailure := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("csrf_token=invalid"))
	csrfFailure.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfFailure.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	csrfFailureResponse := httptest.NewRecorder()
	h.ServeHTTP(csrfFailureResponse, csrfFailure)
	if csrfFailureResponse.Code != http.StatusForbidden {
		t.Fatalf("POST with invalid CSRF status = %d, want 403", csrfFailureResponse.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("csrf_token="+token+"&theme=light&lang=fr"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	addAcceptedPreferenceConsent(t, req)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("preference save status = %d, want 303", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) < 2 {
		t.Fatalf("preference save cookies = %v, want theme and language", cookies)
	}
	for _, cookie := range cookies {
		if cookie.Name == "theme" || cookie.Name == "lang" {
			if cookie.HttpOnly {
				t.Errorf("preference cookie %q must remain readable to client code", cookie.Name)
			}
			if cookie.Secure {
				t.Errorf("untrusted X-Forwarded-Proto marked %q as secure", cookie.Name)
			}
		}
	}
}

func TestPreferenceWebWritesAreGatedByConsent(t *testing.T) {
	handler := testServer(t)
	csrf := "01234567890123456789012345678901"
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("csrf_token="+csrf+"&theme=light&lang=fr"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "consent_required=1") {
		t.Fatalf("unconsented save status/location = %d %q", response.Code, response.Header().Get("Location"))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" || cookie.Name == "lang" {
			t.Fatalf("unconsented save wrote preference cookie %q", cookie.Name)
		}
	}
	landing := httptest.NewRequest(http.MethodGet, "/?consent_required=1&theme=light&lang=fr", nil)
	landing.Header.Set("Accept-Language", "en")
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, landing)
	if !strings.Contains(page.Body.String(), `href="/server/preferences#cookie-preferences"`) || !strings.Contains(page.Body.String(), `class="theme-dark"`) || !strings.Contains(page.Body.String(), `lang="fr"`) {
		t.Fatalf("consent notice or default preferences missing from landing page: %s", page.Body.String())
	}
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == "theme" || cookie.Name == "lang" {
			t.Fatalf("unconsented language/theme query wrote %q", cookie.Name)
		}
	}
}

func TestPreferenceWebSaveAndSyncNeverRejectEmptyOrBadInput(t *testing.T) {
	handler := testServer(t)
	csrf := "01234567890123456789012345678901"
	for _, test := range []struct {
		path string
		body url.Values
		want string
	}{
		{path: "/server/preferences", body: url.Values{"csrf_token": {csrf}}, want: "/"},
		{path: "/server/preferences/sync", body: url.Values{"csrf_token": {csrf}, "code": {"not-a-code"}}, want: "/server/preferences/sync"},
	} {
		request := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(test.body.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusSeeOther || response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" || !strings.HasSuffix(response.Header().Get("Location"), test.want) {
			t.Errorf("web preference route %s status/body/cache/location = %d/%q/%q/%q", test.path, response.Code, response.Body.String(), response.Header().Get("Cache-Control"), response.Header().Get("Location"))
		}
	}
}

func TestCSRFAcceptsHeaderToken(t *testing.T) {
	_, store := testTokenServer(t)
	secret, _, err := store.HMACSecretsForValidation(context.Background(), "csrf_token_secret", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{7}, 32)
	token := base64.RawURLEncoding.EncodeToString(append(nonce, csrfTokenMAC(secret, "", nonce)...))
	req := httptest.NewRequest(http.MethodPost, "/server/preferences", nil)
	req = req.WithContext(context.WithValue(req.Context(), csrfStoreContextKey{}, store))
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	req.Header.Set("X-CSRF-Token", token)
	if !csrfValid(req) {
		t.Fatal("valid X-CSRF-Token header was rejected")
	}
}

func TestContactNoIndexAndCaptcha(t *testing.T) {
	rec := doRequest(t, testServer(t), http.MethodGet, "/server/contact?type=abuse")
	if rec.Code != http.StatusOK {
		t.Fatalf("contact status = %d", rec.Code)
	}
	if rec.Header().Get("X-Robots-Tag") != "noindex, nofollow" || !strings.Contains(rec.Body.String(), `name="captcha_answer"`) || !strings.Contains(rec.Body.String(), `name="form_token" value="`) {
		t.Fatal("contact form missing noindex or captcha controls")
	}
	if strings.Contains(rec.Body.String(), `name="copyrighted_work"`) || strings.Contains(rec.Body.String(), `name="request_kind"`) {
		t.Fatal("abuse form rendered fields for another report type")
	}
	if strings.Contains(rec.Body.String(), `name="security_id"`) {
		t.Fatal("abuse form rendered the security-only identifier")
	}
}

func TestContactAPIProvidesCaptchaAndSignedFormToken(t *testing.T) {
	handler, _ := testTokenServer(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "wordList-test/1.0")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			FormToken string            `json:"form_token"`
			Captcha   map[string]string `json:"captcha"`
			Types     []string          `json:"types"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !payload.OK || payload.Data.FormToken == "" || payload.Data.Captcha["captcha_id"] == "" || payload.Data.Captcha["question"] == "" || len(payload.Data.Types) != 3 {
		t.Fatalf("contact API form response = status %d, %#v", response.Code, payload)
	}
}

func TestContactAPIRejectsDuplicateJSONFields(t *testing.T) {
	handler, _ := testTokenServer(t)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(`{"step":"submit","step":"confirm"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("duplicate JSON field response = %d, %s", response.Code, response.Body.String())
	}
}

func TestContactAPISubmitsReviewAndConfirmsEncryptedSecurityReport(t *testing.T) {
	handler, store := testTokenServer(t)
	secret, err := store.InstallationSecret(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	securityID := rotatingSecurityID(secret, time.Now().Unix())
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact?security_id="+securityID, nil)
	get.Header.Set("Accept", "application/json")
	get.Header.Set("User-Agent", "wordList-test/1.0")
	getResponse := httptest.NewRecorder()
	handler.ServeHTTP(getResponse, get)
	var form struct {
		Data struct {
			FormToken string            `json:"form_token"`
			Captcha   map[string]string `json:"captcha"`
			Types     []string          `json:"types"`
			Fields    []map[string]any  `json:"fields"`
		} `json:"data"`
	}
	if getResponse.Code != http.StatusOK || json.Unmarshal(getResponse.Body.Bytes(), &form) != nil {
		t.Fatalf("contact API GET status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
	if len(form.Data.Types) != 4 || form.Data.Captcha["captcha_id"] == "" || len(form.Data.Fields) == 0 {
		t.Fatalf("contact API metadata is incomplete: %#v", form.Data)
	}
	formToken, err := issueContactFormToken(context.Background(), store, time.Now().Add(-4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	setContactChallengeAnswer(t, store, form.Data.Captcha["captcha_id"], "42")
	values := map[string]interface{}{
		"type": "security", "security_id": securityID, "name": "Researcher", "email": "researcher@example.com",
		"component": "API", "endpoint": "/api/v1/private", "severity": "high",
		"vulnerability_summary": "Authorization bypass", "steps": "1. Send a request", "impact": "Private data may be exposed.",
		"suggested_fix": "", "cve_requested": false, "timeline_days": 90, "credit_preference": "no",
		"coordinated_disclosure": true, "form_token": formToken, "captcha_id": form.Data.Captcha["captcha_id"], "captcha_answer": "42",
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	post := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(encoded))
	post.Header.Set("Content-Type", "application/json")
	post.Header.Set("Accept", "application/json")
	post.Header.Set("User-Agent", "wordList-test/1.0")
	postResponse := httptest.NewRecorder()
	handler.ServeHTTP(postResponse, post)
	var review struct {
		Data struct {
			Review      map[string]string `json:"review"`
			ReviewToken string            `json:"review_token"`
		} `json:"data"`
	}
	if postResponse.Code != http.StatusOK || json.Unmarshal(postResponse.Body.Bytes(), &review) != nil || review.Data.ReviewToken == "" || review.Data.Review["email"] != "researcher@example.com" {
		t.Fatalf("contact API submit status=%d body=%s", postResponse.Code, postResponse.Body.String())
	}
	time.Sleep(contactReviewMinimumAge + 100*time.Millisecond)
	values["step"] = "confirm"
	values["review_token"] = review.Data.ReviewToken
	values["confirmed"] = true
	encoded, err = json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	confirm := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(encoded))
	confirm.Header.Set("Content-Type", "application/json")
	confirm.Header.Set("Accept", "application/json")
	confirm.Header.Set("User-Agent", "wordList-test/1.0")
	confirmResponse := httptest.NewRecorder()
	handler.ServeHTTP(confirmResponse, confirm)
	var confirmation struct {
		Data struct {
			TrackingID string `json:"tracking_id"`
		} `json:"data"`
	}
	if confirmResponse.Code != http.StatusOK || json.Unmarshal(confirmResponse.Body.Bytes(), &confirmation) != nil || !strings.HasPrefix(confirmation.Data.TrackingID, "sec_") {
		t.Fatalf("contact API confirm status=%d body=%s", confirmResponse.Code, confirmResponse.Body.String())
	}
	var reports int
	if err := store.ReadDB().QueryRow(`SELECT COUNT(*) FROM security_reports`).Scan(&reports); err != nil {
		t.Fatal(err)
	}
	if reports != 1 {
		t.Fatalf("API confirmed report count = %d, want 1", reports)
	}
}

func TestContactHeadDoesNotCreateChallengeOrCookies(t *testing.T) {
	handler, store := testTokenServer(t)
	var before int
	if err := store.ReadDB().QueryRow(`SELECT COUNT(*) FROM captcha_challenges`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/server/contact?type=privacy", "/api/v1/server/contact"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodHead, path, nil))
		if response.Code != http.StatusOK || response.Body.Len() != 0 {
			t.Errorf("HEAD %s status/body = %d/%q", path, response.Code, response.Body.String())
		}
		if cookies := response.Header().Values("Set-Cookie"); len(cookies) != 0 {
			t.Errorf("HEAD %s set cookies %q", path, cookies)
		}
	}
	var after int
	if err := store.ReadDB().QueryRow(`SELECT COUNT(*) FROM captcha_challenges`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("HEAD contact requests created %d CAPTCHA challenges", after-before)
	}
}

func TestContactRejectsInvalidFormTokenAndRendersFreshOne(t *testing.T) {
	handler := testServer(t)
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/server/contact?type=abuse", nil))
	var csrf *http.Cookie
	for _, cookie := range get.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("contact page did not issue CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf.Value}, "form_token": {"forged"}, "type": {"abuse"}}
	post := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "http://example.com:64851")
	post.AddCookie(csrf)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, post)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `name="reported_url"`) || !strings.Contains(response.Body.String(), `name="form_token" value="`) {
		t.Fatalf("invalid form token response status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestContactSubmitRendersSignedReviewWithoutAcceptingReport(t *testing.T) {
	handler, store := testTokenServer(t)
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/server/contact?type=privacy", nil))
	var csrf *http.Cookie
	for _, cookie := range get.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("contact page did not issue CSRF cookie")
	}
	token, err := issueContactFormToken(context.Background(), store, time.Now().Add(-4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	captchaID := contactHiddenValue(get.Body.String(), "captcha_id")
	if captchaID == "" {
		t.Fatal("privacy contact form did not render a CAPTCHA ID")
	}
	setContactChallengeAnswer(t, store, captchaID, "42")
	form := url.Values{
		"csrf_token": {csrf.Value}, "form_token": {token}, "type": {"privacy"}, "name": {"Researcher"},
		"email": {"researcher@example.com"}, "request_kind": {"access"}, "subject": {"Privacy request"},
		"message": {"Please provide my data."}, "captcha_id": {captchaID}, "captcha_answer": {"42"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com:64851")
	request.AddCookie(csrf)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `class="section-card contact-review contact-review-panel"`) || !strings.Contains(response.Body.String(), `name="review_token"`) || strings.Contains(response.Body.String(), "contact form is unavailable") {
		t.Fatalf("contact submit review status=%d body=%s", response.Code, response.Body.String())
	}
	var reports int
	if err := store.ReadDB().QueryRow(`SELECT COUNT(*) FROM security_reports`).Scan(&reports); err != nil {
		t.Fatal(err)
	}
	if reports != 0 {
		t.Fatalf("first-stage contact submit stored %d security reports", reports)
	}
}

func TestSecurityContactFormIncludesRequiredReportFields(t *testing.T) {
	handler, store := testTokenServer(t)
	secret, err := store.InstallationSecret(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	id := rotatingSecurityID(secret, time.Now().Unix())
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/contact?type=security&security_id="+id, nil))
	if response.Code != http.StatusOK {
		t.Fatalf("security contact page status=%d body=%s", response.Code, response.Body.String())
	}
	for _, name := range []string{"security_id", "researcher_gpg", "component", "endpoint", "severity", "vulnerability_summary", "steps", "impact", "suggested_fix", "cve_requested", "timeline_days", "credit_preference", "credit_handle", "coordinated_disclosure", "app_version", "commit_hash", "timestamp", "request_user_agent"} {
		if !strings.Contains(response.Body.String(), `name="`+name+`"`) {
			t.Errorf("security contact form missing %q", name)
		}
	}
	for _, forbidden := range []string{`name="subject"`, `name="message"`} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Errorf("security contact form rendered a generic field: %s", forbidden)
		}
	}
}

func TestContactTemplateDescriptorHelpers(t *testing.T) {
	if !contactFieldRequired("credit_handle", "security", map[string]string{"credit_preference": "handle"}) {
		t.Fatal("credit handle was not required for the handle preference")
	}
	if contactFieldRequired("credit_handle", "security", map[string]string{"credit_preference": "no"}) {
		t.Fatal("credit handle was required for the no-credit preference")
	}
	if !contactFieldRequired("reported_url", "dmca", nil) || contactFieldRequired("reported_url", "privacy", nil) {
		t.Fatal("reported URL requiredness does not follow the selected report type")
	}
	if got := contactFieldMaxLength("researcher_gpg", map[string]string{"researcher_gpg": "https://keys.example/key"}); got != "2048" {
		t.Fatalf("researcher URL maxlength = %q, want 2048", got)
	}
	if got := contactFieldMaxLength("researcher_gpg", nil); got != "16384" {
		t.Fatalf("pasted researcher key maxlength = %q, want 16384", got)
	}
}

func TestContactFormsRenderOnlyTheirContractFields(t *testing.T) {
	handler, store := testTokenServer(t)
	secret, err := store.InstallationSecret(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	contactDescriptors := make(map[string]map[string]interface{})
	for _, descriptor := range contactAPIDescriptors([]string{"abuse", "dmca", "privacy", "security"}) {
		if name, ok := descriptor["name"].(string); ok {
			contactDescriptors[name] = descriptor
		}
	}
	securityID := rotatingSecurityID(secret, time.Now().Unix())
	tests := []struct {
		typeName  string
		url       string
		wantNames []string
		required  []string
	}{
		{
			typeName:  "abuse",
			url:       "/server/contact?type=abuse",
			wantNames: []string{"csrf_token", "form_token", "type", "name", "email", "reported_url", "reason", "subject", "message", "captcha_id", "captcha_answer", "website"},
			required:  []string{"name", "email", "reported_url", "reason", "subject", "message"},
		},
		{
			typeName:  "dmca",
			url:       "/server/contact?type=dmca",
			wantNames: []string{"csrf_token", "form_token", "type", "name", "email", "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message", "captcha_id", "captcha_answer", "website"},
			required:  []string{"name", "email", "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message"},
		},
		{
			typeName:  "privacy",
			url:       "/server/contact?type=privacy",
			wantNames: []string{"csrf_token", "form_token", "type", "name", "email", "request_kind", "subject", "message", "captcha_id", "captcha_answer", "website"},
			required:  []string{"name", "email", "request_kind", "subject", "message"},
		},
		{
			typeName:  "security",
			url:       "/server/contact?type=security&security_id=" + securityID,
			wantNames: []string{"csrf_token", "form_token", "type", "security_id", "app_version", "commit_hash", "timestamp", "request_user_agent", "name", "email", "researcher_gpg", "component", "endpoint", "severity", "vulnerability_summary", "steps", "impact", "suggested_fix", "cve_requested", "timeline_days", "credit_preference", "credit_handle", "coordinated_disclosure", "captcha_id", "captcha_answer", "website"},
			required:  []string{"name", "email", "component", "severity", "vulnerability_summary", "steps", "impact", "credit_preference", "coordinated_disclosure"},
		},
	}
	for _, test := range tests {
		t.Run(test.typeName, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.url, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("contact page status=%d body=%s", response.Code, response.Body.String())
			}
			if (test.typeName == "abuse" || test.typeName == "dmca") && !strings.Contains(response.Body.String(), "A page on this site, for example https://example.com/...") {
				t.Error("reported URL field is missing its request-host example")
			}
			document, err := xhtml.Parse(strings.NewReader(response.Body.String()))
			if err != nil {
				t.Fatal(err)
			}
			var form *xhtml.Node
			var findForm func(*xhtml.Node)
			findForm = func(node *xhtml.Node) {
				if node.Type == xhtml.ElementNode && node.Data == "form" && form == nil {
					for _, attr := range node.Attr {
						if attr.Key == "action" && strings.HasSuffix(attr.Val, "/server/contact") {
							form = node
							return
						}
					}
				}
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					findForm(child)
				}
			}
			findForm(document)
			if form == nil {
				t.Fatal("contact form not found")
			}
			gotNames := make([]string, 0, len(test.wantNames))
			gotRequired := make(map[string]bool)
			gotMaxLengths := make(map[string]string)
			var honeypot *xhtml.Node
			var inspectForm func(*xhtml.Node)
			inspectForm = func(node *xhtml.Node) {
				if node.Type == xhtml.ElementNode {
					name := ""
					required := false
					maxLength := ""
					for _, attr := range node.Attr {
						if attr.Key == "name" {
							name = attr.Val
						}
						if attr.Key == "required" {
							required = true
						}
						if attr.Key == "maxlength" {
							maxLength = attr.Val
						}
					}
					if name != "" {
						gotNames = append(gotNames, name)
						if name == "website" {
							honeypot = node
						}
						if required {
							gotRequired[name] = true
						}
						if maxLength != "" {
							gotMaxLengths[name] = maxLength
						}
					}
				}
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					inspectForm(child)
				}
			}
			inspectForm(form)
			if honeypot == nil || honeypot.Parent == nil || honeypot.Parent.Data != "div" {
				t.Fatal("contact form honeypot or its wrapper is missing")
			}
			wrapperHidden := false
			inputTabIndex, inputAutocomplete, inputDisabled := "", "", false
			for _, attr := range honeypot.Parent.Attr {
				if attr.Key == "aria-hidden" && attr.Val == "true" {
					wrapperHidden = true
				}
			}
			for _, attr := range honeypot.Attr {
				switch attr.Key {
				case "tabindex":
					inputTabIndex = attr.Val
				case "autocomplete":
					inputAutocomplete = attr.Val
				case "disabled":
					inputDisabled = true
				}
			}
			if !wrapperHidden || inputTabIndex != "-1" || inputAutocomplete != "off" || inputDisabled {
				t.Errorf("honeypot pattern = hidden:%t tabindex:%q autocomplete:%q disabled:%t", wrapperHidden, inputTabIndex, inputAutocomplete, inputDisabled)
			}
			focusableDescendants := 0
			var countFocusable func(*xhtml.Node)
			countFocusable = func(node *xhtml.Node) {
				if node.Type == xhtml.ElementNode && (node.Data == "input" || node.Data == "button" || node.Data == "select" || node.Data == "textarea" || node.Data == "a") && node != honeypot {
					focusableDescendants++
				}
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					countFocusable(child)
				}
			}
			countFocusable(honeypot.Parent)
			if focusableDescendants != 0 {
				t.Errorf("honeypot aria-hidden wrapper contains %d other focusable descendants", focusableDescendants)
			}
			sort.Strings(gotNames)
			wantNames := append([]string(nil), test.wantNames...)
			sort.Strings(wantNames)
			if !reflect.DeepEqual(gotNames, wantNames) {
				t.Errorf("form fields = %v, want %v", gotNames, wantNames)
			}
			for _, name := range test.required {
				if !gotRequired[name] {
					t.Errorf("required field %q lacks the required attribute", name)
				}
			}
			for _, name := range gotNames {
				descriptor := contactDescriptors[name]
				kind, _ := descriptor["type"].(string)
				if kind != "text" && kind != "email" && kind != "url" && kind != "textarea" {
					continue
				}
				wantMaxLength, ok := descriptor["max_length"].(int)
				if !ok || gotMaxLengths[name] != strconv.Itoa(wantMaxLength) {
					t.Errorf("field %q maxlength = %q, descriptor = %#v", name, gotMaxLengths[name], descriptor["max_length"])
				}
			}
		})
	}
}

func TestContactChooserHasNoFormFields(t *testing.T) {
	handler, _ := testTokenServer(t)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/contact", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("contact chooser status=%d body=%s", response.Code, response.Body.String())
	}
	document, err := xhtml.Parse(strings.NewReader(response.Body.String()))
	if err != nil {
		t.Fatal(err)
	}
	var main *xhtml.Node
	var findMain func(*xhtml.Node)
	findMain = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "main" {
			main = node
			return
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findMain(child)
		}
	}
	findMain(document)
	if main == nil {
		t.Fatal("contact chooser main element not found")
	}
	var chooserLinks []string
	var inspectMain func(*xhtml.Node)
	inspectMain = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode {
			if node.Data == "input" || node.Data == "textarea" || node.Data == "select" {
				t.Errorf("contact chooser rendered a form field: <%s>", node.Data)
			}
			if node.Data == "a" {
				for _, attr := range node.Attr {
					if attr.Key == "href" && strings.Contains(attr.Val, "/server/contact?type=") {
						chooserLinks = append(chooserLinks, attr.Val)
					}
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			inspectMain(child)
		}
	}
	inspectMain(main)
	sort.Strings(chooserLinks)
	wantLinks := []string{"/server/contact?type=abuse", "/server/contact?type=dmca", "/server/contact?type=privacy"}
	if !reflect.DeepEqual(chooserLinks, wantLinks) {
		t.Errorf("contact chooser links = %v, want %v", chooserLinks, wantLinks)
	}
}

func TestContactChooserPublishesOnlyConfiguredAbuseAddress(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Port: "64851", Address: "0.0.0.0",
		Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{Preferences: config.PrivacyCookieConfig{Enabled: true}}},
	}}
	cfg.Server.Pages.Contact = testContactPageConfig()
	cfg.Server.Contact.Admin.Email = "private-admin@example.test"
	cfg.Server.Contact.General.Email = "public-general@example.test"
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	handler := browserTestHandler(NewWithStore(cfg, "test", store).Handler, store)
	get := func() string {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/contact", nil))
		if response.Code != http.StatusOK {
			t.Fatalf("contact chooser status=%d body=%s", response.Code, response.Body.String())
		}
		return response.Body.String()
	}
	body := get()
	if !strings.Contains(body, "public-general@example.test") || strings.Contains(body, "private-admin@example.test") {
		t.Fatalf("general contact fallback was not safely rendered: %s", body)
	}
	cfg.Server.Contact.Abuse.Email = "public-abuse@example.test"
	body = get()
	if !strings.Contains(body, "public-abuse@example.test") || strings.Contains(body, "public-general@example.test") || strings.Contains(body, "private-admin@example.test") {
		t.Fatalf("abuse contact did not take precedence without exposing admin: %s", body)
	}
}

func TestConfirmedSecurityContactStoresEncryptedReportAndReturnsTrackingID(t *testing.T) {
	handler, store := testTokenServer(t)
	secret, err := store.InstallationSecret(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	securityID := rotatingSecurityID(secret, time.Now().Unix())
	csrfPage := httptest.NewRecorder()
	handler.ServeHTTP(csrfPage, httptest.NewRequest(http.MethodGet, "/server/contact?type=security&security_id="+securityID, nil))
	var csrf *http.Cookie
	for _, cookie := range csrfPage.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("security contact page did not issue a CSRF cookie")
	}
	hiddenValue := func(name string) string {
		marker := `name="` + name + `" value="`
		start := strings.Index(csrfPage.Body.String(), marker)
		if start < 0 {
			return ""
		}
		start += len(marker)
		end := strings.IndexByte(csrfPage.Body.String()[start:], '"')
		if end < 0 {
			return ""
		}
		return csrfPage.Body.String()[start : start+end]
	}
	formToken := hiddenValue("form_token")
	captchaID := hiddenValue("captcha_id")
	if formToken == "" || captchaID == "" {
		t.Fatal("security contact page did not render form and CAPTCHA tokens")
	}
	setContactChallengeAnswer(t, store, captchaID, "42")
	values := url.Values{
		"type": {"security"}, "security_id": {securityID},
		"form_token": {formToken}, "captcha_id": {captchaID}, "captcha_answer": {"42"},
		"name": {"Researcher"}, "email": {"researcher@example.com"}, "researcher_gpg": {""},
		"component": {"API"}, "endpoint": {"/api/v1/server/contact"}, "severity": {"high"},
		"vulnerability_summary": {"Authorization bypass"}, "steps": {"1. Send a request"},
		"impact": {"Private data may be exposed."}, "suggested_fix": {""}, "cve_requested": {"true"},
		"timeline_days": {"90"}, "credit_preference": {"no"}, "credit_handle": {""},
		"coordinated_disclosure": {"true"}, "app_version": {"test"}, "commit_hash": {"test"},
		"timestamp": {time.Now().UTC().Format(time.RFC3339)}, "request_user_agent": {"test-agent"},
	}
	if errorsByField := contactShapeErrors("security", values); len(errorsByField) != 0 {
		t.Fatalf("security form fixture failed shape validation: %#v", errorsByField)
	}
	if !validContactShape("security", values) {
		t.Fatal("security form fixture failed the published contact contract")
	}
	if !validSecurityID(context.Background(), store, values.Get("security_id"), time.Now().Unix()) {
		t.Fatal("security form fixture contains an invalid security ID")
	}
	values.Set("csrf_token", csrf.Value)
	time.Sleep(contactFormMinimumAge + 100*time.Millisecond)
	if !consumeContactFormToken(context.Background(), store, formToken, time.Now()) {
		t.Fatal("security contact page form token was not consumable")
	}
	formToken, err = issueContactFormToken(context.Background(), store, time.Now().Add(-10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	values.Set("form_token", formToken)
	if !consumeStoredContactChallenge(context.Background(), store, captchaID, "42", time.Now()) {
		t.Fatal("security contact page CAPTCHA fixture was not consumable")
	}
	captchaID, _, err = newStoredContactChallenge(context.Background(), store, "en")
	if err != nil {
		t.Fatal(err)
	}
	setContactChallengeAnswer(t, store, captchaID, "42")
	values.Set("captcha_id", captchaID)
	request := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com:64851")
	request.AddCookie(csrf)
	if !validContactOrigin(&config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851"}}, request) {
		t.Fatal("security contact fixture failed origin validation")
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `class="section-card contact-review contact-review-panel"`) {
		t.Fatalf("report review response status=%d body=%s", response.Code, response.Body.String())
	}
	marker := `name="review_token" value="`
	start := strings.Index(response.Body.String(), marker)
	if start < 0 {
		t.Fatal("security report review did not include its signed confirmation token")
	}
	start += len(marker)
	end := strings.IndexByte(response.Body.String()[start:], '"')
	if end < 0 {
		t.Fatal("security report review token was not terminated")
	}
	reviewToken := response.Body.String()[start : start+end]
	time.Sleep(contactReviewMinimumAge + 100*time.Millisecond)
	values.Set("step", "confirm")
	values.Set("review_token", reviewToken)
	values.Set("confirmed", "true")
	confirmation := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(values.Encode()))
	confirmation.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirmation.Header.Set("Origin", "http://example.com:64851")
	confirmation.AddCookie(csrf)
	confirmed := httptest.NewRecorder()
	handler.ServeHTTP(confirmed, confirmation)
	if confirmed.Code != http.StatusSeeOther || !strings.Contains(confirmed.Header().Get("Location"), "tracking_id=sec_") {
		t.Fatalf("confirmed report response status=%d location=%s", confirmed.Code, confirmed.Header().Get("Location"))
	}
	var reports int
	if err := store.ReadDB().QueryRow(`SELECT COUNT(*) FROM security_reports`).Scan(&reports); err != nil {
		t.Fatal(err)
	}
	if reports != 1 {
		t.Fatalf("stored report count = %d, want 1", reports)
	}
}

func TestDPOPageAndAPIFallbackToGeneralAddress(t *testing.T) {
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{
			Address: "0.0.0.0",
			Port:    "64851",
			Contact: config.ContactConfig{General: config.GeneralContactConfig{Email: "privacy@example.com"}},
		},
		WebUI:       config.WebUIConfig{Theme: "dark"},
		WebSecurity: config.WebSecurityConfig{CORS: "*"},
	}
	h := browserTestHandler(New(cfg, "test").Handler)

	page := httptest.NewRecorder()
	h.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/dpo", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `href="mailto:privacy@example.com"`) || !strings.Contains(page.Body.String(), `href="/server/privacy"`) {
		t.Fatalf("DPO page did not render configured fallback and privacy link: status=%d body=%s", page.Code, page.Body.String())
	}

	newDPORequest := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "http://public.example/api/v1/server/dpo", nil)
		request.Header.Set("Accept", "application/json")
		request.Header.Set("User-Agent", "wordList-test/1.0")
		response := httptest.NewRecorder()
		h.ServeHTTP(response, request)
		return response
	}
	api := newDPORequest()
	var result struct {
		Data map[string]string `json:"data"`
	}
	if api.Code != http.StatusOK || json.Unmarshal(api.Body.Bytes(), &result) != nil {
		t.Fatalf("DPO API response status/body = %d %s", api.Code, api.Body.String())
	}
	if result.Data["name"] != "" || result.Data["email"] != "privacy@example.com" || result.Data["privacy_url"] != "http://public.example:64851/server/privacy" {
		t.Fatalf("DPO API data = %#v", result.Data)
	}

	cfg.Server.Contact.General.Email = ""
	cfg.WebSecurity.Admin = "admin@example.com"
	api = newDPORequest()
	var emptyResult struct {
		Data map[string]string `json:"data"`
	}
	if json.Unmarshal(api.Body.Bytes(), &emptyResult) != nil || strings.Contains(api.Body.String(), "admin@example.com") || emptyResult.Data["email"] != "" {
		t.Fatalf("DPO API exposed the admin address or omitted the empty address: %s", api.Body.String())
	}
}

func TestPrivacyPageReflectsConfiguredPolicies(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Address: "0.0.0.0",
		Port:    "64851",
		Privacy: config.PrivacyConfig{
			Data: config.PrivacyDataConfig{
				Sold:           true,
				StoredOnServer: true,
				Sharing:        []config.PrivacySharingEntry{{Condition: "analytics", When: "visitor consents", Data: "page views"}},
			},
			Retention:  config.PrivacyRetentionConfig{Period: "30 days"},
			Cookies:    config.PrivacyCookiesConfig{Essential: config.PrivacyCookieConfig{Description: "Required for security."}},
			ThirdParty: config.PrivacyThirdPartyConfig{Services: []config.PrivacyThirdPartyService{{Name: "Analytics", Purpose: "Usage metrics", DataSent: "Page views", PolicyURL: "https://example.com/policy"}}},
		},
	}, WebUI: config.WebUIConfig{Theme: "dark"}, WebSecurity: config.WebSecurityConfig{CORS: "*"}}
	response := doRequest(t, New(cfg, "test").Handler, http.MethodGet, "/server/privacy")
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Data may be sold or shared") || !strings.Contains(body, "analytics: visitor consents") || !strings.Contains(body, "30 days") || !strings.Contains(body, "Required for security.") || !strings.Contains(body, `href="https://example.com/policy"`) || !strings.Contains(body, `href="/server/security"`) || !strings.Contains(body, `action="/server/ccpa"`) || !strings.Contains(body, `name="choice" value="opt-out"`) || strings.Contains(body, "/server/contact") {
		t.Fatalf("privacy page did not render configured policies: status=%d body=%s", response.Code, body)
	}
	cfg.Server.Contact.DPO.Email = "privacy@example.com"
	response = doRequest(t, New(cfg, "test").Handler, http.MethodGet, "/server/privacy")
	body = response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `href="mailto:privacy@example.com"`) || strings.Contains(body, "/server/contact") {
		t.Fatalf("privacy page did not use the configured DPO address safely: status=%d body=%s", response.Code, body)
	}
	cfg.Server.Contact.DPO.Email = ""
	cfg.Server.Contact.General.Email = "privacy-fallback@example.com"
	response = doRequest(t, New(cfg, "test").Handler, http.MethodGet, "/server/privacy")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `href="mailto:privacy-fallback@example.com"`) || strings.Contains(response.Body.String(), "admin@example.com") {
		t.Fatalf("privacy page did not use the public DPO fallback safely: status=%d body=%s", response.Code, response.Body.String())
	}
	cfg.Server.Privacy.Data.Sold = false
	response = doRequest(t, New(cfg, "test").Handler, http.MethodGet, "/server/privacy")
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `id="ccpa-opt-out"`) || strings.Contains(response.Body.String(), `action="/server/ccpa"`) {
		t.Fatalf("privacy page showed CCPA opt-out controls when data sales are disabled: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestCCPAOptOutIsCSRFProtectedAndOnlyAvailableWhenDataIsSold(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Privacy: config.PrivacyConfig{Data: config.PrivacyDataConfig{Sold: true}}}, WebSecurity: config.WebSecurityConfig{CORS: "*"}}
	handler := testBrowserHandlerWithStore(t, cfg)
	post := func(choice string, csrf bool) *httptest.ResponseRecorder {
		form := url.Values{"choice": {choice}}
		request := httptest.NewRequest(http.MethodPost, "/server/ccpa", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if csrf {
			form.Set("csrf_token", "01234567890123456789012345678901")
			request = httptest.NewRequest(http.MethodPost, "/server/ccpa", strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "01234567890123456789012345678901"})
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if got := post("opt-out", false); got.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d, want 403", got.Code)
	}
	optOut := post("opt-out", true)
	if optOut.Code != http.StatusSeeOther || !strings.HasSuffix(optOut.Header().Get("Location"), "/server/privacy#ccpa-opt-out") {
		t.Fatalf("opt-out response status/location = %d %q", optOut.Code, optOut.Header().Get("Location"))
	}
	var saved *http.Cookie
	for _, cookie := range optOut.Result().Cookies() {
		if cookie.Name == "ccpa_opt_out" {
			saved = cookie
		}
	}
	if saved == nil || saved.Value != "true" || saved.Path != "/" || saved.MaxAge != 31536000 || saved.SameSite != http.SameSiteLaxMode {
		t.Fatalf("CCPA opt-out cookie = %#v", saved)
	}
	optIn := post("opt-in", true)
	for _, cookie := range optIn.Result().Cookies() {
		if cookie.Name == "ccpa_opt_out" && cookie.MaxAge == -1 {
			return
		}
	}
	t.Fatal("opt-in did not clear the CCPA opt-out cookie")
}

func TestConsentBannerAndServerStoredPreferences(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Address: "0.0.0.0", Port: "64851",
		Privacy: config.PrivacyConfig{
			Consent: config.PrivacyConsentConfig{
				ShowUntilAcknowledged: true, ShowPreferences: true, Message: "Privacy notice", Policy: config.PrivacyConsentPolicy{URL: "/server/privacy", Text: "Privacy Policy"},
				Buttons: config.PrivacyConsentButtons{Decline: "Decline", Accept: "I Agree"},
			},
			Cookies: config.PrivacyCookiesConfig{Preferences: config.PrivacyCookieConfig{Enabled: true}, Analytics: config.PrivacyCookieConfig{Enabled: true}},
		},
	}, WebUI: config.WebUIConfig{Theme: "dark"}, WebSecurity: config.WebSecurityConfig{CORS: "*"}}
	handler := testBrowserHandlerWithStore(t, cfg)
	page := doRequest(t, handler, http.MethodGet, "/server/about")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="cookie-consent"`) || !strings.Contains(page.Body.String(), `id="cookie-preferences-modal"`) || !strings.Contains(page.Body.String(), `name="consent_preferences"`) || !strings.Contains(page.Body.String(), `name="consent_analytics"`) || !strings.Contains(page.Body.String(), `data-action="cookie-preferences"`) || !strings.Contains(page.Body.String(), `href="/server/preferences#cookie-preferences"`) || !strings.Contains(page.Body.String(), "Privacy notice") {
		t.Fatalf("first-visit consent banner missing: status=%d body=%s", page.Code, page.Body.String())
	}
	preferences := doRequest(t, handler, http.MethodGet, "/server/preferences")
	if strings.Contains(preferences.Body.String(), `id="cookie-consent"`) {
		t.Fatal("preferences page rendered a duplicate consent banner")
	}
	state := consentState{Essential: true, Preferences: false, Analytics: false, Timestamp: time.Now().Unix()}
	encoded, _ := json.Marshal(state)
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded))})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), `id="cookie-consent"`) {
		t.Fatal("valid consent cookie did not suppress the banner")
	}

	csrf := "01234567890123456789012345678901"
	form := url.Values{"choice": {"accept"}, "redirect": {"/server/about?lang=en"}, "csrf_token": {csrf}}
	request = httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/about?lang=en" {
		t.Fatalf("consent POST status/location = %d %q", response.Code, response.Header().Get("Location"))
	}
	var consentCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "cookie_consent" {
			consentCookie = cookie
		}
	}
	if consentCookie == nil || consentCookie.Path != "/" || consentCookie.MaxAge != 31536000 || consentCookie.SameSite != http.SameSiteLaxMode || consentCookie.HttpOnly {
		t.Fatalf("consent cookie attributes = %#v", consentCookie)
	}
	decoded, err := url.PathUnescape(consentCookie.Value)
	var saved consentState
	if err != nil || json.Unmarshal([]byte(decoded), &saved) != nil || !saved.Essential || !saved.Preferences || !saved.Analytics || saved.Timestamp <= 0 {
		t.Fatalf("consent cookie value = %q; decoded=%q state=%+v", consentCookie.Value, decoded, saved)
	}

	form = url.Values{"choice": {"save"}, "redirect": {"/server/about"}, "csrf_token": {csrf}, "consent_preferences": {"on"}}
	request = httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	consentCookie = nil
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "cookie_consent" {
			consentCookie = cookie
		}
	}
	if response.Code != http.StatusSeeOther || consentCookie == nil {
		t.Fatalf("granular consent save = status %d cookie=%#v", response.Code, consentCookie)
	}
	decoded, err = url.PathUnescape(consentCookie.Value)
	if err != nil || json.Unmarshal([]byte(decoded), &saved) != nil || !saved.Essential || !saved.Preferences || saved.Analytics {
		t.Fatalf("granular consent save = status %d cookie=%#v decoded=%q state=%+v", response.Code, consentCookie, decoded, saved)
	}
}

func TestPreferencesConsentControlsAreOptInAndCSRFProtected(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Privacy: config.PrivacyConfig{
		Data:    config.PrivacyDataConfig{Sold: true},
		Cookies: config.PrivacyCookiesConfig{Preferences: config.PrivacyCookieConfig{Enabled: true}, Analytics: config.PrivacyCookieConfig{Enabled: true}},
	}}, WebUI: config.WebUIConfig{Theme: "dark"}, WebSecurity: config.WebSecurityConfig{CORS: "*"}}
	handler := testBrowserHandlerWithStore(t, cfg)
	csrf := "01234567890123456789012345678901" // trufflehog:ignore -- deterministic CSRF test value, not a credential
	form := url.Values{"csrf_token": {csrf}, "consent_form": {"1"}, "consent_preferences": {"on"}, "ccpa_opt_out": {"on"}, "theme": {"dark"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("preference save status = %d body=%s", response.Code, response.Body.String())
	}
	var consent *http.Cookie
	var ccpa *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		switch cookie.Name {
		case "cookie_consent":
			consent = cookie
		case "ccpa_opt_out":
			ccpa = cookie
		}
	}
	if consent == nil || ccpa == nil || ccpa.Value != "true" {
		t.Fatalf("consent/CCPA cookies = %#v / %#v", consent, ccpa)
	}
	decoded, err := url.PathUnescape(consent.Value)
	var state consentState
	if err != nil || json.Unmarshal([]byte(decoded), &state) != nil || !state.Essential || !state.Preferences || state.Analytics {
		t.Fatalf("saved preferences = %q decoded=%q state=%+v", consent.Value, decoded, state)
	}

	ordinary := url.Values{"csrf_token": {csrf}, "theme": {"light"}}
	request = httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(ordinary.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "cookie_consent" || cookie.Name == "ccpa_opt_out" {
			t.Fatalf("theme-only preference save changed consent cookie %q", cookie.Name)
		}
	}
}

func TestPrivacyPageAppendsSanitizedLanguageSpecificOperatorContent(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Address: "0.0.0.0", Port: "64851",
		Branding: config.BrandingConfig{Content: map[string]config.BrandingContent{
			"privacy": {Format: "md", Body: map[string]any{
				"fr":      "## Informations supplémentaires\n\nTexte français. <script>alert(1)</script> [contact](/server/contact)",
				"default": "## Additional information\n\nDefault text.",
			}},
		}},
	}, WebUI: config.WebUIConfig{Theme: "dark"}, WebSecurity: config.WebSecurityConfig{CORS: "*"}}
	request := httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	browserTestHandler(New(cfg, "test").Handler).ServeHTTP(response, request)
	body := response.Body.String()
	start := strings.Index(body, `aria-labelledby="privacy-operator-content-heading"`)
	end := -1
	if start >= 0 {
		if offset := strings.Index(body[start:], "</section>"); offset >= 0 {
			end = start + offset
		}
	}
	operatorSection := ""
	if start >= 0 && end >= start {
		operatorSection = body[start:end]
	}
	if response.Code != http.StatusOK || !strings.Contains(operatorSection, "Informations supplémentaires") || !strings.Contains(operatorSection, "Texte français.") || strings.Contains(operatorSection, "<script") || strings.Contains(operatorSection, `href="/server/contact"`) {
		t.Fatalf("privacy operator content was not safely appended: status=%d body=%s", response.Code, body)
	}
	if strings.Contains(body, "Default text.") {
		t.Fatalf("request-language content did not take precedence: %s", body)
	}
}

func TestPrivacyAPIReflectsDeploymentPolicy(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Privacy: config.PrivacyConfig{
		Data:       config.PrivacyDataConfig{Sold: true, StoredOnServer: true, Sharing: []config.PrivacySharingEntry{{Condition: "email", When: "SMTP is configured", Data: "address and message"}}},
		Retention:  config.PrivacyRetentionConfig{Period: "30 days", ExportAvailable: true, DeletionAvailable: true},
		Consent:    config.PrivacyConsentConfig{MessageIfSold: "Configured sale notice"},
		Cookies:    config.PrivacyCookiesConfig{Essential: config.PrivacyCookieConfig{Enabled: true, Description: "Required"}},
		ThirdParty: config.PrivacyThirdPartyConfig{Services: []config.PrivacyThirdPartyService{{Name: "Mail relay", Purpose: "Email", DataSent: "Email address"}}},
	}, Branding: config.BrandingConfig{Content: map[string]config.BrandingContent{
		"privacy": {Format: "md", Body: map[string]any{"fr": "Extension française", "default": "Operator privacy extension"}},
	}}}, WebSecurity: config.WebSecurityConfig{CORS: "*"}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", "fr")
	request.AddCookie(&http.Cookie{Name: "ccpa_opt_out", Value: "true"})
	response := httptest.NewRecorder()
	New(cfg, "test").Handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("privacy API status = %d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Summary map[string]bool `json:"summary"`
			Data    struct {
				Sharing []map[string]string `json:"sharing"`
			} `json:"data"`
			Retention map[string]interface{}         `json:"retention"`
			Third     map[string][]map[string]string `json:"third_party"`
			CCPA      map[string]interface{}         `json:"ccpa"`
			Content   map[string]string              `json:"content"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode privacy API: %v", err)
	}
	if !result.OK || !result.Data.Summary["data_sold"] || !result.Data.Summary["user_control"] || result.Data.Data.Sharing[0]["condition"] != "email" || result.Data.Retention["period"] != "30 days" || result.Data.Third["services"][0]["name"] != "Mail relay" || result.Data.CCPA["applicable"] != true || result.Data.CCPA["user_opted_out"] != true || result.Data.Content["consent_message"] != "Configured sale notice" || !strings.Contains(result.Data.Content["data_usage"], "partagées ou vendues") || !strings.Contains(result.Data.Content["data_collection"], "Nous traitons") || !strings.Contains(result.Data.Content["data_security"], "chiffrés au repos") || result.Data.Content["operator_extension"] != "Extension française" || result.Data.Content["operator_format"] != "md" {
		t.Fatalf("privacy API omitted or misrepresented configured policy: parsed=%+v body=%s", result.Data, response.Body.String())
	}
}

func TestAboutAPIUsesBuiltInIDEAContentOrLocalizedOperatorSource(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Branding: config.BrandingConfig{Title: "WordList API"}}, WebSecurity: config.WebSecurityConfig{CORS: "*"}}
	get := func() map[string]any {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		New(cfg, "test").Handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("about API status = %d body=%s", response.Code, response.Body.String())
		}
		var result struct {
			OK   bool           `json:"ok"`
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || !result.OK {
			t.Fatalf("decode about API: result=%+v error=%v body=%s", result, err, response.Body.String())
		}
		return result.Data
	}
	data := get()
	if data["title"] != "WordList API" || data["format"] != "markdown" || !strings.Contains(data["content"].(string), "7776") || !strings.Contains(data["content"].(string), "EFF Large Wordlist") {
		t.Fatalf("built-in about API content did not reflect the product: %+v", data)
	}
	cfg.Server.Branding.Content = map[string]config.BrandingContent{"about": {
		Format: "html", Body: map[string]any{"fr": "<p>À propos de cette installation.</p>", "default": "<p>About this installation.</p>"},
	}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	New(cfg, "test").Handler.ServeHTTP(response, request)
	var localized struct {
		Data map[string]string `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &localized) != nil || localized.Data["content"] != "<p>À propos de cette installation.</p>" || localized.Data["format"] != "html" {
		t.Fatalf("localized operator about source was not returned: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPublicPagesDoNotLinkToContactFormOutsideSecurityPage(t *testing.T) {
	handler := testServer(t)
	paths := []string{
		"/", "/generate", "/search", "/server/about", "/server/help", "/server/privacy",
		"/server/terms", "/server/dpo", "/server/security", "/server/security/policy",
		"/server/security/thanks", "/server/preferences", "/server/preferences/sync", "/server/healthz",
		"/server/docs/swagger", "/server/docs/graphql", "/server/help/mcp",
	}
	for _, path := range paths {
		response := doRequest(t, handler, http.MethodGet, path)
		if response.Code != http.StatusOK && (path != "/server/healthz" || response.Code != http.StatusServiceUnavailable) {
			t.Errorf("GET %s status = %d", path, response.Code)
			continue
		}
		document, err := xhtml.Parse(strings.NewReader(response.Body.String()))
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			continue
		}
		var inspect func(*xhtml.Node)
		inspect = func(node *xhtml.Node) {
			if node.Type == xhtml.ElementNode && node.Data == "a" {
				for _, attribute := range node.Attr {
					if attribute.Key == "href" && strings.HasPrefix(attribute.Val, "/server/contact") && path != "/server/security" {
						t.Errorf("GET %s contains forbidden contact-form link %q", path, attribute.Val)
					}
				}
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				inspect(child)
			}
		}
		inspect(document)
	}
}

func TestTermsPageRendersRequiredSectionsInRequestedLanguage(t *testing.T) {
	handler := testServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/terms", nil)
	request.Header.Set("Accept-Language", "en")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	for _, expected := range []string{
		"Acceptance", "Acceptable use", "Liability", "Changes", "Governing law",
		"United States", "/server/security/policy",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("terms page missing %q", expected)
		}
	}
	request = httptest.NewRequest(http.MethodGet, "/server/terms", nil)
	request.Header.Set("Accept-Language", "fr")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Acceptation") || !strings.Contains(response.Body.String(), "Droit applicable") {
		t.Fatalf("French terms page status/body = %d %s", response.Code, response.Body.String())
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/terms", nil)
	apiRequest.Header.Set("Accept", "application/json")
	apiRequest.Header.Set("Accept-Language", "fr")
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, apiRequest)
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			Title   string `json:"title"`
			Content string `json:"content"`
			Format  string `json:"format"`
		} `json:"data"`
	}
	if apiResponse.Code != http.StatusOK || json.Unmarshal(apiResponse.Body.Bytes(), &payload) != nil || !payload.OK {
		t.Fatalf("terms API status/body = %d %s", apiResponse.Code, apiResponse.Body.String())
	}
	if payload.Data.Format != "markdown" || !strings.Contains(payload.Data.Title, "Conditions") || !strings.Contains(payload.Data.Content, "## Acceptation") || !strings.Contains(payload.Data.Content, "## Droit applicable") {
		t.Fatalf("terms API data = %#v", payload.Data)
	}
}

func TestOperatorTermsReplaceBuiltInPageAndAPIContent(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Branding: config.BrandingConfig{Content: map[string]config.BrandingContent{
		"terms": {Format: "html", Body: map[string]any{"fr": "<h2>Conditions locales</h2><p>Texte personnalisé.</p><script>alert(1)</script>", "default": "<p>Custom terms.</p>"}},
	}}}, WebSecurity: config.WebSecurityConfig{CORS: "*"}}
	handler := browserTestHandler(New(cfg, "test").Handler)
	request := httptest.NewRequest(http.MethodGet, "/server/terms", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	page := response.Body.String()
	start := strings.Index(page, `aria-labelledby="terms-operator-content"`)
	end := -1
	if start >= 0 {
		if offset := strings.Index(page[start:], "</section>"); offset >= 0 {
			end = start + offset
		}
	}
	operatorSection := ""
	if start >= 0 && end >= start {
		operatorSection = page[start:end]
	}
	if response.Code != http.StatusOK || !strings.Contains(operatorSection, "Conditions locales") || !strings.Contains(operatorSection, "Texte personnalisé.") || strings.Contains(page, "Acceptable use") || strings.Contains(operatorSection, "<script") {
		t.Fatalf("operator terms did not replace and sanitize built-in content: status=%d body=%s", response.Code, page)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/terms", nil)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", "fr")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var result struct {
		OK   bool              `json:"ok"`
		Data map[string]string `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || !result.OK || result.Data["format"] != "html" || result.Data["content"] != "<h2>Conditions locales</h2><p>Texte personnalisé.</p><script>alert(1)</script>" {
		t.Fatalf("terms API did not return the configured source: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOperatorHeaderAndFooterUseStrictSanitizedBlocks(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Branding: config.BrandingConfig{Content: map[string]config.BrandingContent{
		"header": {Format: "html", Body: `<p class="operator-note" onclick="alert(1)">Header extension</p><script>alert(2)</script>`},
		"footer": {Format: "html", Body: `<p>Footer extension</p><form><input></form>`},
	}}}, WebSecurity: config.WebSecurityConfig{CORS: "*"}}
	response := doRequest(t, New(cfg, "test").Handler, http.MethodGet, "/")
	page := response.Body.String()
	headerStart := strings.Index(page, `<header class="site-header">`)
	headerEnd := strings.Index(page, `</header>`)
	footerBlock := strings.Index(page, `<div class="custom-footer-brand">`)
	footerElement := strings.Index(page, `<footer class="site-footer">`)
	footerBranding := strings.Index(page, "Footer extension")
	if response.Code != http.StatusOK || headerStart < 0 || headerEnd < headerStart || !strings.Contains(page[headerStart:headerEnd], "Header extension") || strings.Contains(page[headerStart:headerEnd], "<script") || strings.Contains(page[headerStart:headerEnd], "onclick=") || strings.Contains(page[headerStart:headerEnd], "style=") || footerElement < headerEnd || footerBlock < footerElement || footerBranding < footerBlock || !strings.Contains(page[footerElement:], `class="footer-branding"`) {
		t.Fatalf("operator header/footer were not safely inserted: status=%d body=%s", response.Code, page)
	}
	headerActionEnd := strings.Index(page[headerStart:headerEnd], `</div>`)
	headerFragment := strings.Index(page[headerStart:headerEnd], "Header extension")
	if headerActionEnd < 0 || headerFragment < headerActionEnd || strings.Contains(page[headerStart:headerEnd][headerFragment:], "<form") {
		t.Fatalf("operator header fragment is not the safe last child after header actions: %s", page[headerStart:headerEnd])
	}
	if strings.Contains(page, "<script>alert(2)</script>") || strings.Contains(page, "<form><input></form>") {
		t.Fatalf("operator footer fragment was not sanitized: %s", page)
	}
}

func TestEmptyOperatorFooterOmitsExtensionButKeepsApplicationFooter(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Branding: config.BrandingConfig{Content: map[string]config.BrandingContent{
		"footer": {Format: "html", Body: " \n\t "},
	}}}}
	response := doRequest(t, New(cfg, "test").Handler, http.MethodGet, "/")
	body := response.Body.String()
	if response.Code != http.StatusOK || strings.Contains(body, `class="custom-footer-brand"`) || !strings.Contains(body, `<footer class="site-footer">`) || !strings.Contains(body, `class="footer-branding"`) {
		t.Fatalf("empty footer extension changed the application footer: status=%d body=%s", response.Code, body)
	}
}

func TestOperatorContentExpandsBrandingVariables(t *testing.T) {
	previousVersion, previousDate := serverVersion, buildDate
	serverVersion, buildDate = "2.3.4", "2026-11-26T12:00:00Z"
	t.Cleanup(func() { serverVersion, buildDate = previousVersion, previousDate })
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Branding: config.BrandingConfig{Content: map[string]config.BrandingContent{
		"about": {Format: "txt", Body: "{project_name}/{project_org}/{project_version}/{current_year}/{build_datetime}/{onion_address}/{i2p_address}"},
	}}}}
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	got := string(operatorHTML(cfg, request, "about"))
	if !strings.Contains(got, "wordList/apimgr/2.3.4/") || !strings.Contains(got, "November 26, 2026 at") || strings.Contains(got, "{project_") || strings.Contains(got, "{build_datetime}") || strings.Contains(got, "{onion_address}") || strings.Contains(got, "{i2p_address}") {
		t.Fatalf("branding variables were not expanded: %s", got)
	}
}

func TestLLMSEndpointsAreGeneratedFromOpenAPI(t *testing.T) {
	h := testServer(t)
	canonical := doRequest(t, h, http.MethodGet, "/.well-known/llms.txt")
	alias := doRequest(t, h, http.MethodGet, "/llms.txt")
	for _, endpoint := range []string{"GET http://example.com:64851/api/v1/server/dpo", "GET http://example.com:64851/api/v1/server/healthz", "GET http://example.com:64851/api/v1/server/graphql", "POST http://example.com:64851/api/v1/server/graphql"} {
		if !strings.Contains(canonical.Body.String(), endpoint) {
			t.Errorf("generated llms.txt does not include %q", endpoint)
		}
	}
	if alias.Body.String() != canonical.Body.String() {
		t.Fatal("/llms.txt is not an alias for /.well-known/llms.txt")
	}
}

func TestSitemapListsAllowedPublicPagesWithoutContactForm(t *testing.T) {
	sitemap := doRequest(t, testServer(t), http.MethodGet, "/sitemap.xml")
	body := sitemap.Body.String()
	for _, path := range []string{"/server/dpo", "/server/security", "/server/help/mcp", "/server/docs/swagger"} {
		if !strings.Contains(body, "http://example.com:64851"+path) {
			t.Errorf("sitemap is missing %s", path)
		}
	}
	for _, path := range []string{"/server/contact", "/server/preferences", "/server/healthz", "/server/security/thanks"} {
		if strings.Contains(body, "http://example.com:64851"+path) {
			t.Errorf("sitemap contains excluded route %s", path)
		}
	}
	for _, registered := range registeredHubPages(&config.ServerConfig{}) {
		if registered.hub == "preferences" && strings.Contains(body, "http://example.com:64851"+registered.path) {
			t.Errorf("sitemap contains registered preferences page %s", registered.path)
		}
	}
	if strings.Contains(body, "<lastmod>") || !strings.Contains(body, "<changefreq>") {
		t.Fatalf("sitemap contains synthetic modification metadata or lacks change frequency: %s", body)
	}
}

func TestSitemapChildRouteIsRegisteredAndNotFoundWhenUnsplit(t *testing.T) {
	handler := testServer(t)
	for _, path := range []string{"/sitemap-1.xml", "/sitemap-999999.xml"} {
		response := doRequest(t, handler, http.MethodGet, path)
		if response.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want %d", path, response.Code, http.StatusNotFound)
		}
	}
	if registeredSitemapChildRoute(&config.ServerConfig{}, http.MethodGet, "/sitemap-1.xml") != true {
		t.Fatal("numeric sitemap child route was not recognized")
	}
	for _, path := range []string{"/sitemap-0.xml", "/sitemap-nope.xml", "/sitemap-1.json"} {
		if registeredSitemapChildRoute(&config.ServerConfig{}, http.MethodGet, path) {
			t.Errorf("invalid sitemap child route %s was recognized", path)
		}
	}
}

func TestRobotsAllowAndDenyFiltering(t *testing.T) {
	cfg := &config.ServerConfig{WebRobots: config.WebRobotsConfig{Allow: []string{"/public"}, Deny: []string{"/public/private"}}}
	if !robotsAllows(cfg, "/public/page") || robotsAllows(cfg, "/private/page") || robotsAllows(cfg, "/public/private/page") {
		t.Fatal("robots allow/deny filtering did not honor the configured path lists")
	}
}

func TestURLBearingEndpointsVaryByRequestHost(t *testing.T) {
	t.Setenv("DOMAIN", "")
	h := testServer(t)
	first := httptest.NewRequest(http.MethodGet, "/feed.xml", nil)
	first.Host = "first.example.com"
	firstRec := httptest.NewRecorder()
	h.ServeHTTP(firstRec, first)
	second := httptest.NewRequest(http.MethodGet, "/feed.xml", nil)
	second.Host = "second.example.com"
	secondRec := httptest.NewRecorder()
	h.ServeHTTP(secondRec, second)
	vary := strings.Join(firstRec.Header().Values("Vary"), ", ")
	if firstRec.Header().Get("ETag") == secondRec.Header().Get("ETag") || !strings.Contains(vary, "Host") {
		t.Fatal("feed cache validators do not vary with request host")
	}
}

func TestHostAllowListRequiresExactDomainOrInferredWildcard(t *testing.T) {
	clearLearnedDomains()
	t.Cleanup(clearLearnedDomains)
	t.Setenv("DOMAIN", "example.com")
	if hostAllowed("api.example.com", configuredDomains()) {
		t.Fatal("single configured domain allowed an unlearned subdomain")
	}
	learnedDomains.Lock()
	learnedDomains.base = "example.com"
	learnedDomains.wildcard = "*.example.com"
	learnedDomains.window = 5 * time.Minute
	learnedDomains.minimum = 3
	learnedDomains.samples["example.com"] = map[string][]time.Time{
		"www.example.com":  {time.Now()},
		"api.example.com":  {time.Now()},
		"docs.example.com": {time.Now()},
	}
	learnedDomains.Unlock()
	if !hostAllowed("api.example.com", configuredDomains()) {
		t.Fatal("inferred wildcard did not allow its subdomain")
	}
}

func TestLearnedWildcardExpiresOutsideSampleWindow(t *testing.T) {
	t.Setenv("DOMAIN", "")
	clearLearnedDomains()
	t.Cleanup(clearLearnedDomains)
	learnedDomains.Lock()
	learnedDomains.base = "example.com"
	learnedDomains.wildcard = "*.example.com"
	learnedDomains.window = 5 * time.Minute
	learnedDomains.minimum = 3
	learnedDomains.samples["example.com"] = map[string][]time.Time{
		"www.example.com":  {time.Now().Add(-6 * time.Minute)},
		"api.example.com":  {time.Now().Add(-6 * time.Minute)},
		"docs.example.com": {time.Now().Add(-6 * time.Minute)},
	}
	learnedDomains.Unlock()
	if got := GetWildcardDomain(); got != "" {
		t.Fatalf("expired GetWildcardDomain() = %q, want empty", got)
	}
}

func TestBuildURLRejectsUntrustedForwardedHeadersAndUnlistedHosts(t *testing.T) {
	t.Setenv("DOMAIN", "example.com,www.example.com")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851"}}
	ConfigureURLResolver(cfg)
	request := httptest.NewRequest(http.MethodGet, "http://attacker.invalid/path", nil)
	request.RemoteAddr = "203.0.113.20:1234"
	request.Header.Set("X-Forwarded-Host", "forged.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Host = "attacker.invalid"

	if got, want := BuildURL(request, "/server/security"), "http://example.com:64851/server/security"; got != want {
		t.Fatalf("BuildURL() = %q, want %q", got, want)
	}
}

func TestBuildURLUsesForwardedHeadersOnlyForTrustedProxy(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Port:           "64851",
		TrustedProxies: config.TrustedProxyConfig{Additional: []string{"203.0.113.20/32"}},
	}}
	ConfigureURLResolver(cfg)
	request := httptest.NewRequest(http.MethodGet, "http://backend:64851/path", nil)
	request.RemoteAddr = "203.0.113.20:1234"
	request.Header.Set("X-Forwarded-Host", "www.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Port", "443")
	request.Header.Set("X-Forwarded-Prefix", "/wordlist")

	if got, want := BuildURL(request, "/server/security"), "https://www.example.com/wordlist/server/security"; got != want {
		t.Fatalf("BuildURL() = %q, want %q", got, want)
	}
}

func TestBuildStartupURLUsesConfiguredOriginAndPrefix(t *testing.T) {
	t.Setenv("DOMAIN", "example.com,www.example.com")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851", BaseURL: "/wordlist"}}
	ConfigureURLResolver(cfg)
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "", want: "http://example.com:64851/wordlist"},
		{path: "/server/healthz", want: "http://example.com:64851/wordlist/server/healthz"},
	} {
		if got, ok := BuildStartupURL(test.path); !ok || got != test.want {
			t.Errorf("BuildStartupURL(%q) = %q, %t; want %q, true", test.path, got, ok, test.want)
		}
	}
}

func TestConfiguredLocalhostIsSkippedForFQDNButRemainsAllowedOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "localhost,example.com,www.example.com")
	clearLearnedDomains()
	t.Cleanup(clearLearnedDomains)
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851"}}
	ConfigureURLResolver(cfg)
	if !hostAllowed("localhost", configuredDomains()) {
		t.Fatal("localhost was removed from the configured own-origin set")
	}
	if got, ok := BuildStartupURL("/server/healthz"); !ok || got != "http://example.com:64851/server/healthz" {
		t.Fatalf("BuildStartupURL() = %q, %t; want the first non-localhost DOMAIN entry", got, ok)
	}
	request := httptest.NewRequest(http.MethodGet, "http://attacker.invalid/path", nil)
	request.RemoteAddr = "203.0.113.20:1234"
	if got, want := BuildURL(request, "/server/security"), "http://example.com:64851/server/security"; got != want {
		t.Fatalf("BuildURL() = %q, want %q", got, want)
	}
	if got := GetBaseDomain(); got != "example.com" {
		t.Fatalf("GetBaseDomain() = %q, want example.com", got)
	}
	if got := GetWildcardDomain(); got != "*.example.com" {
		t.Fatalf("GetWildcardDomain() = %q, want *.example.com", got)
	}
}

func TestBuildStartupURLDoesNotGuessMachineOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851", Address: "0.0.0.0", FQDN: "reference.example"}}
	ConfigureURLResolver(cfg)
	if got, ok := BuildStartupURL("/server/healthz"); ok || got != "" {
		t.Fatalf("BuildStartupURL() = %q, %t; want unresolved origin", got, ok)
	}
}

func TestBuildStartupURLOmitsLoopbackAndUnspecifiedOrigins(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851"}}
	for _, domain := range []string{"localhost", "127.0.0.1", "0.0.0.0", "::1", "[::]"} {
		t.Run(domain, func(t *testing.T) {
			t.Setenv("DOMAIN", domain)
			ConfigureURLResolver(cfg)
			if got, ok := BuildStartupURL(""); ok || got != "" {
				t.Fatalf("BuildStartupURL() = %q, %t; want unresolved origin", got, ok)
			}
		})
	}
}

func TestStartupURLResolverRefreshesConfiguredSettings(t *testing.T) {
	t.Setenv("DOMAIN", "first.example.com")
	ConfigureURLResolver(&config.ServerConfig{Server: config.ServerSectionConfig{Port: "8080", BaseURL: "/old"}})
	t.Setenv("DOMAIN", "second.example.com")
	ConfigureURLResolver(&config.ServerConfig{Server: config.ServerSectionConfig{Port: "8443", BaseURL: "/new", SSL: config.SSLConfig{Enabled: true}}})
	if got, ok := BuildStartupURL("/health"); !ok || got != "https://second.example.com:8443/new/health" {
		t.Fatalf("BuildStartupURL() after resolver refresh = %q, %t", got, ok)
	}
	request := httptest.NewRequest(http.MethodGet, "http://backend/health", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("X-Forwarded-Host", "second.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	if got, want := BuildURL(request, "/health"), "https://second.example.com:8443/new/health"; got != want {
		t.Fatalf("BuildURL() after resolver refresh = %q, want %q", got, want)
	}
}

func TestGetURLVarsStripsDefaultPorts(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	ConfigureURLResolver(&config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851"}})
	for _, test := range []struct {
		name  string
		host  string
		tls   bool
		proto string
	}{
		{name: "http default", host: "example.com:80", proto: "http"},
		{name: "https default", host: "example.com:443", tls: true, proto: "https"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			request.Host = test.host
			if test.tls {
				request.TLS = &tls.ConnectionState{}
			}
			proto, host, port := GetURLVars(request)
			if proto != test.proto || host != "example.com" || port != "" {
				t.Fatalf("GetURLVars() = %q, %q, %q", proto, host, port)
			}
		})
	}
}

func TestTrustedProxyDomainLearningInfersWildcardAfterMinimumSamples(t *testing.T) {
	t.Setenv("DOMAIN", "")
	clearLearnedDomains()
	t.Cleanup(clearLearnedDomains)
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		TrustedProxies: config.TrustedProxyConfig{Additional: []string{"203.0.113.20/32"}},
		URLDetection:   config.URLDetectionConfig{Learning: true, LiveReload: true, MinSamples: 3, SampleWindow: "5m"},
	}}
	ConfigureURLResolver(cfg)
	for _, host := range []string{"www.example.com", "api.example.com"} {
		request := httptest.NewRequest(http.MethodGet, "http://backend/path", nil)
		request.RemoteAddr = "203.0.113.20:1234"
		request.Header.Set("X-Forwarded-Host", host)
		BuildURL(request, "/")
	}
	if got := GetWildcardDomain(); got != "" {
		t.Fatalf("GetWildcardDomain() before minimum samples = %q, want empty", got)
	}
	request := httptest.NewRequest(http.MethodGet, "http://backend/path", nil)
	request.RemoteAddr = "203.0.113.20:1234"
	request.Header.Set("X-Forwarded-Host", "docs.example.com")
	BuildURL(request, "/")
	if got := GetBaseDomain(); got != "example.com" {
		t.Fatalf("GetBaseDomain() = %q, want example.com", got)
	}
	if got := GetWildcardDomain(); got != "*.example.com" {
		t.Fatalf("GetWildcardDomain() = %q, want *.example.com", got)
	}
}

func TestBuildURLIgnoresUntrustedForwardedPrefix(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851"}}
	ConfigureURLResolver(cfg)
	request := httptest.NewRequest(http.MethodGet, "http://example.com/path", nil)
	request.RemoteAddr = "203.0.113.20:1234"
	request.Header.Set("X-Forwarded-Prefix", "/attacker")

	if got, want := BuildURL(request, "/server/security"), "http://example.com:64851/server/security"; got != want {
		t.Fatalf("BuildURL() = %q, want %q", got, want)
	}
}

func TestBuildURLPrefixFallbackOrderAndConfiguredBaseURL(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Port: "64851", BaseURL: "/configured",
		TrustedProxies: config.TrustedProxyConfig{Additional: []string{"203.0.113.20/32"}},
	}}
	ConfigureURLResolver(cfg)
	for _, test := range []struct {
		name    string
		headers map[string]string
		want    string
	}{
		{name: "forwarded path fallback", headers: map[string]string{"X-Forwarded-Path": "/forwarded"}, want: "/forwarded/server/security"},
		{name: "script name fallback", headers: map[string]string{"X-Script-Name": "/script"}, want: "/script/server/security"},
		{name: "invalid preferred header falls through", headers: map[string]string{"X-Forwarded-Prefix": "/../invalid", "X-Forwarded-Path": "/forwarded"}, want: "/forwarded/server/security"},
		{name: "configured fallback", headers: map[string]string{"X-Forwarded-Prefix": "//attacker.invalid"}, want: "/configured/server/security"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://backend:64851/path", nil)
			request.RemoteAddr = "203.0.113.20:1234"
			request.Header.Set("X-Forwarded-Host", "example.com")
			for name, value := range test.headers {
				request.Header.Set(name, value)
			}
			if got, want := BuildURL(request, "/server/security"), "http://example.com:64851"+test.want; got != want {
				t.Fatalf("BuildURL() = %q, want %q", got, want)
			}
		})
	}
}

func TestBasePathAndRelativeLinkValidation(t *testing.T) {
	if got := normalizeBasePath("/wordlist/"); got != "/wordlist" {
		t.Fatalf("normalizeBasePath() = %q, want /wordlist", got)
	}
	for _, value := range []string{"//evil.example", "/a//b", "/../escape", "/%2e%2e/escape"} {
		if got := normalizeBasePath(value); got != "" {
			t.Errorf("normalizeBasePath(%q) = %q, want empty", value, got)
		}
	}
	if got := relativePath("/wordlist", "//evil.example"); got != "" {
		t.Fatalf("relativePath accepted a protocol-relative URL: %q", got)
	}
	if got := relativePath("/wordlist", "mailto:security@example.com"); got != "mailto:security@example.com" {
		t.Fatalf("relativePath changed a mailto URL: %q", got)
	}
}

func TestBaseURLPrefixRoutesPagesAndPWAAssets(t *testing.T) {
	cfg := &config.ServerConfig{
		Server:      config.ServerSectionConfig{Address: "0.0.0.0", Port: "64851", BaseURL: "/wordlist"},
		WebUI:       config.WebUIConfig{Theme: "dark"},
		WebSecurity: config.WebSecurityConfig{CORS: "*"},
	}
	cfg.Server.Pages.Contact = testContactPageConfig()
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	h := browserTestHandler(NewWithStore(cfg, "test", store).Handler, store)
	pageRequest := httptest.NewRequest(http.MethodGet, "http://example.com/wordlist/server/about", nil)
	page := httptest.NewRecorder()
	h.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `href="/wordlist/static/css/common.css?v=test"`) || !strings.Contains(page.Body.String(), `href="/wordlist/static/css/components.css?v=test"`) || !strings.Contains(page.Body.String(), `href="/wordlist/static/css/public.css?v=test"`) || !strings.Contains(page.Body.String(), `href="http://example.com:64851/wordlist/server/about"`) {
		t.Fatalf("prefixed page did not render prefixed links and canonical URL: status=%d body=%s", page.Code, page.Body.String())
	}
	for _, path := range []string{
		"/", "/generate", "/search", "/server/about", "/server/help", "/server/help/mcp",
		"/server/privacy", "/server/terms", "/server/contact", "/server/contact?type=security",
		"/server/dpo", "/server/security", "/server/security/policy", "/server/security/thanks",
		"/server/preferences", "/server/preferences/sync", "/server/healthz",
		"/server/docs/swagger", "/server/docs/graphql",
	} {
		recorder := httptest.NewRecorder()
		h.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://example.com/wordlist"+path, nil))
		if recorder.Code != http.StatusOK && (path != "/server/healthz" || recorder.Code != http.StatusServiceUnavailable) {
			t.Errorf("prefixed page %s status = %d, want 200", path, recorder.Code)
		}
		if strings.Contains(recorder.Body.String(), `href="/server`) || strings.Contains(recorder.Body.String(), `action="/server`) || strings.Contains(recorder.Body.String(), `src="/static`) {
			t.Errorf("prefixed page %s contains an unprefixed same-origin URL", path)
		}
	}
	graphQLPage := httptest.NewRecorder()
	h.ServeHTTP(graphQLPage, httptest.NewRequest(http.MethodGet, "http://example.com/wordlist/server/docs/graphql", nil))
	if !strings.Contains(graphQLPage.Body.String(), `data-docs-script="/wordlist/static/js/docs-graphiql.js?v=test"`) {
		t.Fatal("GraphiQL script fallback did not include the configured base URL")
	}
	appScript := httptest.NewRecorder()
	h.ServeHTTP(appScript, httptest.NewRequest(http.MethodGet, "http://example.com/wordlist/static/js/app.js", nil))
	if appScript.Code != http.StatusOK || strings.Contains(appScript.Body.String(), `new URL("/static/js/app.js"`) {
		t.Fatal("application script contains an unprefixed root-relative asset URL")
	}

	manifest := httptest.NewRecorder()
	h.ServeHTTP(manifest, httptest.NewRequest(http.MethodGet, "http://example.com/wordlist/manifest.json", nil))
	if manifest.Code != http.StatusOK || !strings.Contains(manifest.Body.String(), `"scope":"/wordlist/"`) || !strings.Contains(manifest.Body.String(), `"start_url":"/wordlist/"`) {
		t.Fatalf("manifest did not use base URL scope: status=%d body=%s", manifest.Code, manifest.Body.String())
	}

	worker := httptest.NewRecorder()
	h.ServeHTTP(worker, httptest.NewRequest(http.MethodGet, "http://example.com/wordlist/sw.js", nil))
	if worker.Code != http.StatusOK || worker.Header().Get("Service-Worker-Allowed") != "/wordlist/" {
		t.Fatalf("service worker scope = %q, status=%d", worker.Header().Get("Service-Worker-Allowed"), worker.Code)
	}
}

func TestRequestIsHTTPSRequiresTrustedForwardedProto(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	request.RemoteAddr = "203.0.113.20:1234"
	request.Header.Set("X-Forwarded-Proto", "https")
	if requestIsHTTPS(&config.ServerConfig{}, request) {
		t.Fatal("untrusted forwarded proto marked the request secure")
	}
	request.RemoteAddr = "172.17.0.2:1234"
	if !requestIsHTTPS(&config.ServerConfig{}, request) {
		t.Fatal("trusted private proxy proto was not honored")
	}
}

func TestTrustedProxyDNSCacheRefreshesAfterFiveMinutes(t *testing.T) {
	const host = "proxy-cache-test.invalid"
	trustedProxyDNSCache.Lock()
	delete(trustedProxyDNSCache.records, host)
	trustedProxyDNSCache.Unlock()
	originalLookup := lookupTrustedProxyDNS
	calls := 0
	lookupTrustedProxyDNS = func(context.Context, string) ([]netip.Addr, error) {
		calls++
		return []netip.Addr{netip.MustParseAddr("203.0.113.40")}, nil
	}
	t.Cleanup(func() {
		lookupTrustedProxyDNS = originalLookup
		trustedProxyDNSCache.Lock()
		delete(trustedProxyDNSCache.records, host)
		trustedProxyDNSCache.Unlock()
	})
	peer := netip.MustParseAddr("203.0.113.40")
	firstMatch := trustedProxyDNSMatch(host, peer)
	secondMatch := trustedProxyDNSMatch(host, peer)
	if !firstMatch || !secondMatch || calls != 1 {
		t.Fatalf("DNS cache lookups = %d after two checks, want one successful resolution", calls)
	}
	trustedProxyDNSCache.Lock()
	record := trustedProxyDNSCache.records[host]
	record.expires = time.Now().Add(-time.Second)
	trustedProxyDNSCache.records[host] = record
	trustedProxyDNSCache.Unlock()
	if !trustedProxyDNSMatch(host, peer) || calls != 2 {
		t.Fatalf("DNS cache lookups = %d after expiry, want a refreshed successful resolution", calls)
	}
}

func TestBuildURLValidatesHostAndPort(t *testing.T) {
	tests := []struct {
		name string
		host string
		want string
	}{
		{name: "valid custom port", host: "example.com:8443", want: "https://example.com:8443/path"},
		{name: "default port stripped", host: "example.com:443", want: "https://example.com/path"},
		{name: "invalid host falls back", host: "evil.example/path", want: "https://example.com:64851/path"},
	}
	t.Setenv("DOMAIN", "example.com")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "64851"}}
			ConfigureURLResolver(cfg)
			request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			request.Host = tt.host
			request.TLS = &tls.ConnectionState{}
			if got := BuildURL(request, "path"); got != tt.want {
				t.Fatalf("BuildURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPlainTextNegotiationAndJSONEnvelope(t *testing.T) {
	h := testServer(t)
	textReq := httptest.NewRequest(http.MethodGet, "/api/v1/count", nil)
	textReq.Header.Set("Accept", "text/plain")
	textReq.Header.Set("User-Agent", "curl/8.0")
	textRec := httptest.NewRecorder()
	h.ServeHTTP(textRec, textReq)
	if textRec.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.HasSuffix(textRec.Body.String(), "\n") {
		t.Fatalf("text response headers/body = %q %q", textRec.Header().Get("Content-Type"), textRec.Body.String())
	}
	jsonRec := doRequest(t, h, http.MethodGet, "/api/v1/count")
	var envelope map[string]interface{}
	if err := json.Unmarshal(jsonRec.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope["ok"] != true || envelope["data"] == nil {
		t.Fatalf("success envelope = %#v", envelope)
	}
}

func TestFrontendContentNegotiation(t *testing.T) {
	h := testServer(t)
	tests := []struct {
		name      string
		accept    string
		userAgent string
		content   string
		contains  string
	}{
		{name: "default html", content: "text/html", contains: "<!doctype html>"},
		{name: "explicit html wins for curl", accept: "text/html", userAgent: "curl/8.0", content: "text/html", contains: "<!doctype html>"},
		{name: "explicit text", accept: "text/plain", content: "text/plain", contains: "ABOUT"},
		{name: "curl text", userAgent: "curl/8.0", content: "text/plain", contains: "ABOUT"},
		{name: "curl wildcard text", accept: "*/*", userAgent: "curl/8.0", content: "text/plain", contains: "ABOUT"},
		{name: "explicit json", accept: "application/json", content: "application/json", contains: `"ok": true`},
		{name: "jsonp is not json", accept: "application/jsonp", content: "text/html", contains: "<!doctype html>"},
		{name: "json sequence is not json", accept: "application/json-seq", content: "text/html", contains: "<!doctype html>"},
		{name: "zero quality json is absent", accept: "application/json;q=0", content: "text/html", contains: "<!doctype html>"},
		{name: "zero quality text is absent", accept: "text/plain;q=0", content: "text/html", contains: "<!doctype html>"},
		{name: "parameters are ignored", accept: "Application/JSON; charset=utf-8", content: "application/json", contains: `"ok": true`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
			if test.accept != "" {
				request.Header.Set("Accept", test.accept)
			}
			if test.userAgent != "" {
				request.Header.Set("User-Agent", test.userAgent)
			}
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			mediaType := strings.SplitN(response.Header().Get("Content-Type"), ";", 2)[0]
			if mediaType != test.content {
				t.Fatalf("Content-Type = %q, want %q; body = %q", mediaType, test.content, response.Body.String())
			}
			if !strings.Contains(response.Body.String(), test.contains) {
				t.Fatalf("response does not contain %q: %q", test.contains, response.Body.String())
			}
		})
	}
	text := commonhttp.HTML2TextConverter(`<h1>Title</h1><p>First &amp; second.</p><p><a href="/next">Next</a></p><ul><li>Item</li></ul><form>hidden form</form><script>secret()</script>`, 40)
	for _, expected := range []string{"TITLE", "First & second.", "Next [/next]", "• Item"} {
		if !strings.Contains(text, expected) {
			t.Errorf("HTML2TextConverter() output is missing %q: %s", expected, text)
		}
	}
	if strings.Contains(text, "hidden form") || strings.Contains(text, "secret()") {
		t.Fatalf("HTML2TextConverter() included non-interactive content: %s", text)
	}
	if !routePathMatches("/server/security/report/{tracking_id}", "/server/security/report/abc") || routePathMatches("/server/security/report/{tracking_id}", "/server/security") {
		t.Fatal("routePathMatches() did not match the expected path shape")
	}
	tokenPage := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	tokenPage.Header.Set("Accept", "application/json")
	tokenResponse := httptest.NewRecorder()
	h.ServeHTTP(tokenResponse, tokenPage)
	if tokenResponse.Code != http.StatusNotAcceptable {
		t.Fatalf("token page JSON negotiation status = %d, want %d", tokenResponse.Code, http.StatusNotAcceptable)
	}
	defaultHealth := httptest.NewRecorder()
	h.ServeHTTP(defaultHealth, httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if !strings.HasPrefix(defaultHealth.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("health default Content-Type = %q, want HTML", defaultHealth.Header().Get("Content-Type"))
	}
	cliHealth := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	cliHealth.Header.Set("User-Agent", "curl/8.0")
	cliHealthResponse := httptest.NewRecorder()
	h.ServeHTTP(cliHealthResponse, cliHealth)
	if !strings.HasPrefix(cliHealthResponse.Header().Get("Content-Type"), "text/plain") || !strings.Contains(cliHealthResponse.Body.String(), "Status:") {
		t.Fatalf("curl health response does not use the human-readable text format: %q", cliHealthResponse.Body.String())
	}
}

func TestAPIContentNegotiationUsesExactAcceptMediaRange(t *testing.T) {
	handler := testServer(t)
	tests := []struct {
		name    string
		accept  string
		content string
	}{
		{name: "explicit json", accept: "application/json", content: "application/json"},
		{name: "jsonp is not json", accept: "application/jsonp", content: "text/plain"},
		{name: "json sequence is not json", accept: "application/json-seq", content: "text/plain"},
		{name: "zero quality json is absent", accept: "application/json;q=0", content: "text/plain"},
		{name: "parameterized json", accept: "Application/JSON; charset=utf-8", content: "application/json"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
			request.Header.Set("Accept", test.accept)
			request.Header.Set("User-Agent", "curl/8.0")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			mediaType := strings.SplitN(response.Header().Get("Content-Type"), ";", 2)[0]
			if mediaType != test.content {
				t.Fatalf("Content-Type = %q, want %q; body = %q", mediaType, test.content, response.Body.String())
			}
		})
	}
}

func TestHelpPageRequiresExplicitJSONAccept(t *testing.T) {
	handler := testServer(t)
	for _, test := range []struct {
		accept string
		want   string
	}{
		{accept: "application/jsonp", want: "text/html"},
		{accept: "application/json;q=0", want: "text/html"},
		{accept: "Application/JSON; charset=utf-8", want: "application/json"},
	} {
		request := httptest.NewRequest(http.MethodGet, "/server/help", nil)
		request.Header.Set("Accept", test.accept)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		mediaType := strings.SplitN(response.Header().Get("Content-Type"), ";", 2)[0]
		if mediaType != test.want {
			t.Errorf("Accept %q help Content-Type = %q, want %q", test.accept, mediaType, test.want)
		}
	}
}

func TestFallbackErrorRequiresExplicitJSONAccept(t *testing.T) {
	for _, test := range []struct {
		accept string
		want   string
	}{
		{accept: "application/jsonp", want: "text/html"},
		{accept: "application/json;q=0", want: "text/html"},
		{accept: "Application/JSON; charset=utf-8", want: "application/json"},
	} {
		response := httptest.NewRecorder()
		renderFallbackError(response, test.accept, http.StatusInternalServerError)
		mediaType := strings.SplitN(response.Header().Get("Content-Type"), ";", 2)[0]
		if mediaType != test.want {
			t.Errorf("Accept %q fallback Content-Type = %q, want %q", test.accept, mediaType, test.want)
		}
	}
}

func TestUnversionedAPIAliasesMatchCanonicalResponses(t *testing.T) {
	handler := testServer(t)
	tests := []struct {
		name      string
		alias     string
		canonical string
		method    string
		accept    string
		content   string
		body      string
	}{
		{name: "swagger", alias: "/api/swagger", canonical: "/api/v1/server/swagger", method: http.MethodGet, accept: "application/json"},
		{name: "graphql", alias: "/api/graphql", canonical: "/api/v1/server/graphql", method: http.MethodPost, accept: "application/json", content: "application/json", body: `{"query":"{ count { count } }"}`},
		{name: "health", alias: "/api/healthz", canonical: "/api/v1/server/healthz", method: http.MethodGet, accept: "application/json"},
		{name: "api mcp", alias: "/api/mcp", canonical: "/api/v1/server/mcp", method: http.MethodPost, accept: "application/json, text/event-stream", content: "application/json", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
		{name: "root mcp", alias: "/mcp", canonical: "/api/v1/server/mcp", method: http.MethodPost, accept: "application/json, text/event-stream", content: "application/json", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := func(path string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(test.method, path, strings.NewReader(test.body))
				req.Host = "api.example.test"
				req.Header.Set("Accept", test.accept)
				if test.content != "" {
					req.Header.Set("Content-Type", test.content)
				}
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, req)
				return response
			}
			alias, canonical := request(test.alias), request(test.canonical)
			aliasHeader, aliasBody := comparableAliasResponse(alias)
			canonicalHeader, canonicalBody := comparableAliasResponse(canonical)
			if alias.Code != canonical.Code || !reflect.DeepEqual(aliasHeader, canonicalHeader) || !bytes.Equal(aliasBody, canonicalBody) {
				t.Fatalf("alias response differs from canonical: alias=(%d, %#v, %q), canonical=(%d, %#v, %q)", alias.Code, alias.Header(), alias.Body.String(), canonical.Code, canonical.Header(), canonical.Body.String())
			}
		})
	}
	metricsHandler := New(metricsTestConfig(), "test").Handler
	for _, test := range []struct {
		name      string
		alias     string
		canonical string
	}{
		{name: "prometheus metrics", alias: "/api/metrics", canonical: "/api/v1/server/metrics"},
		{name: "loki metrics", alias: "/api/metrics/loki", canonical: "/api/v1/server/metrics/loki"},
		{name: "grafana metrics", alias: "/api/metrics/grafana", canonical: "/api/v1/server/metrics/grafana"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := func(path string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				response := httptest.NewRecorder()
				metricsHandler.ServeHTTP(response, req)
				return response
			}
			alias, canonical := request(test.alias), request(test.canonical)
			aliasHeader, aliasBody := comparableAliasResponse(alias)
			canonicalHeader, canonicalBody := comparableAliasResponse(canonical)
			if alias.Code != canonical.Code || !reflect.DeepEqual(aliasHeader, canonicalHeader) || !bytes.Equal(aliasBody, canonicalBody) {
				t.Fatalf("metrics alias response differs from canonical: alias=(%d, %#v, %q), canonical=(%d, %#v, %q)", alias.Code, alias.Header(), alias.Body.String(), canonical.Code, canonical.Header(), canonical.Body.String())
			}
		})
	}
}

func comparableAliasResponse(response *httptest.ResponseRecorder) (http.Header, []byte) {
	header := response.Header().Clone()
	header.Del("X-Request-ID")
	body := response.Body.Bytes()
	var value any
	if json.Unmarshal(body, &value) == nil {
		stripRequestIDFields(value)
		if normalized, err := json.Marshal(value); err == nil {
			body = normalized
		}
	}
	return header, body
}

func stripRequestIDFields(value any) {
	switch typed := value.(type) {
	case map[string]any:
		delete(typed, "request_id")
		for _, child := range typed {
			stripRequestIDFields(child)
		}
	case []any:
		for _, child := range typed {
			stripRequestIDFields(child)
		}
	}
}

func TestFrontendNegotiationRecognizesEmptyAndProjectClients(t *testing.T) {
	var receivedPath, receivedAccept string
	next := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		receivedPath, receivedAccept = request.URL.Path, request.Header.Get("Accept")
		if strings.HasPrefix(request.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><body><h1>About</h1></body></html>"))
	})
	handler := frontendNegotiationMiddleware(&config.ServerConfig{})(next)
	emptyAgent := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	emptyAgentResponse := httptest.NewRecorder()
	handler.ServeHTTP(emptyAgentResponse, emptyAgent)
	if emptyAgentResponse.Header().Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(emptyAgentResponse.Body.String(), "<h1>About</h1>") {
		t.Fatalf("empty User-Agent did not receive browser HTML: %q %q", emptyAgentResponse.Header().Get("Content-Type"), emptyAgentResponse.Body.String())
	}
	cliRequest := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	cliRequest.Header.Set("User-Agent", "wordList-cli/1.0")
	cliResponse := httptest.NewRecorder()
	handler.ServeHTTP(cliResponse, cliRequest)
	if receivedPath != "/api/v1/server/about" || receivedAccept != "" || cliResponse.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("project CLI negotiation path=%q Accept=%q Content-Type=%q", receivedPath, receivedAccept, cliResponse.Header().Get("Content-Type"))
	}
	cliWildcardRequest := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	cliWildcardRequest.Header.Set("User-Agent", "wordList-cli/1.0")
	cliWildcardRequest.Header.Set("Accept", "*/*")
	cliWildcardResponse := httptest.NewRecorder()
	handler.ServeHTTP(cliWildcardResponse, cliWildcardRequest)
	if receivedPath != "/api/v1/server/about" || receivedAccept != "*/*" || cliWildcardResponse.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("project CLI wildcard negotiation path=%q Accept=%q Content-Type=%q", receivedPath, receivedAccept, cliWildcardResponse.Header().Get("Content-Type"))
	}
	textBrowserRequest := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	textBrowserRequest.Header.Set("User-Agent", "Lynx/2.8.9")
	textBrowserRequest.Header.Set("Accept", "text/html")
	textBrowserResponse := httptest.NewRecorder()
	handler.ServeHTTP(textBrowserResponse, textBrowserRequest)
	if receivedPath != "/server/about" || receivedAccept != "text/html" || textBrowserResponse.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("text-browser negotiation path=%q Accept=%q Content-Type=%q", receivedPath, receivedAccept, textBrowserResponse.Header().Get("Content-Type"))
	}
}

func TestHealthContentNegotiation(t *testing.T) {
	h := testServer(t)
	statusRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	statusRequest.Header.Set("Accept", "application/json")
	statusResponse := httptest.NewRecorder()
	h.ServeHTTP(statusResponse, statusRequest)
	var statusPayload struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(statusResponse.Body.Bytes(), &statusPayload); err != nil {
		t.Fatalf("JSON health response is invalid: %v", err)
	}
	assertHealthStatusCode(t, statusResponse.Code, statusPayload.Status)
	wantStatusCode := http.StatusOK
	if statusPayload.Status == "unhealthy" || statusPayload.Status == "maintenance" || statusPayload.Status == "shutting_down" {
		wantStatusCode = http.StatusServiceUnavailable
	}
	for _, accept := range []string{"application/json", "text/plain", "text/html"} {
		req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
		req.Header.Set("Accept", accept)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		mediaType := strings.SplitN(rec.Header().Get("Content-Type"), ";", 2)[0]
		wantMediaType := map[string]string{"application/json": "application/json", "text/plain": "text/plain", "text/html": "text/html"}[accept]
		if mediaType != wantMediaType {
			t.Errorf("Accept %q Content-Type = %q, want %q", accept, rec.Header().Get("Content-Type"), wantMediaType)
		}
		if rec.Code != wantStatusCode {
			t.Errorf("Accept %q health status code = %d for status %q, want %d", accept, rec.Code, statusPayload.Status, wantStatusCode)
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); accept == "application/json" {
			if err != nil {
				t.Fatalf("JSON health response is invalid: %v", err)
			}
			for _, key := range []string{"project", "status", "version", "go_version", "build", "uptime", "mode", "timestamp", "features", "checks", "stats"} {
				if _, ok := payload[key]; !ok {
					t.Errorf("JSON health response is missing %q", key)
				}
			}
			var status string
			if err := json.Unmarshal(payload["status"], &status); err != nil {
				t.Errorf("JSON health status is invalid: %v", err)
			} else {
				assertHealthStatusCode(t, rec.Code, status)
			}
		} else if accept == "text/plain" {
			body := rec.Body.String()
			if !strings.Contains(body, "Status:") || strings.TrimSpace(body) == "" || strings.Contains(body, "word_count:") {
				t.Errorf("text health response has invalid frontend structure: %q", body)
			}
		} else if !strings.Contains(rec.Body.String(), "<!doctype html>") {
			t.Errorf("HTML health response missing shell")
		}
	}
	for _, test := range []struct {
		accept string
		want   string
	}{
		{accept: "application/jsonp", want: "text/html"},
		{accept: "application/json-seq", want: "text/html"},
		{accept: "application/json;q=0", want: "text/html"},
		{accept: "text/plain;q=0", want: "text/html"},
		{accept: "Application/JSON; charset=utf-8", want: "application/json"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
		req.Header.Set("Accept", test.accept)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		mediaType := strings.SplitN(rec.Header().Get("Content-Type"), ";", 2)[0]
		if mediaType != test.want {
			t.Errorf("Accept %q health Content-Type = %q, want %q", test.accept, mediaType, test.want)
		}
	}
}

func assertHealthStatusCode(t *testing.T, code int, status string) {
	t.Helper()
	wantCode := http.StatusOK
	switch status {
	case "healthy", "degraded", "restart_required":
	case "unhealthy", "maintenance", "shutting_down":
		wantCode = http.StatusServiceUnavailable
	default:
		t.Errorf("unexpected health status %q", status)
		return
	}
	if code != wantCode {
		t.Errorf("health status %q HTTP code = %d, want %d", status, code, wantCode)
	}
}

func TestDebugEndpointsRequireOperatorToken(t *testing.T) {
	t.Setenv("DEBUG", "")
	if err := mode.InitializeWithConfig("debug", "", false, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mode.InitializeWithConfig("production", "", false, true) })
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Address: "127.0.0.1", Port: "64851"}}
	cfg.Server.Debug.Pprof = true
	cfg.Server.Debug.RuntimeEndpoints = true
	cfg.Server.RateLimit.AuthFailures.Requests = 1000000
	cfg.Server.RateLimit.AuthFailures.PrefixRequests = 1000000
	cfg.Server.RateLimit.AuthFailures.GlobalRequests = 1000000
	cfg.Secrets.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "debug.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	h := NewWithStore(cfg, "test", store).Handler
	_, ownerToken, err := store.CreateOwnerToken(context.Background(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/debug/memory", "/debug/pprof", "/debug/vars", "/debug/components"} {
		requests := []struct {
			name   string
			token  string
			query  bool
			status int
		}{
			{name: "missing", status: http.StatusUnauthorized},
			{name: "wrong", token: "adm_wrong-token", status: http.StatusUnauthorized},
			{name: "owner", token: ownerToken, status: http.StatusForbidden},
			{name: "query", token: cfg.Secrets.Server.Token, query: true, status: http.StatusUnauthorized},
			{name: "operator", token: cfg.Secrets.Server.Token, status: http.StatusOK},
		}
		for _, test := range requests {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			if test.query {
				request.URL.RawQuery = "token=" + url.QueryEscape(test.token)
			} else if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Errorf("%s %s status = %d, want %d", test.name, path, response.Code, test.status)
			}
			if test.name != "operator" && test.token != "" && strings.Contains(response.Body.String(), test.token) {
				t.Errorf("%s %s response leaked a supplied token", test.name, path)
			}
			if test.name == "operator" && path == "/debug/vars" && strings.Contains(response.Body.String(), cfg.Secrets.Server.Token) {
				t.Error("debug variables exposed the operator token")
			}
		}
	}
	errorRequest := httptest.NewRequest(http.MethodGet, "/debug/error500", nil)
	errorRequest.Header.Set("Authorization", "Bearer "+cfg.Secrets.Server.Token)
	errorResponse := httptest.NewRecorder()
	h.ServeHTTP(errorResponse, errorRequest)
	if errorResponse.Code != http.StatusInternalServerError {
		t.Errorf("authenticated /debug/error500 status = %d, want 500", errorResponse.Code)
	}
}
