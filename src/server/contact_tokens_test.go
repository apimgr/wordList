package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/go-chi/chi/v5"
)

func contactTokenTestStore(t *testing.T) *database.Store {
	t.Helper()
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestContactFormTokenTimingTamperAndReplay(t *testing.T) {
	store := contactTokenTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	token, err := issueContactFormToken(context.Background(), store, now)
	if err != nil {
		t.Fatal(err)
	}
	if consumeContactFormToken(context.Background(), store, token, now.Add(2*time.Second)) {
		t.Fatal("accepted a form token before the minimum fill time")
	}
	if consumeContactFormToken(context.Background(), store, token+"x", now.Add(4*time.Second)) {
		t.Fatal("accepted a forged form token")
	}
	if !consumeContactFormToken(context.Background(), store, token, now.Add(4*time.Second)) {
		t.Fatal("rejected a valid form token")
	}
	if consumeContactFormToken(context.Background(), store, token, now.Add(5*time.Second)) {
		t.Fatal("accepted a replayed form token")
	}
	expired, err := issueContactFormToken(context.Background(), store, now.Add(-13*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if consumeContactFormToken(context.Background(), store, expired, now) {
		t.Fatal("accepted an expired form token")
	}
}

func TestInstallationSecretRotationKeepsInflightContactProofsAndIDsValid(t *testing.T) {
	ctx := context.Background()
	store := contactTokenTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	oldSecret, err := store.InstallationSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	formToken, err := issueContactFormToken(ctx, store, now)
	if err != nil {
		t.Fatal(err)
	}
	fields := url.Values{"type": {"security"}, "email": {"researcher@example.test"}, "summary": {"rotation"}}
	reviewToken, err := issueContactReviewToken(ctx, store, fields, false, now)
	if err != nil {
		t.Fatal(err)
	}
	nextSecret := []byte("abcdef0123456789abcdef0123456789")
	if err := store.RotateInstallationSecret(ctx, nextSecret, now); err != nil {
		t.Fatal(err)
	}
	if !consumeContactFormToken(ctx, store, formToken, now.Add(4*time.Second)) {
		t.Fatal("rejected an in-flight form proof signed by the grace secret")
	}
	if valid, _ := consumeContactReviewToken(ctx, store, reviewToken, fields, now.Add(3*time.Second)); !valid {
		t.Fatal("rejected an in-flight review proof signed by the grace secret")
	}
	securityID := rotatingSecurityID(oldSecret, now.Unix())
	if !validSecurityID(ctx, store, securityID, now.Unix()) {
		t.Fatal("rejected a security id signed by the previous installation secret during grace")
	}
	if err := store.SetAppSecret(ctx, "installation_secret_previous_until", now.Add(-time.Second).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if validSecurityID(ctx, store, securityID, now.Unix()) {
		t.Fatal("accepted a security id signed by the previous secret after its grace period")
	}
}

func TestContactReviewTokenBindsFieldsAndIsSingleUse(t *testing.T) {
	store := contactTokenTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	fields := url.Values{"type": {"security"}, "email": {"researcher@example.com"}, "summary": {"test issue"}}
	token, err := issueContactReviewToken(context.Background(), store, fields, true, now)
	if err != nil {
		t.Fatal(err)
	}
	if valid, _ := consumeContactReviewToken(context.Background(), store, token, fields, now.Add(time.Second)); valid {
		t.Fatal("accepted a review token before the review minimum age")
	}
	changed := url.Values{"type": {fields.Get("type")}, "email": {fields.Get("email")}, "summary": {"altered issue"}}
	if valid, _ := consumeContactReviewToken(context.Background(), store, token, changed, now.Add(3*time.Second)); valid {
		t.Fatal("accepted a review token after a field changed")
	}
	valid, discard := consumeContactReviewToken(context.Background(), store, token, fields, now.Add(3*time.Second))
	if !valid || !discard {
		t.Fatalf("valid review result = %v, discard=%v", valid, discard)
	}
	if valid, _ := consumeContactReviewToken(context.Background(), store, token, fields, now.Add(4*time.Second)); valid {
		t.Fatal("accepted a review token replay")
	}
}

func TestContactReviewProofIgnoresCSRFField(t *testing.T) {
	store := contactTokenTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	fields := url.Values{"type": {"abuse"}, "email": {"person@example.test"}, "message": {"Report"}}
	token, err := issueContactReviewToken(context.Background(), store, fields, false, now)
	if err != nil {
		t.Fatal(err)
	}
	fields.Set("csrf_token", "csrf")
	valid, _ := consumeContactReviewToken(context.Background(), store, token, fields, now.Add(3*time.Second))
	if !valid {
		t.Fatal("CSRF field changed the contact review payload")
	}
}

func TestContactReviewTokenRejectsExpiryAndChangedNormalization(t *testing.T) {
	store := contactTokenTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	fields := url.Values{"type": {"abuse"}, "message": {"same  message"}}
	token, err := issueContactReviewToken(context.Background(), store, fields, false, now.Add(-16*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if valid, _ := consumeContactReviewToken(context.Background(), store, token, fields, now); valid {
		t.Fatal("accepted an expired review token")
	}
	if contactPayloadHash(url.Values{"message": {"same message"}, "type": {"abuse"}}) != contactPayloadHash(fields) {
		t.Fatal("payload digest did not normalize whitespace")
	}
}

func TestContactReviewFieldsPreserveBusinessDataAndExcludeProofs(t *testing.T) {
	values := url.Values{
		"type":           {"abuse"},
		"email":          {"person@example.com"},
		"subject":        {"A report"},
		"csrf_token":     {"csrf"},
		"form_token":     {"form"},
		"captcha_id":     {"captcha"},
		"captcha_answer": {"42"},
		"website":        {""},
	}
	fields := contactReviewHiddenFields(values)
	if len(fields) != 4 {
		t.Fatalf("review hidden fields = %#v", fields)
	}
	for _, field := range fields {
		if field.Name == "csrf_token" || field.Name == "form_token" || field.Name == "captcha_id" || field.Name == "captcha_answer" {
			t.Fatalf("review included a one-step proof: %#v", field)
		}
	}
	if got := contactReviewSubject("security", map[string]string{"vulnerability_summary": "Issue"}); got != "Issue" {
		t.Fatalf("security review subject = %q", got)
	}
}

func TestContactShapeChecksRequiredFieldsAndHeaderControls(t *testing.T) {
	values := url.Values{
		"type": {"privacy"}, "name": {"Requester"}, "email": {"requester@example.com"},
		"request_kind": {"access"}, "subject": {"Data request"}, "message": {"First line\nSecond line"},
	}
	if !validContactShape("privacy", values) {
		t.Fatal("rejected a valid privacy request with a multiline message")
	}
	values.Set("name", "Bad\nName")
	if validContactShape("privacy", values) {
		t.Fatal("accepted a name containing a header control character")
	}
	values.Set("name", "Requester")
	values.Set("unexpected", "value")
	if validContactShape("privacy", values) {
		t.Fatal("accepted an unknown field")
	}
}

func TestSecurityContactIgnoresEmptyConditionalCreditHandle(t *testing.T) {
	values := url.Values{
		"type": {"security"}, "name": {"Researcher"}, "email": {"researcher@example.com"},
		"component": {"API"}, "severity": {"high"}, "vulnerability_summary": {"Issue"},
		"steps": {"Reproduce"}, "impact": {"Unauthorized access"}, "credit_preference": {"no"},
		"credit_handle": {""}, "coordinated_disclosure": {"true"}, "app_version": {"1.0.0"},
		"commit_hash": {"abc1234"}, "timestamp": {time.Now().UTC().Format(time.RFC3339)},
		"request_user_agent": {"test-agent"}, "security_id": {"0123456789abcdef"},
	}
	if !validContactShape("security", values) {
		t.Fatalf("empty conditional credit handle was rejected: %#v", contactShapeErrors("security", values))
	}
	values.Set("credit_handle", "researcher")
	if validContactShape("security", values) {
		t.Fatal("accepted a credit handle when credit preference is not handle")
	}
}

func TestContactOriginRequiresSameOriginEvidence(t *testing.T) {
	t.Setenv("DOMAIN", "")
	ConfigureURLResolver(&config.ServerConfig{})
	request := httptest.NewRequest(http.MethodPost, "http://example.com/server/contact", nil)
	if validContactOrigin(&config.ServerConfig{}, request) {
		t.Fatal("accepted a post without origin evidence")
	}
	request.Header.Set("Origin", "http://example.com")
	if !validContactOrigin(&config.ServerConfig{}, request) {
		t.Fatal("rejected a matching Origin")
	}
	request.Header.Set("Origin", "https://example.com")
	if validContactOrigin(&config.ServerConfig{}, request) {
		t.Fatal("accepted a mismatched Origin scheme")
	}
	request.Header.Del("Origin")
	request.Header.Set("Referer", "http://example.com/server/contact?type=privacy")
	if !validContactOrigin(&config.ServerConfig{}, request) {
		t.Fatal("rejected a same-origin Referer")
	}
	request.Header.Del("Referer")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	if !validContactOrigin(&config.ServerConfig{}, request) {
		t.Fatal("rejected same-origin fetch metadata")
	}
	request.Header.Set("Sec-Fetch-Site", "same-site")
	if validContactOrigin(&config.ServerConfig{}, request) {
		t.Fatal("accepted non-same-origin fetch metadata")
	}
}

func TestContactAntispamMarkupLinksAndDuplicateNormalization(t *testing.T) {
	for _, input := range []string{"<x", "</x", "<!doctype html", "<a href=\"https://elsewhere.test\">x</a>", "[url=https://elsewhere.test]x[/url]", "&lt;script&gt;"} {
		if !contactTextHasMarkup(input) {
			t.Errorf("markup detector accepted %q", input)
		}
	}
	if got := contactLinkHosts("mail person@example.test and https://other.example/path"); len(got) != 1 || got[0] != "other.example" {
		t.Fatalf("link hosts = %#v", got)
	}
	first := url.Values{"email": {" A@Example.test "}, "subject": {"Same  subject"}, "message": {"same\nmessage"}}
	second := url.Values{"email": {"a@example.test"}, "subject": {"same subject"}, "message": {"same message"}}
	if normalizedContactDuplicateKey(first) != normalizedContactDuplicateKey(second) {
		t.Fatal("duplicate normalization did not trim, lowercase, and collapse whitespace")
	}
}

func TestContactDuplicateReservationSerializesConcurrentDelivery(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Pages.Contact.Antispam.DuplicateWindowHours = 1
	values := url.Values{
		"email":   {"reservation@example.test"},
		"subject": {"Concurrent report"},
		"message": {"One accepted delivery"},
	}

	duplicate, finish, available := reserveContactSubmission(cfg, values, time.Now())
	if duplicate || !available || finish == nil {
		t.Fatalf("first reservation = duplicate %v, finish %v, available %v", duplicate, finish != nil, available)
	}
	defer finish(false)

	started := make(chan struct{})
	result := make(chan bool, 1)
	go func() {
		close(started)
		duplicate, finish, available := reserveContactSubmission(cfg, values, time.Now())
		if finish != nil {
			finish(false)
		}
		result <- duplicate && available
	}()
	<-started
	select {
	case <-result:
		t.Fatal("concurrent reservation completed before the first delivery")
	case <-time.After(20 * time.Millisecond):
	}

	finish(true)
	select {
	case duplicate := <-result:
		if !duplicate {
			t.Fatal("concurrent reservation was not classified as duplicate after delivery")
		}
	case <-time.After(time.Second):
		t.Fatal("concurrent duplicate reservation did not finish")
	}
}

func TestContactDuplicateReservationAllowsRetryAfterDeliveryFailure(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Pages.Contact.Antispam.DuplicateWindowHours = 1
	values := url.Values{
		"email":   {"retry-reservation@example.test"},
		"subject": {"Retry after delivery failure"},
		"message": {"The first delivery did not complete"},
	}
	duplicate, finish, available := reserveContactSubmission(cfg, values, time.Now())
	if duplicate || !available || finish == nil {
		t.Fatalf("first reservation = duplicate %v, finish %v, available %v", duplicate, finish != nil, available)
	}
	finish(false)

	duplicate, retryFinish, available := reserveContactSubmission(cfg, values, time.Now())
	if duplicate || !available || retryFinish == nil {
		t.Fatalf("retry reservation = duplicate %v, finish %v, available %v", duplicate, retryFinish != nil, available)
	}
	retryFinish(true)

	duplicate, finish, available = reserveContactSubmission(cfg, values, time.Now())
	if !duplicate || !available || finish != nil {
		t.Fatalf("completed delivery reservation = duplicate %v, finish %v, available %v", duplicate, finish != nil, available)
	}
}

func TestContactRateSixthSubmissionAndStrikeBan(t *testing.T) {
	now := time.Now()
	ip := "198.51.100.77:54321"
	request := httptest.NewRequest(http.MethodPost, "http://example.test/server/contact", nil)
	request.RemoteAddr = ip
	cfg := &config.ServerConfig{}
	cfg.Server.Pages.Contact.Antispam = config.ContactAntispamConfig{
		Window: "1h", PerIP: 5, PerEmail: 20, Global: 100, Strikes: 3, BanHours: 2,
	}
	for count := 0; count < 5; count++ {
		if reason, _ := checkContactRate(cfg, request, "sender-unique@example.test", now.Add(time.Duration(count)*time.Second), true); reason != "" {
			t.Fatalf("submission %d was blocked: %s", count+1, reason)
		}
	}
	if reason, retry := checkContactRate(cfg, request, "sender-unique@example.test", now.Add(6*time.Second), false); reason != "rate_ip" || retry <= 0 {
		t.Fatalf("sixth submission result = %q, %v", reason, retry)
	}
	for count := 0; count < 3; count++ {
		recordContactStrike(cfg, request, now.Add(time.Minute+time.Duration(count)*time.Second))
	}
	if reason, _ := checkContactRate(cfg, request, "other@example.test", now.Add(2*time.Minute), false); reason != "banned" {
		t.Fatalf("three strikes did not ban client: %q", reason)
	}
}

func TestContactCaptchaIsSingleUseAndNoScriptRequestsUseSimpleProvider(t *testing.T) {
	store := contactTokenTestStore(t)
	now := time.Now().UTC()
	answer := "19"
	digest := sha256.Sum256([]byte(answer))
	if err := store.CreateCaptchaChallenge(context.Background(), "challenge-test", hex.EncodeToString(digest[:]), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !consumeStoredContactChallenge(context.Background(), store, "challenge-test", " 19 ", now) {
		t.Fatal("valid simple CAPTCHA answer was rejected")
	}
	if consumeStoredContactChallenge(context.Background(), store, "challenge-test", answer, now) {
		t.Fatal("simple CAPTCHA challenge was reusable")
	}
	cfg := &config.ServerConfig{}
	cfg.Server.Pages.Contact.Captcha = "hcaptcha"
	clearnet := httptest.NewRequest(http.MethodGet, "https://example.test/server/contact", nil)
	if got := contactCaptchaProvider(cfg, clearnet); got != "hcaptcha" {
		t.Fatalf("clearnet CAPTCHA provider = %q", got)
	}
	onion := httptest.NewRequest(http.MethodGet, "http://exampleonion.onion/server/contact", nil)
	if got := contactCaptchaProvider(cfg, onion); got != "simple" {
		t.Fatalf("onion CAPTCHA provider = %q", got)
	}
	textBrowser := httptest.NewRequest(http.MethodGet, "https://example.test/server/contact", nil)
	textBrowser.Header.Set("User-Agent", "Lynx/2.8.9")
	if got := contactCaptchaProvider(cfg, textBrowser); got != "simple" {
		t.Fatalf("text-browser CAPTCHA provider = %q", got)
	}
}

func TestContactContentAllowsOnlyExistingLocalReportedRoutes(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Pages.Contact.Antispam = config.ContactAntispamConfig{MaxLinks: 3, RejectMarkup: true}
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/contact", nil)
	router := chi.NewRouter()
	router.Get("/known", func(w http.ResponseWriter, r *http.Request) {
		values := url.Values{
			"type": {"abuse"}, "reported_url": {"https://example.test/known"},
			"name": {"Reporter"}, "email": {"reporter@example.test"}, "reason": {"other"},
			"subject": {"A report"}, "message": {"Details at https://example.test/known"},
		}
		if violations := validateContactContent(cfg, r, "abuse", values); len(violations) != 0 {
			t.Errorf("same-host report to a live route was rejected: %#v", violations)
		}
		values.Set("reported_url", "https://example.test/missing")
		if violations := validateContactContent(cfg, r, "abuse", values); len(violations) == 0 {
			t.Error("report to an unmatched route was accepted")
		}
		values.Set("reported_url", "https://example.test/known")
		values.Set("message", "Link https://elsewhere.example/path")
		if violations := validateContactContent(cfg, r, "abuse", values); len(violations) == 0 {
			t.Error("external host link was accepted")
		}
		values.Set("type", "security")
		if violations := validateContactContent(cfg, r, "security", values); len(violations) != 0 {
			t.Errorf("security report link was rejected: %#v", violations)
		}
	})
	router.ServeHTTP(httptest.NewRecorder(), request)
}

func TestSecurityReportResearcherLanguageUsesAvailablePreferences(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.I18N.DefaultLanguage = "fr"
	cfg.Server.I18N.AvailableLanguages = []string{"en", "es", "fr"}

	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/contact?lang=de", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "es"})
	request.Header.Set("Accept-Language", "fr;q=0.9,en;q=0.8")
	if got := securityReportResearcherLanguage(cfg, request); got != "es" {
		t.Fatalf("cookie language = %q, want es", got)
	}

	request = httptest.NewRequest(http.MethodPost, "https://example.test/server/contact?lang=de", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "de"})
	request.Header.Set("Accept-Language", "de;q=1,es;q=0.7,fr;q=0.9")
	if got := securityReportResearcherLanguage(cfg, request); got != "fr" {
		t.Fatalf("available Accept-Language match = %q, want fr", got)
	}

	request = httptest.NewRequest(http.MethodPost, "https://example.test/server/contact", nil)
	request.Header.Set("Accept-Language", "de,ja")
	if got := securityReportResearcherLanguage(cfg, request); got != "fr" {
		t.Fatalf("configured language fallback = %q, want fr", got)
	}

	cfg.Server.I18N.DefaultLanguage = "de"
	if got := securityReportResearcherLanguage(cfg, request); got != "en" {
		t.Fatalf("unsupported configured fallback = %q, want en", got)
	}
}

func TestContactShapeRejectsMissingTypeAndDMCAConfirmations(t *testing.T) {
	if validContactShape("", url.Values{"name": {"Reporter"}, "email": {"r@example.test"}}) {
		t.Fatal("accepted a missing contact type")
	}
	if validContactShape("support", url.Values{"type": {"support"}, "name": {"Reporter"}, "email": {"r@example.test"}}) {
		t.Fatal("accepted an unsupported contact type")
	}
	dmca := url.Values{
		"type": {"dmca"}, "name": {"Reporter"}, "email": {"r@example.test"},
		"reported_url": {"https://example.test/known"}, "copyrighted_work": {"Work"},
		"subject": {"Notice"}, "message": {"Details"},
	}
	for _, field := range []string{"good_faith", "accuracy", "signature"} {
		if validContactShape("dmca", dmca) {
			t.Fatalf("accepted a DMCA notice missing %s", field)
		}
		if field == "good_faith" || field == "accuracy" {
			dmca.Set(field, "true")
		} else {
			dmca.Set(field, "Reporter")
		}
	}
	if !validContactShape("dmca", dmca) {
		t.Fatalf("rejected a complete DMCA notice: %#v", contactShapeErrors("dmca", dmca))
	}
}

func TestContactProviderCaptchaVerifierSuccessAndFailure(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Pages.Contact.Captcha = "hcaptcha"
	cfg.Server.Pages.Contact.CaptchaSecretKey = "test-secret"
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/contact", nil)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("secret") != "test-secret" || r.Form.Get("response") != "provider-token" {
			t.Errorf("provider verification form = %#v, parse error = %v", r.Form, err)
		}
		if r.Form.Has("remoteip") {
			t.Error("hCaptcha request unexpectedly included remoteip")
		}
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	ok, unavailable := verifyContactProviderCaptchaAt(context.Background(), cfg, request, "provider-token", provider.URL, provider.Client())
	if !ok || unavailable {
		t.Fatalf("valid provider response = valid %v, unavailable %v", ok, unavailable)
	}
	provider.Close()
	closedClient := &http.Client{Timeout: time.Second}
	ok, unavailable = verifyContactProviderCaptchaAt(context.Background(), cfg, request, "provider-token", provider.URL, closedClient)
	if ok || !unavailable {
		t.Fatalf("unreachable provider response = valid %v, unavailable %v", ok, unavailable)
	}
	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":false}`))
	}))
	defer invalid.Close()
	ok, unavailable = verifyContactProviderCaptchaAt(context.Background(), cfg, request, "bad-token", invalid.URL, invalid.Client())
	if ok || unavailable {
		t.Fatalf("invalid provider token = valid %v, unavailable %v", ok, unavailable)
	}
}
