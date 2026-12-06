package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/email"
)

type contactSMTPFixture struct {
	listener net.Listener
	messages chan []byte
	test     *testing.T
}

func TestContactSubmissionURLPreservesValidLanguage(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/server/contact?lang=es&type=general", nil)
	target, err := url.Parse(contactSubmissionURL(request, "", false))
	if err != nil {
		t.Fatal(err)
	}
	if target.Query().Get("lang") != "es" || target.Query().Get("type") != "general" || target.Query().Get("submitted") != "1" {
		t.Fatalf("contact receipt query lost request state: %s", target.RawQuery)
	}
}

func startContactSMTPFixture(t *testing.T) *contactSMTPFixture {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fixture := &contactSMTPFixture{listener: listener, messages: make(chan []byte, 8), test: t}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go fixture.serve(connection)
		}
	}()
	return fixture
}

func (fixture *contactSMTPFixture) serve(connection net.Conn) {
	defer func() {
		if err := connection.Close(); err != nil {
			fixture.test.Errorf("close SMTP fixture connection: %v", err)
		}
	}()
	reader := bufio.NewReader(connection)
	writer := bufio.NewWriter(connection)
	write := func(value string) bool {
		if _, err := writer.WriteString(value); err != nil {
			return false
		}
		return writer.Flush() == nil
	}
	if !write("220 contact-test ESMTP\r\n") {
		return
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(command, "EHLO ") || strings.HasPrefix(command, "HELO "):
			if !write("250-contact-test\r\n250 SIZE 1048576\r\n") {
				return
			}
		case strings.HasPrefix(command, "MAIL FROM:") || strings.HasPrefix(command, "RCPT TO:"):
			if !write("250 accepted\r\n") {
				return
			}
		case command == "DATA":
			if !write("354 send message\r\n") {
				return
			}
			var message bytes.Buffer
			for {
				dataLine, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if dataLine == ".\r\n" || dataLine == ".\n" {
					break
				}
				message.WriteString(dataLine)
			}
			fixture.messages <- message.Bytes()
			if !write("250 queued\r\n") {
				return
			}
		case command == "QUIT":
			_ = write("221 goodbye\r\n")
			return
		default:
			if !write("250 ok\r\n") {
				return
			}
		}
	}
}

func TestContactHoneypotGetsReviewAndSilentConfirm(t *testing.T) {
	handler, store := testTokenServer(t)
	form, csrf := newContactPrivacyForm(t, handler, store, "honeypot@example.test", "198.51.100.91:1234", true)
	review := postContactPrivacyForm(t, handler, form, csrf, "198.51.100.91:1234")
	if !strings.Contains(review.Body.String(), `class="section-card contact-review contact-review-panel"`) || !strings.Contains(review.Body.String(), "honeypot@example.test") || !strings.Contains(review.Body.String(), "Privacy request") {
		t.Fatalf("honeypot did not receive a normal review: status=%d body=%s", review.Code, review.Body.String())
	}
	reviewToken := contactHiddenValue(review.Body.String(), "review_token")
	if reviewToken == "" {
		t.Fatal("honeypot review did not include a signed review token")
	}
	time.Sleep(2100 * time.Millisecond)
	form.Set("step", "confirm")
	form.Set("review_token", reviewToken)
	form.Set("confirmed", "true")
	confirmed := postContactValues(t, handler, form, csrf, "198.51.100.91:1234")
	if confirmed.Code != http.StatusSeeOther || !strings.Contains(confirmed.Header().Get("Location"), "submitted=1") {
		t.Fatalf("honeypot confirm response = %d, location=%q", confirmed.Code, confirmed.Header().Get("Location"))
	}
	var reports int
	if err := store.ReadDB().QueryRow(`SELECT COUNT(*) FROM security_reports`).Scan(&reports); err != nil {
		t.Fatal(err)
	}
	if reports != 0 {
		t.Fatalf("honeypot confirm stored %d security reports", reports)
	}
}

func TestContactDuplicateSendsOneConfiguredFromEmail(t *testing.T) {
	fixture := startContactSMTPFixture(t)
	port, err := strconv.Atoi(strings.Split(fixture.listener.Addr().String(), ":")[1])
	if err != nil {
		t.Fatal(err)
	}
	mailer := email.NewManager(email.Config{Host: "127.0.0.1", Port: port, TLS: email.TLSNone, Timeout: 2 * time.Second})
	if err := mailer.Check(context.Background()); err != nil {
		t.Fatalf("SMTP fixture readiness check: %v", err)
	}
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Address: "0.0.0.0", Port: "64851"}, WebUI: config.WebUIConfig{Theme: "dark"}}
	cfg.Server.I18N.DefaultLanguage = "es"
	cfg.Server.I18N.AvailableLanguages = []string{"en", "es", "fr"}
	cfg.Server.Pages.Contact = testContactPageConfig()
	cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 0
	cfg.Server.Pages.Contact.Antispam.PerIP = 20
	cfg.Server.Pages.Contact.Antispam.PerEmail = 20
	cfg.Server.Pages.Contact.Antispam.Global = 100
	cfg.Server.Contact.General.Email = "privacy-team@example.test"
	cfg.Server.Notifications.Email.From.Name = "Configured Contact Sender"
	cfg.Server.Notifications.Email.From.Email = "contact@example.test"
	cfg.Secrets.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	store, err := database.OpenSQLite(t.TempDir()+"/contact.db", 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	handler := browserTestHandler(NewWithEmailManager(cfg, "test", store, mailer).Handler, store)
	for index := 0; index < 2; index++ {
		form, csrf := newContactPrivacyForm(t, handler, store, "duplicate@example.test", "198.51.100.92:1234", false)
		review := postContactPrivacyForm(t, handler, form, csrf, "198.51.100.92:1234")
		if review.Code != http.StatusOK {
			t.Fatalf("contact submit %d review = %d, %s", index+1, review.Code, review.Body.String())
		}
		token := contactHiddenValue(review.Body.String(), "review_token")
		if token == "" {
			t.Fatalf("contact submit %d omitted review token", index+1)
		}
		form.Set("step", "confirm")
		form.Set("review_token", token)
		form.Set("confirmed", "true")
		confirmed := postContactValues(t, handler, form, csrf, "198.51.100.92:1234")
		if confirmed.Code != http.StatusSeeOther || !strings.Contains(confirmed.Header().Get("Location"), "submitted=1") {
			t.Fatalf("contact submit %d confirm = %d, location=%q", index+1, confirmed.Code, confirmed.Header().Get("Location"))
		}
	}
	select {
	case raw := <-fixture.messages:
		message, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		from, err := mail.ParseAddress(message.Header.Get("From"))
		if err != nil || from.Address != "contact@example.test" {
			t.Fatalf("contact From header = %q, parse error = %v", message.Header.Get("From"), err)
		}
		replyTo, err := mail.ParseAddress(message.Header.Get("Reply-To"))
		if err != nil || replyTo.Address != "duplicate@example.test" {
			t.Fatalf("contact Reply-To header = %q, parse error = %v", message.Header.Get("Reply-To"), err)
		}
		if !bytes.Contains(raw, []byte("Tipo de denuncia")) || bytes.Contains(raw, []byte("Type de signalement")) {
			t.Fatalf("contact operator message did not use the configured Spanish language: %s", raw)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("accepted contact submission did not send an email")
	}
	select {
	case extra := <-fixture.messages:
		t.Fatalf("duplicate contact unexpectedly sent another email: %q", extra[:min(len(extra), 500)])
	case <-time.After(100 * time.Millisecond):
	}
}

func TestSecurityReportNotificationRecipientControlsReportContent(t *testing.T) {
	for _, test := range []struct {
		name          string
		securityEmail string
		wantRecipient string
		wantEncrypted bool
	}{
		{name: "explicit security recipient", securityEmail: "security@example.test", wantRecipient: "security@example.test", wantEncrypted: true},
		{name: "admin fallback summary", wantRecipient: "admin@example.test", wantEncrypted: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := startContactSMTPFixture(t)
			port, err := strconv.Atoi(strings.Split(fixture.listener.Addr().String(), ":")[1])
			if err != nil {
				t.Fatal(err)
			}
			mailer := email.NewManager(email.Config{Host: "127.0.0.1", Port: port, TLS: email.TLSNone, Timeout: 2 * time.Second})
			if err := mailer.Check(context.Background()); err != nil {
				t.Fatalf("SMTP fixture readiness check: %v", err)
			}
			t.Setenv("CONFIG_DIR", t.TempDir())
			cfg := &config.ServerConfig{}
			cfg.Server.Contact.Security.Email = test.securityEmail
			cfg.Server.Contact.Admin.Email = "admin@example.test"
			cfg.Server.Notifications.Email.From.Name = "WordList Security"
			cfg.Server.Notifications.Email.From.Email = "security-sender@example.test"
			store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "security.db"), 2)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			trackingID, err := store.CreateSecurityReport(context.Background(), []byte("0123456789abcdef0123456789abcdef"), database.SecurityReportSubmission{
				IDWindow: 1, Severity: "high", Component: "API", Body: map[string]any{"summary": "PRIVATE_VULNERABILITY_SENTINEL"},
				Contact: map[string]any{"email": "researcher@example.test"}, CreditPref: "anon", StatusToken: "private-status-token",
			})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "https://reports.example.test/server/contact", nil)
			request.Host = "reports.example.test"
			notified, acknowledged := sendSecurityReportNotifications(context.Background(), cfg, request, mailer, store, trackingID, "private-status-token", "en", nil, nil, map[string]string{
				"email": "researcher@example.test", "severity": "high", "component": "API",
			})
			if !notified || !acknowledged {
				t.Fatalf("notification results = notified:%v acknowledged:%v", notified, acknowledged)
			}
			select {
			case raw := <-fixture.messages:
				message, err := mail.ReadMessage(bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				if recipient := message.Header.Get("To"); !strings.Contains(recipient, test.wantRecipient) {
					t.Fatalf("maintainer notification recipient = %q, want %q", recipient, test.wantRecipient)
				}
				hasEncryptedAttachment := bytes.Contains(raw, []byte(trackingID+".encrypted"))
				if hasEncryptedAttachment != test.wantEncrypted {
					t.Fatalf("encrypted report attachment = %v, want %v", hasEncryptedAttachment, test.wantEncrypted)
				}
				if bytes.Contains(raw, []byte("PRIVATE_VULNERABILITY_SENTINEL")) {
					t.Fatal("maintainer email disclosed plaintext report content")
				}
				if !test.wantEncrypted && (!bytes.Contains(raw, []byte(trackingID)) || !bytes.Contains(raw, []byte("--maintenance security export")) || !bytes.Contains(raw, []byte("API"))) {
					t.Fatalf("admin fallback summary omitted tracking, component, or export command: %s", raw)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("maintainer notification was not delivered")
			}
			select {
			case raw := <-fixture.messages:
				message, err := mail.ReadMessage(bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				if recipient := message.Header.Get("To"); !strings.Contains(recipient, "researcher@example.test") {
					t.Fatalf("researcher acknowledgment recipient = %q", recipient)
				}
				if bytes.Contains(raw, []byte("PRIVATE_VULNERABILITY_SENTINEL")) {
					t.Fatal("researcher acknowledgment disclosed report content")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("researcher acknowledgment was not delivered")
			}
		})
	}
}

func newContactPrivacyForm(t *testing.T, handler http.Handler, store *database.Store, senderEmail, remoteAddr string, honeypot bool) (url.Values, *http.Cookie) {
	t.Helper()
	pageRequest := httptest.NewRequest(http.MethodGet, "http://example.test:64851/server/contact?type=privacy", nil)
	pageRequest.Header.Set("Accept-Language", "fr")
	pageRequest.RemoteAddr = remoteAddr
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, pageRequest)
	var csrf *http.Cookie
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("contact page did not issue CSRF cookie")
	}
	captchaID := contactHiddenValue(page.Body.String(), "captcha_id")
	if captchaID == "" {
		t.Fatal("contact page did not issue a simple CAPTCHA challenge")
	}
	setContactChallengeAnswer(t, store, captchaID, "42")
	token, err := issueContactFormToken(context.Background(), store, time.Now().Add(-4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {csrf.Value}, "form_token": {token}, "type": {"privacy"},
		"name": {"Reporter"}, "email": {senderEmail}, "request_kind": {"access"},
		"subject": {"Privacy request"}, "message": {"Please provide my data."},
		"captcha_id": {captchaID}, "captcha_answer": {"42"},
	}
	if honeypot {
		form.Set("website", "bot-filled")
	}
	return form, csrf
}

func postContactPrivacyForm(t *testing.T, handler http.Handler, form url.Values, csrf *http.Cookie, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	return postContactValues(t, handler, form, csrf, remoteAddr)
}

func postContactValues(t *testing.T, handler http.Handler, form url.Values, csrf *http.Cookie, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "http://example.test:64851/server/contact", strings.NewReader(form.Encode()))
	request.RemoteAddr = remoteAddr
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.test:64851")
	request.AddCookie(csrf)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestContactAPIUses429ForIPLimit(t *testing.T) {
	_, store := testTokenServer(t)
	cfg := &config.ServerConfig{}
	cfg.Server.Pages.Contact = testContactPageConfig()
	cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	cfg.Server.Pages.Contact.Antispam.PerIP = 5
	cfg.Server.Pages.Contact.Antispam.PerEmail = 100
	cfg.Server.Pages.Contact.Antispam.Global = 100
	remoteAddr := "198.51.100.93:1234"
	request := httptest.NewRequest(http.MethodPost, "http://example.test:64851/api/v1/server/contact", nil)
	request.RemoteAddr = remoteAddr
	ip := contactClientIP(cfg, request)
	contactSpam.Lock()
	contactSpam.counts["ip:"+ip] = []time.Time{time.Now().Add(-time.Minute), time.Now().Add(-50 * time.Second), time.Now().Add(-40 * time.Second), time.Now().Add(-30 * time.Second), time.Now().Add(-20 * time.Second)}
	contactSpam.Unlock()
	formToken, err := issueContactFormToken(context.Background(), store, time.Now().Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	answer := "42"
	digest := sha256.Sum256([]byte(answer))
	if err := store.CreateCaptchaChallenge(context.Background(), "http-rate-limit", fmt.Sprintf("%x", digest[:]), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{
		"type": "privacy", "name": "Reporter", "email": "rate-limit@example.test", "request_kind": "access",
		"subject": "Privacy request", "message": "Please provide my data.", "form_token": formToken,
		"captcha_id": "http-rate-limit", "captcha_answer": answer,
	})
	if err != nil {
		t.Fatal(err)
	}
	post := httptest.NewRequest(http.MethodPost, "http://example.test:64851/api/v1/server/contact", bytes.NewReader(body))
	post.RemoteAddr = remoteAddr
	post.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	contactAPIPost(response, post, cfg, store, "test", nil)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("sixth submission response = %d, retry-after %q, body %s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
	}
}

func TestContactHTMLRateLimitRendersFreshFormTokenAndChallenge(t *testing.T) {
	handler, store := testTokenServer(t)
	remoteAddr := "198.51.100.94:1234"
	request := httptest.NewRequest(http.MethodPost, "http://example.test:64851/server/contact", nil)
	request.RemoteAddr = remoteAddr
	ip := contactClientIP(&config.ServerConfig{}, request)
	contactSpam.Lock()
	contactSpam.counts["ip:"+ip] = []time.Time{
		time.Now().Add(-time.Minute), time.Now().Add(-50 * time.Second),
		time.Now().Add(-40 * time.Second), time.Now().Add(-30 * time.Second), time.Now().Add(-20 * time.Second),
	}
	contactSpam.Unlock()
	form, csrf := newContactPrivacyForm(t, handler, store, "html-rate@example.test", remoteAddr, false)
	response := postContactPrivacyForm(t, handler, form, csrf, remoteAddr)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("contact rate-limit response = %d, retry-after %q", response.Code, response.Header().Get("Retry-After"))
	}
	if contactHiddenValue(response.Body.String(), "form_token") == "" || contactHiddenValue(response.Body.String(), "captcha_id") == "" {
		t.Fatalf("rate-limit response omitted fresh form token or CAPTCHA: %s", response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "The submission limit has been reached") {
		t.Fatalf("rate-limit response omitted its localized message: %s", response.Body.String())
	}
}
