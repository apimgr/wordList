package ssl

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	miekgdns "github.com/miekg/dns"
)

func TestNewACMEIssuerChallengeValidation(t *testing.T) {
	for _, challengeName := range []string{"http-01", "http", "tls-alpn-01", "dns-01"} {
		if challengeName == "dns-01" {
			continue
		}
		issuer, err := NewACMEIssuer(ACMEConfig{ConfigDir: t.TempDir(), Challenge: challengeName})
		if err != nil {
			t.Fatalf("NewACMEIssuer(%q) error = %v", challengeName, err)
		}
		if issuer.config.Challenge == "" {
			t.Errorf("NewACMEIssuer(%q) left challenge unset", challengeName)
		}
	}
	if _, err := NewACMEIssuer(ACMEConfig{ConfigDir: t.TempDir(), Challenge: "not-a-challenge"}); err == nil {
		t.Fatal("unsupported challenge was accepted")
	}
	if _, err := NewACMEIssuer(ACMEConfig{ConfigDir: t.TempDir(), Challenge: "dns-01"}); err == nil {
		t.Fatal("DNS-01 without a provider was accepted")
	}
}

func TestListenerChallengeProviderHTTPHandler(t *testing.T) {
	issuer, err := NewACMEIssuer(ACMEConfig{ConfigDir: t.TempDir(), Challenge: "http-01"})
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.shared.Present(context.Background(), "example.com", "token123", "token123.key-auth"); err != nil {
		t.Fatal(err)
	}
	fallbackCalled := false
	handler := issuer.HTTPHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { fallbackCalled = true }))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/acme-challenge/token123", nil))
	if recorder.Code != http.StatusOK || recorder.Body.String() != "token123.key-auth" || fallbackCalled {
		t.Fatalf("HTTP challenge response = %d %q fallback=%v", recorder.Code, recorder.Body.String(), fallbackCalled)
	}
	if err := issuer.shared.CleanUp(context.Background(), "example.com", "token123", ""); err != nil {
		t.Fatal(err)
	}
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/acme-challenge/token123", nil))
	if !fallbackCalled {
		t.Fatal("request without active token did not reach the app handler")
	}
}

func TestListenerChallengeProviderTLSALPNOnExistingConfig(t *testing.T) {
	issuer, err := NewACMEIssuer(ACMEConfig{ConfigDir: t.TempDir(), Challenge: "tls-alpn-01"})
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.shared.Present(context.Background(), "example.com", "token123", "token123.key-auth"); err != nil {
		t.Fatal(err)
	}
	base := issuer.TLSConfig(nil)
	challengeConfig, err := base.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "example.com", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}})
	if err != nil {
		t.Fatal(err)
	}
	if challengeConfig == nil || challengeConfig.GetCertificate == nil || len(challengeConfig.NextProtos) != 1 || challengeConfig.NextProtos[0] != tlsalpn01.ACMETLS1Protocol {
		t.Fatalf("TLS-ALPN challenge config = %#v", challengeConfig)
	}
	certificate, err := challengeConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "example.com", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}})
	if err != nil {
		t.Fatalf("TLS-ALPN challenge certificate selection failed: %v", err)
	}
	if certificate == nil || len(certificate.Certificate) == 0 {
		t.Fatal("TLS-ALPN challenge certificate has no certificate chain")
	}
	if _, err := x509.ParseCertificate(certificate.Certificate[0]); err != nil {
		t.Fatalf("TLS-ALPN challenge certificate is invalid: %v", err)
	}
	if err := issuer.shared.CleanUp(context.Background(), "example.com", "token123", ""); err != nil {
		t.Fatal(err)
	}
	challengeConfig, err = base.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "example.com", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}})
	if err != nil || challengeConfig != nil {
		t.Fatalf("TLS config after cleanup = %#v, %v", challengeConfig, err)
	}
}

func TestDNSCredentialsRestoreEnvironment(t *testing.T) {
	const key = "WORDLIST_TEST_DNS_CREDENTIAL"
	const secret = "credential-do-not-persist"
	if err := os.Setenv(key, "prior-value"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Unsetenv(key) })
	issuer, err := NewACMEIssuer(ACMEConfig{ConfigDir: t.TempDir(), DNSCredentials: map[string]string{key: secret}})
	if err != nil {
		t.Fatal(err)
	}
	var injected bool
	provider, err := issuer.withDNSCredentials(func() (challenge.Provider, error) {
		if os.Getenv(key) != secret {
			return nil, errors.New("credential was not scoped around provider construction")
		}
		injected = true
		return nil, nil
	})
	if err != nil || provider != nil || !injected {
		t.Fatalf("withDNSCredentials() = %v, %v", provider, err)
	}
	if value := os.Getenv(key); value != "prior-value" {
		t.Fatalf("restored environment value = %q", value)
	}
	if strings.Contains(safeProviderError(errors.New(secret), map[string]string{key: secret}), secret) {
		t.Fatal("provider error leaked a credential")
	}
}

func TestRFC2136UnsignedWarningIsEmittedOnce(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })

	issuer := &ACMEIssuer{config: ACMEConfig{DNSProvider: "rfc2136"}}
	issuer.warnUnsignedRFC2136()
	issuer.warnUnsignedRFC2136()
	if got := strings.Count(output.String(), "WARN rfc2136: unsigned update"); got != 1 {
		t.Fatalf("unsigned warning count = %d, output = %q", got, output.String())
	}

	output.Reset()
	authenticated := &ACMEIssuer{config: ACMEConfig{
		DNSProvider:    "rfc2136",
		DNSCredentials: map[string]string{"RFC2136_TSIG_KEY": "acme", "RFC2136_TSIG_SECRET": "secret"},
	}}
	authenticated.warnUnsignedRFC2136()
	if output.Len() != 0 {
		t.Fatalf("authenticated provider emitted unsigned warning: %q", output.String())
	}
}

func TestACMEAccountPathSeparatesStaging(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	production, err := NewACMEIssuer(ACMEConfig{ConfigDir: configDir, Challenge: "http-01"})
	if err != nil {
		t.Fatal(err)
	}
	staging, err := NewACMEIssuer(ACMEConfig{ConfigDir: configDir, Challenge: "http-01", Staging: true})
	if err != nil {
		t.Fatal(err)
	}
	if production.accountPath() == staging.accountPath() {
		t.Fatal("production and staging account paths overlap")
	}
}

func TestSafeACMERequestErrorReportsOnlyDNSStatus(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "NOTAUTH and possible bad TSIG", err: miekgdns.ErrAuth, want: "NOTAUTH"},
		{name: "refused update", err: errors.New("update REFUSED with secret-value and packet"), want: "REFUSED"},
		{name: "timeout", err: context.DeadlineExceeded, want: "timed out"},
		{name: "unknown error", err: errors.New("secret-value and packet"), want: "certificate request failed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := safeACMERequestError(test.err).Error()
			if !strings.Contains(got, test.want) {
				t.Fatalf("safe request error = %q, want %q", got, test.want)
			}
			if strings.Contains(got, "secret-value") || strings.Contains(got, "packet") {
				t.Fatalf("safe request error exposed transport details: %q", got)
			}
		})
	}
}
