package app

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/server"
	sslmanager "github.com/apimgr/wordList/src/ssl"
)

func TestAuditExpiredCertificatesDeduplicatesAndResets(t *testing.T) {
	logger, auditDir := openLifecycleAudit(t)
	defer closeLifecycleAudit(t, logger)
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()

	ctx := context.Background()
	expired := sslmanager.CertificateStatus{Domain: "wordlist.example.test", Error: "certificate is expired"}
	if err := auditExpiredCertificates(ctx, []sslmanager.CertificateStatus{expired}, store); err != nil {
		t.Fatal(err)
	}
	if err := auditExpiredCertificates(ctx, []sslmanager.CertificateStatus{expired}, store); err != nil {
		t.Fatal(err)
	}
	if err := auditExpiredCertificates(ctx, []sslmanager.CertificateStatus{{Domain: expired.Domain, Valid: true}}, store); err != nil {
		t.Fatal(err)
	}
	if err := auditExpiredCertificates(ctx, []sslmanager.CertificateStatus{expired}, store); err != nil {
		t.Fatal(err)
	}

	events := readLifecycleAudit(t, auditDir)
	if len(events) != 2 {
		t.Fatalf("SSL expiration audit entries = %d, want 2 after recovery and re-expiration", len(events))
	}
	for _, event := range events {
		if event.Event != "config.ssl_expired" || event.Category != "configuration" || event.Actor.Type != "system" || event.Source != "scheduler" || event.Details["domain"] != expired.Domain {
			t.Errorf("SSL expiration audit entry = %#v", event)
		}
	}
}

func TestRenewCertificatesAuditsExpirationWithoutACMEIssuer(t *testing.T) {
	t.Setenv("DOMAIN", "")
	logger, auditDir := openLifecycleAudit(t)
	defer closeLifecycleAudit(t, logger)
	root := t.TempDir()
	domain := "wordlist.example.test"
	writeExpiredLocalCertificate(t, root, domain)
	lifecycle, err := sslmanager.NewLifecycle(sslmanager.LifecycleConfig{ConfigDir: root, Domains: []string{domain}})
	if err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()

	cfg := &config.ServerConfig{}
	cfg.Server.SSL.LetsEncrypt.Domains = []string{domain}
	for range 2 {
		if err := renewCertificates(context.Background(), lifecycle, nil, cfg, store, nil); err != nil {
			t.Fatalf("renewCertificates() error = %v", err)
		}
	}
	events := readLifecycleAudit(t, auditDir)
	if len(events) != 1 || events[0].Event != "config.ssl_expired" || events[0].Source != "scheduler" || events[0].Details["domain"] != domain {
		t.Fatalf("SSL expiration audit entries = %#v", events)
	}
}

func TestRecordSSLUpdatedAuditIncludesSubjectAndExpiry(t *testing.T) {
	logger, auditDir := openLifecycleAudit(t)
	defer closeLifecycleAudit(t, logger)
	expires := time.Date(2027, 2, 3, 4, 5, 6, 0, time.UTC)
	recordSSLUpdated(sslmanager.CertificateStatus{Subject: "CN=wordlist.example.test", ExpiresAt: expires})

	events := readLifecycleAudit(t, auditDir)
	if len(events) != 1 {
		t.Fatalf("SSL update audit entries = %d, want 1", len(events))
	}
	event := events[0]
	if event.Event != "config.ssl_updated" || event.Category != "configuration" || event.Actor.Type != "system" || event.Source != "scheduler" || event.Details["subject"] != "CN=wordlist.example.test" || event.Details["expires_at"] != expires.Format(time.RFC3339) {
		t.Fatalf("SSL update audit entry = %#v", event)
	}
}

func TestInstalledUpdateNoticeRecordsServerUpdatedAudit(t *testing.T) {
	logger, auditDir := openLifecycleAudit(t)
	defer closeLifecycleAudit(t, logger)
	dataDir := t.TempDir()
	if err := writeInstalledUpdateNotice(dataDir, "v1.2.2", "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	sendInstalledUpdateNotice(nil, nil, false, dataDir)

	events := readLifecycleAudit(t, auditDir)
	if len(events) != 1 {
		t.Fatalf("server update audit entries = %d, want 1", len(events))
	}
	event := events[0]
	if event.Event != "server.updated" || event.Category != "server" || event.Actor.Type != "system" || event.Details["old_version"] != "v1.2.2" || event.Details["new_version"] != "v1.2.3" {
		t.Fatalf("server update audit entry = %#v", event)
	}
}

func openLifecycleAudit(t *testing.T) (*audit.Logger, string) {
	t.Helper()
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	server.SetAuditLogger(logger)
	server.SetAuditCategories(true, true, true, true)
	return logger, directory
}

func closeLifecycleAudit(t *testing.T, logger *audit.Logger) {
	t.Helper()
	server.SetAuditLogger(nil)
	if err := logger.Close(); err != nil {
		t.Errorf("close audit logger: %v", err)
	}
}

func readLifecycleAudit(t *testing.T, directory string) []audit.Entry {
	t.Helper()
	file, err := os.Open(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	events := make([]audit.Entry, 0)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var event audit.Entry
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

func writeExpiredLocalCertificate(t *testing.T, configDir, domain string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(configDir, "ssl", "local", domain)
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privateKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(directory, "cert.pem"), certificate, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "key.pem"), privateKey, 0600); err != nil {
		t.Fatal(err)
	}
}
