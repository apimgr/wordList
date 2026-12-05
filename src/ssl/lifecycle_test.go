package ssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLifecycleValidationAndRenewal(t *testing.T) {
	if _, err := NewLifecycle(LifecycleConfig{}); err == nil {
		t.Fatal("empty lifecycle config directory was accepted")
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	lifecycle, err := NewLifecycle(LifecycleConfig{ConfigDir: t.TempDir(), Domains: []string{" WORDLIST.APIMGR.US. ", "wordlist.apimgr.us"}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if len(lifecycle.domains) != 1 || lifecycle.domains[0] != "wordlist.apimgr.us" {
		t.Fatalf("canonical domains = %v", lifecycle.domains)
	}
	for _, invalid := range []string{"", "bad..wordlist.apimgr.us", "-bad.wordlist.apimgr.us", "bad-.wordlist.apimgr.us", "bad/name", strings.Repeat("a", 64) + ".wordlist.apimgr.us"} {
		if _, err := NewLifecycle(LifecycleConfig{ConfigDir: t.TempDir(), Domains: []string{invalid}}); err == nil {
			t.Errorf("invalid domain %q was accepted", invalid)
		}
	}
	missing := lifecycle.Inspect()
	if len(missing) != 1 || missing[0].Valid || !missing[0].RenewalDue || missing[0].Error != "certificate not found" {
		t.Fatalf("missing certificate state = %+v", missing)
	}
	if got := lifecycle.RenewDue(context.Background(), nil); got[0].Error != "certificate issuer is unavailable" {
		t.Fatalf("nil issuer result = %+v", got)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if got := lifecycle.RenewDue(canceled, IssueFunc(func(context.Context, string) (CertificateMaterial, error) {
		t.Fatal("canceled renewal called issuer")
		return CertificateMaterial{}, nil
	})); got[0].Error != "certificate renewal was canceled" {
		t.Fatalf("canceled renewal result = %+v", got)
	}
	if got := lifecycle.RenewDue(context.Background(), IssueFunc(func(context.Context, string) (CertificateMaterial, error) {
		return CertificateMaterial{}, os.ErrPermission
	})); got[0].Error != "certificate issuance failed" {
		t.Fatalf("issuer failure result = %+v", got)
	}
	if got := lifecycle.RenewDue(context.Background(), IssueFunc(func(context.Context, string) (CertificateMaterial, error) {
		return CertificateMaterial{FullChain: []byte("bad"), PrivateKey: []byte("bad")}, nil
	})); got[0].Error != "issued certificate is invalid" {
		t.Fatalf("invalid issuance result = %+v", got)
	}
	material := lifecycleCertificate(t, "wordlist.apimgr.us", now.Add(-time.Hour), now.Add(5*24*time.Hour))
	if err := validateMaterial(material, "wordlist.apimgr.us", now); err != nil {
		t.Fatalf("valid material rejected: %v", err)
	}
	if err := validateMaterial(material, "other.wordlist.apimgr.us", now); err == nil {
		t.Fatal("wrong-host certificate was accepted")
	}
	if err := validateMaterial(material, "wordlist.apimgr.us", now.Add(6*24*time.Hour)); err == nil {
		t.Fatal("expired certificate material was accepted")
	}
	if got := lifecycle.RenewDue(context.Background(), IssueFunc(func(context.Context, string) (CertificateMaterial, error) {
		return material, nil
	})); len(got) != 1 || !got[0].Valid || got[0].Owner != CertificateManaged || got[0].DaysLeft != 5 || !got[0].RenewalDue || got[0].Subject != "CN=wordlist.apimgr.us" {
		t.Fatalf("successful install result = %+v", got)
	}
	managedDir := filepath.Join(lifecycle.configDir, "ssl", "letsencrypt", "wordlist.apimgr.us")
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		info, err := os.Stat(filepath.Join(managedDir, name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("managed %s mode/info = %v, %v", name, info, err)
		}
	}
	longLived := lifecycleCertificate(t, "wordlist.apimgr.us", now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if got := lifecycle.RenewDue(context.Background(), IssueFunc(func(context.Context, string) (CertificateMaterial, error) {
		return longLived, nil
	})); !got[0].Valid || got[0].RenewalDue || got[0].DaysLeft != 90 {
		t.Fatalf("renewed certificate status = %+v", got)
	}
	if got := lifecycle.RenewDue(context.Background(), IssueFunc(func(context.Context, string) (CertificateMaterial, error) {
		t.Fatal("certificate outside renewal window invoked issuer")
		return CertificateMaterial{}, nil
	})); !got[0].Valid || got[0].RenewalDue {
		t.Fatalf("current certificate status = %+v", got)
	}
}

func TestLifecycleSkipsOverlayCertificates(t *testing.T) {
	lifecycle, err := NewLifecycle(LifecycleConfig{
		ConfigDir: t.TempDir(),
		Domains:   []string{"hiddenservice.onion", "private-site.i2p"},
	})
	if err != nil {
		t.Fatal(err)
	}
	statuses := lifecycle.RenewDue(context.Background(), IssueFunc(func(context.Context, string) (CertificateMaterial, error) {
		t.Fatal("overlay domain was sent to the certificate issuer")
		return CertificateMaterial{}, nil
	}))
	if len(statuses) != 2 {
		t.Fatalf("overlay statuses = %+v", statuses)
	}
	for _, status := range statuses {
		if status.RenewalDue || status.Valid || status.Error != "TLS certificates are not used for overlay domains" {
			t.Errorf("overlay status = %+v", status)
		}
	}
}

func lifecycleCertificate(t *testing.T, domain string, notBefore, notAfter time.Time) CertificateMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return CertificateMaterial{
		FullChain:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}),
	}
}
