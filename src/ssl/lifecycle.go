package ssl

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const ManagedRenewBefore = 30 * 24 * time.Hour

type CertificateOwner string

const (
	CertificateSystem  CertificateOwner = "system"
	CertificateManaged CertificateOwner = "application"
	CertificateLocal   CertificateOwner = "user"
)

type LifecycleConfig struct {
	ConfigDir string
	Domains   []string
	Now       func() time.Time
}

type CertificateStatus struct {
	Domain      string           `json:"domain"`
	Owner       CertificateOwner `json:"owner,omitempty"`
	Certificate string           `json:"-"`
	Subject     string           `json:"-"`
	ExpiresAt   time.Time        `json:"expires_at,omitempty"`
	DaysLeft    int              `json:"days_left,omitempty"`
	Valid       bool             `json:"valid"`
	RenewalDue  bool             `json:"renewal_due"`
	Error       string           `json:"error,omitempty"`
}

type CertificateMaterial struct {
	FullChain  []byte
	PrivateKey []byte
}

type Issuer interface {
	Issue(context.Context, string) (CertificateMaterial, error)
}

type IssueFunc func(context.Context, string) (CertificateMaterial, error)

func (function IssueFunc) Issue(ctx context.Context, domain string) (CertificateMaterial, error) {
	return function(ctx, domain)
}

type Lifecycle struct {
	mu        sync.Mutex
	configDir string
	domains   []string
	now       func() time.Time
}

func NewLifecycle(cfg LifecycleConfig) (*Lifecycle, error) {
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		return nil, errors.New("SSL configuration directory is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	configDir, err := filepath.Abs(cfg.ConfigDir)
	if err != nil {
		return nil, fmt.Errorf("resolve SSL configuration directory: %w", err)
	}
	domains, err := canonicalCertificateDomains(cfg.Domains)
	if err != nil {
		return nil, err
	}
	return &Lifecycle{configDir: configDir, domains: domains, now: cfg.Now}, nil
}

func canonicalCertificateDomains(values []string) ([]string, error) {
	domains := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		domain, err := canonicalCertificateDomain(raw)
		if err != nil {
			return nil, err
		}
		if !seen[domain] {
			seen[domain] = true
			domains = append(domains, domain)
		}
	}
	return domains, nil
}

// SetDomains replaces the domain inventory for future inspections and renewals.
func (lifecycle *Lifecycle) SetDomains(values []string) error {
	if lifecycle == nil {
		return errors.New("SSL lifecycle is unavailable")
	}
	domains, err := canonicalCertificateDomains(values)
	if err != nil {
		return err
	}
	lifecycle.mu.Lock()
	lifecycle.domains = domains
	lifecycle.mu.Unlock()
	return nil
}

func canonicalCertificateDomain(value string) (string, error) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if domain == "" || len(domain) > 253 || strings.ContainsAny(domain, "/\\\x00\r\n") {
		return "", errors.New("invalid certificate domain")
	}
	if address := net.ParseIP(strings.Trim(domain, "[]")); address != nil {
		return address.String(), nil
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid certificate domain")
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", errors.New("invalid certificate domain")
			}
		}
	}
	return domain, nil
}

func (lifecycle *Lifecycle) Inspect() []CertificateStatus {
	lifecycle.mu.Lock()
	defer lifecycle.mu.Unlock()
	statuses := make([]CertificateStatus, 0, len(lifecycle.domains))
	for _, domain := range lifecycle.domains {
		statuses = append(statuses, lifecycle.inspectDomain(domain))
	}
	return statuses
}

func (lifecycle *Lifecycle) inspectDomain(domain string) CertificateStatus {
	status := CertificateStatus{Domain: domain}
	if isOverlayCertificateDomain(domain) {
		status.Error = "TLS certificates are not used for overlay domains"
		return status
	}
	var invalidCandidate *CertificateStatus
	for _, candidate := range lifecycle.candidates(domain) {
		if _, certErr := os.Stat(candidate.cert); certErr != nil {
			continue
		}
		if _, keyErr := os.Stat(candidate.key); keyErr != nil {
			continue
		}
		status.Owner = candidate.owner
		status.Certificate = candidate.cert
		pair, err := tls.LoadX509KeyPair(candidate.cert, candidate.key)
		if err != nil {
			status.Error = "certificate or private key is unreadable or invalid"
			status.RenewalDue = candidate.owner == CertificateManaged
			copy := status
			invalidCandidate = &copy
			continue
		}
		certificate, err := leafCertificate(pair)
		if err != nil || certificate.VerifyHostname(domain) != nil {
			status.Error = "certificate does not match configured domain"
			status.RenewalDue = candidate.owner == CertificateManaged
			copy := status
			invalidCandidate = &copy
			continue
		}
		now := lifecycle.now().UTC()
		status.Subject = certificate.Subject.String()
		status.ExpiresAt = certificate.NotAfter.UTC()
		status.DaysLeft = int(certificate.NotAfter.Sub(now).Hours() / 24)
		if now.Before(certificate.NotBefore) {
			status.Error = "certificate is not yet valid"
			status.RenewalDue = candidate.owner == CertificateManaged
			copy := status
			invalidCandidate = &copy
			continue
		}
		if !now.Before(certificate.NotAfter) {
			status.Error = "certificate is expired"
			status.RenewalDue = candidate.owner == CertificateManaged
			copy := status
			invalidCandidate = &copy
			continue
		}
		status.Valid = true
		status.RenewalDue = candidate.owner == CertificateManaged && certificate.NotAfter.Sub(now) <= ManagedRenewBefore
		return status
	}
	if invalidCandidate != nil {
		return *invalidCandidate
	}
	status.Error = "certificate not found"
	status.RenewalDue = true
	return status
}

func isOverlayCertificateDomain(domain string) bool {
	return strings.HasSuffix(domain, ".onion") || strings.HasSuffix(domain, ".i2p")
}

type certificateCandidate struct {
	owner CertificateOwner
	cert  string
	key   string
}

func (lifecycle *Lifecycle) candidates(domain string) []certificateCandidate {
	return []certificateCandidate{
		{owner: CertificateSystem, cert: filepath.Join("/etc/letsencrypt/live/domain", "fullchain.pem"), key: filepath.Join("/etc/letsencrypt/live/domain", "privkey.pem")},
		{owner: CertificateSystem, cert: filepath.Join("/etc/letsencrypt/live", domain, "fullchain.pem"), key: filepath.Join("/etc/letsencrypt/live", domain, "privkey.pem")},
		{owner: CertificateManaged, cert: filepath.Join(lifecycle.configDir, "ssl", "letsencrypt", domain, "fullchain.pem"), key: filepath.Join(lifecycle.configDir, "ssl", "letsencrypt", domain, "privkey.pem")},
		{owner: CertificateLocal, cert: filepath.Join(lifecycle.configDir, "ssl", "local", domain, "cert.pem"), key: filepath.Join(lifecycle.configDir, "ssl", "local", domain, "key.pem")},
	}
}

func leafCertificate(pair tls.Certificate) (*x509.Certificate, error) {
	if pair.Leaf != nil {
		return pair.Leaf, nil
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("certificate chain is empty")
	}
	return x509.ParseCertificate(pair.Certificate[0])
}

func (lifecycle *Lifecycle) RenewDue(ctx context.Context, issuer Issuer) []CertificateStatus {
	lifecycle.mu.Lock()
	defer lifecycle.mu.Unlock()
	results := make([]CertificateStatus, 0, len(lifecycle.domains))
	for _, domain := range lifecycle.domains {
		status := lifecycle.inspectDomain(domain)
		if isOverlayCertificateDomain(domain) || !status.RenewalDue {
			results = append(results, status)
			continue
		}
		if issuer == nil {
			status.Error = "certificate issuer is unavailable"
			results = append(results, status)
			continue
		}
		if err := ctx.Err(); err != nil {
			status.Error = "certificate renewal was canceled"
			results = append(results, status)
			continue
		}
		material, err := issuer.Issue(ctx, domain)
		if err != nil {
			status.Error = "certificate issuance failed"
			results = append(results, status)
			continue
		}
		if err := validateMaterial(material, domain, lifecycle.now().UTC()); err != nil {
			status.Error = "issued certificate is invalid"
			results = append(results, status)
			continue
		}
		if err := lifecycle.install(domain, material); err != nil {
			status.Error = "issued certificate could not be installed"
			results = append(results, status)
			continue
		}
		status = lifecycle.inspectDomain(domain)
		results = append(results, status)
	}
	return results
}

func validateMaterial(material CertificateMaterial, domain string, now time.Time) error {
	pair, err := tls.X509KeyPair(material.FullChain, material.PrivateKey)
	if err != nil {
		return err
	}
	certificate, err := leafCertificate(pair)
	if err != nil {
		return err
	}
	if err := certificate.VerifyHostname(domain); err != nil {
		return err
	}
	if now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) {
		return errors.New("issued certificate is outside its validity period")
	}
	return nil
}

func (lifecycle *Lifecycle) install(domain string, material CertificateMaterial) (returnErr error) {
	directory := filepath.Join(lifecycle.configDir, "ssl", "letsencrypt", domain)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create managed certificate directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("managed certificate directory is not a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure managed certificate directory: %w", err)
	}
	certificatePath := filepath.Join(directory, "fullchain.pem")
	keyPath := filepath.Join(directory, "privkey.pem")
	certificateTemp, err := writePrivateTemp(directory, ".fullchain-*.tmp", material.FullChain)
	if err != nil {
		return err
	}
	defer func() {
		if err := removeCertificateTemp(certificateTemp); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary managed certificate: %w", err))
		}
	}()
	keyTemp, err := writePrivateTemp(directory, ".privkey-*.tmp", material.PrivateKey)
	if err != nil {
		return err
	}
	defer func() {
		if err := removeCertificateTemp(keyTemp); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary managed private key: %w", err))
		}
	}()
	return replaceCertificatePair(directory, certificateTemp, certificatePath, keyTemp, keyPath)
}

func removeCertificateTemp(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writePrivateTemp(directory, pattern string, data []byte) (string, error) {
	file, err := os.CreateTemp(directory, pattern)
	if err != nil {
		return "", fmt.Errorf("stage managed certificate file: %w", err)
	}
	path := file.Name()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", errors.New("secure managed certificate file")
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", errors.New("write managed certificate file")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", errors.New("sync managed certificate file")
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", errors.New("close managed certificate file")
	}
	return path, nil
}

func replaceCertificatePair(directory, certificateTemp, certificatePath, keyTemp, keyPath string) (returnErr error) {
	certificateBackup, err := reserveBackupPath(directory, ".previous-certificate-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err := removeCertificateTemp(certificateBackup); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove previous managed certificate backup: %w", err))
		}
	}()
	keyBackup, err := reserveBackupPath(directory, ".previous-key-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err := removeCertificateTemp(keyBackup); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove previous managed private key backup: %w", err))
		}
	}()
	certificateExisted, keyExisted := false, false
	if _, err := os.Lstat(certificatePath); err == nil {
		if err := os.Rename(certificatePath, certificateBackup); err != nil {
			return errors.New("stage previous managed certificate")
		}
		certificateExisted = true
	} else if !os.IsNotExist(err) {
		return errors.New("inspect previous managed certificate")
	}
	if _, err := os.Lstat(keyPath); err == nil {
		if err := os.Rename(keyPath, keyBackup); err != nil {
			if certificateExisted {
				_ = os.Rename(certificateBackup, certificatePath)
			}
			return errors.New("stage previous managed private key")
		}
		keyExisted = true
	} else if !os.IsNotExist(err) {
		if certificateExisted {
			_ = os.Rename(certificateBackup, certificatePath)
		}
		return errors.New("inspect previous managed private key")
	}
	rollback := func() {
		_ = os.Remove(certificatePath)
		_ = os.Remove(keyPath)
		if certificateExisted {
			_ = os.Rename(certificateBackup, certificatePath)
		}
		if keyExisted {
			_ = os.Rename(keyBackup, keyPath)
		}
	}
	if err := os.Rename(keyTemp, keyPath); err != nil {
		rollback()
		return errors.New("install managed private key")
	}
	if err := os.Rename(certificateTemp, certificatePath); err != nil {
		rollback()
		return errors.New("install managed certificate")
	}
	if err := syncCertificateDirectory(directory); err != nil {
		rollback()
		return err
	}
	_ = os.Remove(certificateBackup)
	_ = os.Remove(keyBackup)
	return syncCertificateDirectory(directory)
}

func reserveBackupPath(directory, pattern string) (string, error) {
	file, err := os.CreateTemp(directory, pattern)
	if err != nil {
		return "", errors.New("reserve managed certificate backup")
	}
	path := file.Name()
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", errors.New("close managed certificate backup")
	}
	if err := os.Remove(path); err != nil {
		return "", errors.New("prepare managed certificate backup")
	}
	return path, nil
}

func syncCertificateDirectory(directory string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	file, err := os.Open(directory)
	if err != nil {
		return errors.New("open managed certificate directory")
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if syncErr != nil {
		syncErr = fmt.Errorf("sync managed certificate directory: %w", syncErr)
	}
	if closeErr != nil {
		closeErr = fmt.Errorf("close managed certificate directory: %w", closeErr)
	}
	return errors.Join(syncErr, closeErr)
}
