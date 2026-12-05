package ssl

import (
	"context"
	"crypto"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/apimgr/wordList/src/common/dnsprovider"
	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/go-acme/lego/v5/registration"
	miekgdns "github.com/miekg/dns"
)

const (
	LetsEncryptProductionURL = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStagingURL    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

var dnsCredentialName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
var envNameInError = regexp.MustCompile(`[A-Z][A-Z0-9_]{2,}`)

type ACMEConfig struct {
	ConfigDir      string
	Email          string
	Challenge      string
	Staging        bool
	DNSProvider    string
	DNSCredentials map[string]string
	caDirectoryURL string
	httpClient     *http.Client
	dns01Options   []dns01.ChallengeOption
}

type acmeAccount struct {
	Email        string                `json:"email"`
	PrivateKey   string                `json:"private_key"`
	Registration *acme.ExtendedAccount `json:"registration,omitempty"`
}

type acmeUser struct {
	email        string
	privateKey   crypto.Signer
	registration *acme.ExtendedAccount
}

func (user *acmeUser) GetEmail() string                       { return user.email }
func (user *acmeUser) GetRegistration() *acme.ExtendedAccount { return user.registration }
func (user *acmeUser) GetPrivateKey() crypto.Signer           { return user.privateKey }

// ACMEIssuer requests certificates through lego and keeps its ACME account
// material in an owner-only directory. Challenge responses use application
// listeners through HTTPHandler and TLSConfig; the issuer opens no listeners.
type ACMEIssuer struct {
	config             ACMEConfig
	mu                 sync.Mutex
	shared             *listenerChallengeProvider
	unsignedDNSWarning sync.Once
}

func NewACMEIssuer(config ACMEConfig) (*ACMEIssuer, error) {
	config.ConfigDir = strings.TrimSpace(config.ConfigDir)
	config.Email = strings.TrimSpace(config.Email)
	challengeName := strings.ToLower(strings.TrimSpace(config.Challenge))
	if challengeName == "" {
		challengeName = "http-01"
	}
	config.Challenge = ParseChallenge(challengeName)
	if challengeName != config.Challenge && challengeName != "http" && challengeName != "http01" && challengeName != "tls" && challengeName != "tlsalpn01" && challengeName != "dns" && challengeName != "dns01" {
		return nil, errors.New("unsupported ACME challenge type")
	}
	config.DNSProvider = strings.ToLower(strings.TrimSpace(config.DNSProvider))
	if config.ConfigDir == "" {
		return nil, errors.New("ACME configuration directory is required")
	}
	if config.Challenge == "dns-01" && config.DNSProvider == "" {
		return nil, errors.New("DNS-01 requires a configured DNS provider")
	}
	if config.DNSCredentials == nil {
		config.DNSCredentials = map[string]string{}
	} else {
		credentials := make(map[string]string, len(config.DNSCredentials))
		for name, value := range config.DNSCredentials {
			credentials[name] = value
		}
		config.DNSCredentials = credentials
	}
	for name, value := range config.DNSCredentials {
		if !dnsCredentialName.MatchString(name) || strings.ContainsRune(value, 0) {
			return nil, errors.New("DNS credential names and values are invalid")
		}
	}
	issuer := &ACMEIssuer{config: config, shared: newListenerChallengeProvider()}
	if config.Challenge == "dns-01" {
		if err := issuer.ValidateDNSProvider(); err != nil {
			return nil, err
		}
	}
	return issuer, nil
}

// Reconfigure validates and applies file-reloaded ACME settings without
// replacing the listener-bound challenge provider.
func (issuer *ACMEIssuer) Reconfigure(config ACMEConfig) error {
	if issuer == nil {
		return errors.New("ACME issuer is unavailable")
	}
	next, err := NewACMEIssuer(config)
	if err != nil {
		return err
	}
	issuer.mu.Lock()
	issuer.config = next.config
	issuer.mu.Unlock()
	return nil
}

// ValidateDNSProvider constructs lego's configured provider without creating
// records or contacting DNS. Credential environment variables are restored
// before this method returns.
func (issuer *ACMEIssuer) ValidateDNSProvider() error {
	if issuer == nil || issuer.config.DNSProvider == "" {
		return errors.New("DNS provider is not configured")
	}
	_, err := issuer.withDNSCredentials(func() (challenge.Provider, error) {
		return dns.NewDNSChallengeProviderByName(issuer.config.DNSProvider)
	})
	if err != nil {
		return fmt.Errorf("DNS provider validation failed: %s", safeProviderError(err, issuer.config.DNSCredentials))
	}
	return nil
}

// Issue requests a single-domain certificate using the configured challenge.
func (issuer *ACMEIssuer) Issue(ctx context.Context, domain string) (CertificateMaterial, error) {
	if issuer == nil {
		return CertificateMaterial{}, errors.New("ACME issuer is unavailable")
	}
	issuer.mu.Lock()
	defer issuer.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	domain, err := canonicalCertificateDomain(domain)
	if err != nil {
		return CertificateMaterial{}, err
	}
	user, err := issuer.accountUser()
	if err != nil {
		return CertificateMaterial{}, errors.New("ACME account could not be loaded")
	}
	config := lego.NewConfig(user)
	if issuer.config.Staging {
		config.CADirURL = LetsEncryptStagingURL
	} else {
		config.CADirURL = LetsEncryptProductionURL
	}
	if issuer.config.caDirectoryURL != "" {
		config.CADirURL = issuer.config.caDirectoryURL
	}
	if issuer.config.httpClient != nil {
		config.HTTPClient = issuer.config.httpClient
	}
	client, err := lego.NewClient(config)
	if err != nil {
		return CertificateMaterial{}, fmt.Errorf("ACME client could not be initialized: %w", err)
	}
	if user.registration == nil {
		account, registerErr := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if registerErr != nil {
			return CertificateMaterial{}, errors.New("ACME account registration failed")
		}
		user.registration = account
		if err := issuer.saveAccount(user); err != nil {
			return CertificateMaterial{}, errors.New("ACME account could not be saved")
		}
	}
	if err := issuer.configureChallenge(client); err != nil {
		return CertificateMaterial{}, err
	}
	resource, err := client.Certificate.Obtain(ctx, certificateRequest(domain))
	if err != nil {
		return CertificateMaterial{}, safeACMERequestError(err)
	}
	chain := append([]byte(nil), resource.Certificate...)
	if len(resource.IssuerCertificate) > 0 && !strings.Contains(string(chain), string(resource.IssuerCertificate)) {
		chain = append(chain, resource.IssuerCertificate...)
	}
	return CertificateMaterial{FullChain: chain, PrivateKey: append([]byte(nil), resource.PrivateKey...)}, nil
}

func safeACMERequestError(err error) error {
	if errors.Is(err, miekgdns.ErrAuth) {
		return errors.New("ACME DNS update failed: NOTAUTH (possible TSIG error: BADSIG, BADKEY, or BADTIME)")
	}
	for _, code := range []string{"REFUSED", "NOTAUTH", "NOTZONE", "BADSIG", "BADKEY", "BADTIME"} {
		if strings.Contains(err.Error(), code) {
			return fmt.Errorf("ACME DNS update failed: %s", code)
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") {
		return errors.New("ACME DNS update timed out")
	}
	return errors.New("ACME certificate request failed")
}

func certificateRequest(domain string) certificate.ObtainRequest {
	return certificate.ObtainRequest{Domains: []string{domain}, Bundle: true, KeyType: certcrypto.EC256}
}

func (issuer *ACMEIssuer) configureChallenge(client *lego.Client) error {
	switch issuer.config.Challenge {
	case "http-01":
		return client.Challenge.SetHTTP01Provider(issuer.shared)
	case "tls-alpn-01":
		return client.Challenge.SetTLSALPN01Provider(issuer.shared)
	case "dns-01":
		issuer.warnUnsignedRFC2136()
		provider, err := issuer.withDNSCredentials(func() (challenge.Provider, error) {
			return dns.NewDNSChallengeProviderByName(issuer.config.DNSProvider)
		})
		if err != nil {
			return fmt.Errorf("DNS provider initialization failed: %s", safeProviderError(err, issuer.config.DNSCredentials))
		}
		return client.Challenge.SetDNS01Provider(provider, issuer.config.dns01Options...)
	default:
		return errors.New("unsupported ACME challenge type")
	}
}

func (issuer *ACMEIssuer) warnUnsignedRFC2136() {
	if issuer.config.DNSProvider != "rfc2136" && issuer.config.DNSProvider != "dnsupdate" {
		return
	}
	credentials := issuer.config.DNSCredentials
	credential := func(name string) string {
		for _, prefix := range []string{"DNSUPDATE_", "RFC2136_"} {
			if value := strings.TrimSpace(credentials[prefix+name]); value != "" {
				return value
			}
		}
		return ""
	}
	if credential("TSIG_FILE") != "" || strings.EqualFold(strings.TrimSpace(credential("TSIG_ALGORITHM")), "gss-tsig.") {
		return
	}
	if credential("TSIG_KEY") != "" && credential("TSIG_SECRET") != "" {
		return
	}
	issuer.unsignedDNSWarning.Do(func() {
		log.Print("WARN rfc2136: unsigned update")
	})
}

func (issuer *ACMEIssuer) withDNSCredentials(create func() (challenge.Provider, error)) (challenge.Provider, error) {
	var provider challenge.Provider
	err := dnsprovider.WithCredentials(issuer.config.DNSCredentials, func() error {
		var err error
		provider, err = create()
		return err
	})
	return provider, err
}

func safeProviderError(err error, credentials map[string]string) string {
	message := err.Error()
	for _, secret := range credentials {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[redacted]")
		}
	}
	for _, line := range strings.FieldsFunc(message, func(r rune) bool { return r == '\n' || r == '\r' }) {
		for field := range credentials {
			if strings.Contains(line, field) {
				return field
			}
		}
		for _, candidate := range envNameInError.FindAllString(line, -1) {
			if strings.Contains(line, "env") || strings.Contains(line, "variable") || strings.Contains(line, "configuration") {
				return candidate
			}
		}
	}
	return "configured provider could not be constructed"
}

func (issuer *ACMEIssuer) accountPath() string {
	ca := "production"
	if issuer.config.Staging {
		ca = "staging"
	}
	return filepath.Join(issuer.config.ConfigDir, "ssl", "letsencrypt", "account", ca)
}

func (issuer *ACMEIssuer) accountUser() (*acmeUser, error) {
	directory := issuer.accountPath()
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, "account.json")
	user := &acmeUser{email: issuer.config.Email}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("ACME account metadata is not a regular file")
		}
		if err := os.Chmod(path, 0600); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var stored acmeAccount
		if json.Unmarshal(data, &stored) != nil || stored.Email != user.email {
			return nil, errors.New("invalid ACME account metadata")
		}
		key, parseErr := certcrypto.ParsePEMPrivateKey([]byte(stored.PrivateKey))
		if parseErr != nil {
			return nil, errors.New("invalid ACME account key")
		}
		user.privateKey, user.registration = key, stored.Registration
		return user, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		return nil, err
	}
	user.privateKey = key
	return user, issuer.saveAccount(user)
}

func (issuer *ACMEIssuer) saveAccount(user *acmeUser) (returnErr error) {
	directory := issuer.accountPath()
	key := user.privateKey
	if key == nil {
		return errors.New("ACME account key type is unsupported")
	}
	keyPEM := certcrypto.PEMEncode(key)
	if len(keyPEM) == 0 {
		return errors.New("ACME account key could not be encoded")
	}
	data, err := json.Marshal(acmeAccount{Email: user.email, PrivateKey: string(keyPEM), Registration: user.registration})
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(directory, ".account-*.tmp")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer func() {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary ACME account file: %w", err))
		}
	}()
	if err := temp.Chmod(0600); err != nil {
		return errors.Join(err, temp.Close())
	}
	if _, err := temp.Write(data); err != nil {
		return errors.Join(err, temp.Close())
	}
	if err := temp.Sync(); err != nil {
		return errors.Join(err, temp.Close())
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, filepath.Join(directory, "account.json"))
}

// HTTPHandler serves lego HTTP-01 tokens on the application's bound HTTP listener.
func (issuer *ACMEIssuer) HTTPHandler(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/.well-known/acme-challenge/"
		if issuer != nil && r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, prefix) {
			if value, ok := issuer.shared.httpToken(strings.TrimPrefix(r.URL.Path, prefix)); ok {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(value))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// TLSConfig adds TLS-ALPN challenge certificate selection to the application's
// already-bound HTTPS listener. It never binds a challenge socket.
func (issuer *ACMEIssuer) TLSConfig(base *tls.Config) *tls.Config {
	var result *tls.Config
	if base == nil {
		result = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		result = base.Clone()
	}
	protos := append([]string(nil), result.NextProtos...)
	if !containsString(protos, tlsalpn01.ACMETLS1Protocol) {
		protos = append(protos, tlsalpn01.ACMETLS1Protocol)
	}
	result.NextProtos = protos
	previousConfig := result.GetConfigForClient
	result.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if issuer != nil && hello != nil && containsString(hello.SupportedProtos, tlsalpn01.ACMETLS1Protocol) {
			if certificate, ok := issuer.shared.tlsCertificate(hello.ServerName); ok {
				challengeConfig := result.Clone()
				challengeConfig.GetConfigForClient = nil
				challengeConfig.Certificates = nil
				challengeConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					return certificate, nil
				}
				challengeConfig.NextProtos = []string{tlsalpn01.ACMETLS1Protocol}
				return challengeConfig, nil
			}
		}
		if previousConfig != nil {
			return previousConfig(hello)
		}
		return nil, nil
	}
	return result
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

type listenerChallengeProvider struct {
	mu   sync.RWMutex
	http map[string]string
	tls  map[string]*tls.Certificate
}

func newListenerChallengeProvider() *listenerChallengeProvider {
	return &listenerChallengeProvider{http: make(map[string]string), tls: make(map[string]*tls.Certificate)}
}

func (provider *listenerChallengeProvider) Present(_ context.Context, domain, token, keyAuth string) error {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	provider.http[token] = keyAuth
	certificate, err := tlsalpn01.ChallengeCert(domain, keyAuth)
	if err != nil {
		delete(provider.http, token)
		return err
	}
	provider.tls[strings.ToLower(strings.TrimSuffix(domain, "."))] = certificate
	return nil
}

func (provider *listenerChallengeProvider) CleanUp(_ context.Context, domain, token, _ string) error {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	delete(provider.http, token)
	delete(provider.tls, strings.ToLower(strings.TrimSuffix(domain, ".")))
	return nil
}

func (provider *listenerChallengeProvider) httpToken(token string) (string, bool) {
	provider.mu.RLock()
	defer provider.mu.RUnlock()
	value, ok := provider.http[token]
	return value, ok
}

func (provider *listenerChallengeProvider) tlsCertificate(domain string) (*tls.Certificate, bool) {
	provider.mu.RLock()
	defer provider.mu.RUnlock()
	certificate, ok := provider.tls[strings.ToLower(strings.TrimSuffix(domain, "."))]
	return certificate, ok
}

var _ registration.User = (*acmeUser)(nil)
var _ challenge.Provider = (*listenerChallengeProvider)(nil)
