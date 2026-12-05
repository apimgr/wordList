package ssl

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Config holds SSL/TLS configuration
type Config struct {
	Enabled     bool
	CertPath    string
	LetsEncrypt LetsEncryptConfig
}

// LetsEncryptConfig holds Let's Encrypt settings
type LetsEncryptConfig struct {
	Enabled         bool
	Email           string
	Challenge       string // http-01, tls-alpn-01, dns-01
	DNSProviderType string
	DNSProviderKey  string
	RFC2136Server   string
	RFC2136Name     string
	RFC2136Algo     string
}

// Manager handles SSL/TLS certificates
type Manager struct {
	config Config
	mu     sync.RWMutex
}

// NewManager creates a new SSL manager
func NewManager(cfg Config) *Manager {
	return &Manager{
		config: cfg,
	}
}

// GetTLSConfig returns TLS configuration for the server
func (m *Manager) GetTLSConfig(domains []string) (*tls.Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.config.Enabled {
		return nil, nil
	}

	// Check for existing certificates before app-managed and local files.
	if cert, key := m.findExistingCerts(domains); cert != "" && key != "" {
		tlsCert, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, fmt.Errorf("failed to load certificate: %w", err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS12,
		}, nil
	}

	// Check for manual certificates
	if cert, key := m.findManualCerts(domains); cert != "" && key != "" {
		tlsCert, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, fmt.Errorf("failed to load certificate: %w", err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS12,
		}, nil
	}

	if m.config.LetsEncrypt.Enabled {
		return nil, fmt.Errorf("managed certificate is not available; issue it through the configured ACME lifecycle")
	}
	return nil, fmt.Errorf("no certificates are available")
}

// GetHTTPHandler retains the compatibility hook without creating a challenge
// listener. Configure ACMEIssuer.HTTPHandler on the application's HTTP router.
func (m *Manager) GetHTTPHandler(fallback http.Handler) http.Handler {
	if fallback != nil {
		return fallback
	}
	return http.NotFoundHandler()
}

// findExistingCerts looks for existing certificates (e.g., from certbot)
func (m *Manager) findExistingCerts(domains []string) (certPath, keyPath string) {
	for _, domain := range domains {
		for _, directory := range []string{filepath.Join("/etc/letsencrypt/live/domain"), filepath.Join("/etc/letsencrypt/live", domain)} {
			cert := filepath.Join(directory, "fullchain.pem")
			key := filepath.Join(directory, "privkey.pem")
			if fileExists(cert) && fileExists(key) {
				return cert, key
			}
		}
		if m.config.CertPath != "" {
			cert := filepath.Join(m.config.CertPath, "letsencrypt", domain, "fullchain.pem")
			key := filepath.Join(m.config.CertPath, "letsencrypt", domain, "privkey.pem")
			if fileExists(cert) && fileExists(key) {
				return cert, key
			}
		}
	}
	return "", ""
}

// findManualCerts looks for manually placed certificates
func (m *Manager) findManualCerts(domains []string) (certPath, keyPath string) {
	// Check configured cert path
	if m.config.CertPath != "" {
		for _, domain := range domains {
			cert := filepath.Join(m.config.CertPath, domain+".crt")
			key := filepath.Join(m.config.CertPath, domain+".key")
			if fileExists(cert) && fileExists(key) {
				return cert, key
			}

			cert = filepath.Join(m.config.CertPath, "local", domain, "cert.pem")
			key = filepath.Join(m.config.CertPath, "local", domain, "key.pem")
			if fileExists(cert) && fileExists(key) {
				return cert, key
			}
			cert = filepath.Join(m.config.CertPath, domain, "fullchain.pem")
			key = filepath.Join(m.config.CertPath, domain, "privkey.pem")
			if fileExists(cert) && fileExists(key) {
				return cert, key
			}
		}
	}
	return "", ""
}

// ChallengeServer handles ACME HTTP-01 challenges
type ChallengeServer struct {
	tokens map[string]string
	mu     sync.RWMutex
}

// NewChallengeServer creates a challenge server
func NewChallengeServer() *ChallengeServer {
	return &ChallengeServer{
		tokens: make(map[string]string),
	}
}

// SetToken sets a challenge token
func (cs *ChallengeServer) SetToken(token, auth string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.tokens[token] = auth
}

// ClearToken removes a challenge token
func (cs *ChallengeServer) ClearToken(token string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	delete(cs.tokens, token)
}

// ServeHTTP handles ACME challenge requests
func (cs *ChallengeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		return false
	}

	token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	cs.mu.RLock()
	auth, ok := cs.tokens[token]
	cs.mu.RUnlock()

	if !ok {
		http.NotFound(w, r)
		return true
	}

	w.Header().Set("Content-Type", "text/plain")
	if _, err := w.Write([]byte(auth)); err != nil {
		return true
	}
	return true
}

// ParseChallenge parses challenge type from string
func ParseChallenge(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "http-01", "http01", "http":
		return "http-01"
	case "tls-alpn-01", "tlsalpn01", "tls-alpn", "tls":
		return "tls-alpn-01"
	case "dns-01", "dns01", "dns":
		return "dns-01"
	default:
		return "http-01"
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
