package urlutil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// FetchRemoteImageConfig limits the size, duration, schemes, and media types of image requests.
type FetchRemoteImageConfig struct {
	MaxSize        int64
	Timeout        time.Duration
	AllowedTypes   []string
	AllowedSchemes []string
}

// DefaultFetchRemoteImageConfig returns the production HTTPS image-fetching limits.
func DefaultFetchRemoteImageConfig() FetchRemoteImageConfig {
	return FetchRemoteImageConfig{
		MaxSize:        10 * 1024 * 1024,
		Timeout:        30 * time.Second,
		AllowedTypes:   []string{"image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon"},
		AllowedSchemes: []string{"https"},
	}
}

// ValidateRemoteURL rejects non-HTTPS, local, internal, and non-public image destinations.
func ValidateRemoteURL(ctx context.Context, rawURL string, cfg FetchRemoteImageConfig) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("invalid remote image URL")
	}
	allowed := false
	for _, scheme := range cfg.AllowedSchemes {
		allowed = allowed || strings.EqualFold(u.Scheme, scheme)
	}
	if !allowed {
		return fmt.Errorf("remote image URL scheme is not allowed")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" || host == "internal" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("remote image host is local or internal")
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("remote image host could not be resolved")
	}
	for _, address := range addresses {
		if !publicAddress(address) {
			return fmt.Errorf("remote image host resolves to a non-public address")
		}
	}
	return nil
}

func publicAddress(address netip.Addr) bool {
	if address.Is4In6() {
		address = address.Unmap()
	}
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	blocked := []string{
		"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"2001:db8::/32", "2001::/23", "2002::/16", "64:ff9b::/96",
	}
	for _, value := range blocked {
		prefix := netip.MustParsePrefix(value)
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

// FetchRemoteImage fetches a size-limited image after validating DNS and every redirect target.
func FetchRemoteImage(ctx context.Context, rawURL string, cfg FetchRemoteImageConfig) (data []byte, mediaType string, returnErr error) {
	if cfg.MaxSize <= 0 {
		cfg.MaxSize = 10 * 1024 * 1024
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if len(cfg.AllowedTypes) == 0 {
		cfg.AllowedTypes = DefaultFetchRemoteImageConfig().AllowedTypes
	}
	if len(cfg.AllowedSchemes) == 0 {
		cfg.AllowedSchemes = []string{"https"}
	}
	if err := ValidateRemoteURL(ctx, rawURL, cfg); err != nil {
		return nil, "", fmt.Errorf("remote image URL validation failed: %w", err)
	}
	requestContext, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(dialCtx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("resolve remote image host: %w", err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("remote image host has no addresses")
			}
			var lastErr error
			for _, ip := range ips {
				if !publicAddress(ip) {
					return nil, fmt.Errorf("remote image host resolved to a non-public address")
				}
				conn, dialErr := (&net.Dialer{Timeout: cfg.Timeout, KeepAlive: 30 * time.Second}).DialContext(dialCtx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	client := &http.Client{Transport: transport, Timeout: cfg.Timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many redirects")
		}
		return ValidateRemoteURL(req.Context(), req.URL.String(), cfg)
	}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(requestContext, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("create remote image request: %w", err)
	}
	req.Header.Set("User-Agent", "wordList/1.0")
	for _, contentType := range cfg.AllowedTypes {
		req.Header.Add("Accept", contentType)
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetch remote image: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close remote image response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("unexpected remote image status: %d", response.StatusCode)
	}
	mediaType, _, err = mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || !containsFold(cfg.AllowedTypes, mediaType) {
		return nil, "", fmt.Errorf("remote image content type is not allowed")
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, cfg.MaxSize+1))
	if err != nil {
		return nil, "", fmt.Errorf("read remote image: %w", err)
	}
	if int64(len(data)) > cfg.MaxSize {
		return nil, "", fmt.Errorf("remote image exceeds the configured size limit")
	}
	if !matchesImageSignature(data, mediaType) {
		return nil, "", fmt.Errorf("remote image data does not match its content type")
	}
	return data, mediaType, nil
}

func matchesImageSignature(data []byte, mediaType string) bool {
	switch mediaType {
	case "image/png":
		return len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n"
	case "image/jpeg":
		return len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff
	case "image/gif":
		return len(data) >= 6 && (string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a")
	case "image/webp":
		return len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
	case "image/x-icon":
		return len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0
	default:
		return false
	}
}

func containsFold(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(value, wanted) {
			return true
		}
	}
	return false
}
