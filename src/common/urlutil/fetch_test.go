package urlutil

import (
	"context"
	"net/netip"
	"testing"
)

func TestDefaultFetchRemoteImageConfig(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	if cfg.MaxSize != 10*1024*1024 || cfg.Timeout.Seconds() != 30 {
		t.Fatalf("unexpected fetch limits: size=%d timeout=%s", cfg.MaxSize, cfg.Timeout)
	}
	if len(cfg.AllowedSchemes) != 1 || cfg.AllowedSchemes[0] != "https" {
		t.Fatalf("allowed schemes = %v", cfg.AllowedSchemes)
	}
	if containsFold(cfg.AllowedTypes, "image/svg+xml") {
		t.Fatal("remote SVG must not be allowed")
	}
}

func TestValidateRemoteURLRejectsUnsafeTargets(t *testing.T) {
	cfg := DefaultFetchRemoteImageConfig()
	for _, rawURL := range []string{
		"http://example.com/image.png",
		"https://localhost/image.png",
		"https://printer.local/image.png",
		"https://service.internal/image.png",
		"https://user:pass@example.com/image.png",
		"https://localhost/image.png?token=private",
	} {
		t.Run(rawURL, func(t *testing.T) {
			if err := ValidateRemoteURL(context.Background(), rawURL, cfg); err == nil {
				t.Fatalf("ValidateRemoteURL(%q) succeeded", rawURL)
			}
		})
	}
}

func TestPublicAddress(t *testing.T) {
	for value, want := range map[string]bool{
		"8.8.8.8":              true,
		"10.0.0.1":             false,
		"100.64.0.1":           false,
		"127.0.0.1":            false,
		"169.254.1.1":          false,
		"192.0.2.1":            false,
		"::1":                  false,
		"::ffff:127.0.0.1":     false,
		"fd00::1":              false,
		"2001:4860:4860::8888": true,
	} {
		if got := publicAddress(netip.MustParseAddr(value)); got != want {
			t.Errorf("publicAddress(%s) = %t, want %t", value, got, want)
		}
	}
}

func TestRemoteImageSignatureMustMatchDeclaredType(t *testing.T) {
	pngData := []byte("\x89PNG\r\n\x1a\nimage-data")
	if !matchesImageSignature(pngData, "image/png") {
		t.Fatal("valid PNG signature was rejected")
	}
	if matchesImageSignature(pngData, "image/jpeg") {
		t.Fatal("PNG signature passed as JPEG")
	}
	if matchesImageSignature([]byte("<svg></svg>"), "image/svg+xml") {
		t.Fatal("remote SVG passed the default active-content restriction")
	}
}
