package config

import "testing"

func TestValidateTrackingProviders(t *testing.T) {
	tests := []struct {
		name string
		cfg  TrackingConfig
		want bool
	}{
		{name: "disabled"},
		{name: "Google Analytics", cfg: TrackingConfig{Type: "google", ID: "G-ABC123"}},
		{name: "Matomo", cfg: TrackingConfig{Type: "matomo", ID: "1", URL: "https://analytics.example.test"}},
		{name: "Piwik", cfg: TrackingConfig{Type: "piwik", ID: "2", URL: "https://analytics.example.test"}},
		{name: "OWA", cfg: TrackingConfig{Type: "owa", ID: "site", URL: "https://analytics.example.test"}},
		{name: "Fathom cloud", cfg: TrackingConfig{Type: "fathom", ID: "ABCDEFGH"}},
		{name: "Plausible cloud", cfg: TrackingConfig{Type: "plausible", ID: "example.test"}},
		{name: "Umami", cfg: TrackingConfig{Type: "umami", ID: "123e4567-e89b-12d3-a456-426614174000", URL: "https://analytics.example.test"}},
		{name: "Simple Analytics", cfg: TrackingConfig{Type: "simple", ID: "ignored", URL: ""}},
		{name: "Cloudflare", cfg: TrackingConfig{Type: "cloudflare", ID: "beacon-token"}},
		{name: "invalid provider", cfg: TrackingConfig{Type: "unknown"}, want: true},
		{name: "invalid Google ID", cfg: TrackingConfig{Type: "google", ID: "G-"}, want: true},
		{name: "missing Matomo URL", cfg: TrackingConfig{Type: "matomo", ID: "1"}, want: true},
		{name: "invalid Umami URL", cfg: TrackingConfig{Type: "umami", ID: "123e4567-e89b-12d3-a456-426614174000", URL: "javascript:alert(1)"}, want: true},
		{name: "URL credentials", cfg: TrackingConfig{Type: "fathom", ID: "site", URL: "https://user:password@analytics.example.test"}, want: true}, // trufflehog:ignore -- fake credentialed URL for validation coverage
		{name: "URL query", cfg: TrackingConfig{Type: "fathom", ID: "site", URL: "https://analytics.example.test/?token=private"}, want: true}, // trufflehog:ignore -- fake token query for validation coverage
		{name: "URL fragment", cfg: TrackingConfig{Type: "plausible", ID: "example.test", URL: "https://analytics.example.test/#tracker"}, want: true},
		{name: "URL without host", cfg: TrackingConfig{Type: "owa", ID: "site", URL: "https:///tracker"}, want: true},
		{name: "relative URL", cfg: TrackingConfig{Type: "fathom", ID: "site", URL: "/tracker"}, want: true},
		{name: "Google URL is unused", cfg: TrackingConfig{Type: "google", ID: "G-ABC123", URL: "https://analytics.example.test"}, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := test.cfg
			err := ValidateTracking(&cfg)
			if (err != nil) != test.want {
				t.Fatalf("ValidateTracking(%+v) error = %v, want error %t", test.cfg, err, test.want)
			}
		})
	}
}
