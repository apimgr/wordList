package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestTrackerForProviders(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.TrackingConfig
		want string
	}{
		{name: "GA4", cfg: config.TrackingConfig{Type: "google", ID: "G-ABC123"}, want: "googletagmanager.com"},
		{name: "Universal Analytics", cfg: config.TrackingConfig{Type: "google", ID: "UA-123-4"}, want: "google-analytics.com"},
		{name: "Matomo", cfg: config.TrackingConfig{Type: "matomo", ID: "1", URL: "https://analytics.example.test"}, want: "matomo.js"},
		{name: "Piwik", cfg: config.TrackingConfig{Type: "piwik", ID: "1", URL: "https://analytics.example.test"}, want: "matomo.php"},
		{name: "OWA", cfg: config.TrackingConfig{Type: "owa", ID: "site", URL: "https://analytics.example.test"}, want: "owa.tracker-combined-min.js"},
		{name: "Fathom", cfg: config.TrackingConfig{Type: "fathom", ID: "ABCDEFGH"}, want: "cdn.usefathom.com"},
		{name: "Plausible", cfg: config.TrackingConfig{Type: "plausible", ID: "example.test"}, want: "plausible.io"},
		{name: "Umami", cfg: config.TrackingConfig{Type: "umami", ID: "123e4567-e89b-12d3-a456-426614174000", URL: "https://analytics.example.test"}, want: "data-website-id"},
		{name: "Simple Analytics", cfg: config.TrackingConfig{Type: "simple"}, want: "simpleanalyticscdn.com"},
		{name: "Cloudflare", cfg: config.TrackingConfig{Type: "cloudflare", ID: "abc\"<token"}, want: "data-cf-beacon"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tracker, ok := trackerFor(test.cfg)
			if !ok {
				t.Fatal("trackerFor reported provider disabled")
			}
			if !strings.Contains(tracker.tags+tracker.body, test.want) {
				t.Fatalf("tracker output %q does not contain %q", tracker.tags+tracker.body, test.want)
			}
			if strings.Contains(test.cfg.ID, "<") && strings.Contains(tracker.tags+tracker.body, test.cfg.ID) {
				t.Fatalf("provider ID was not escaped in generated markup: %q", tracker.tags+tracker.body)
			}
		})
	}
}

func TestTrackingRequiresConsentAndServesSameOriginScript(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Tracking: config.TrackingConfig{Type: "google", ID: "G-ABC123"},
		Privacy:  config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{Analytics: config.PrivacyCookieConfig{Enabled: true}}},
	}}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Host = "public.example.test"
	markup, _ := trackingPageMarkup(cfg, request, "/prefix")
	if markup != "" {
		t.Fatalf("tracking markup rendered without consent: %q", markup)
	}
	consent, err := json.Marshal(consentState{Essential: true, Analytics: true, Timestamp: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consent))})
	markup, _ = trackingPageMarkup(cfg, request, "/prefix")
	if !strings.Contains(string(markup), `src="/prefix/server/tracking.js"`) {
		t.Fatalf("consented page lacks same-origin tracker script: %q", markup)
	}

	handler := trackingScriptHandler(cfg)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-cache" || !strings.Contains(response.Header().Get("Content-Type"), "application/javascript") || !strings.Contains(response.Body.String(), "G-ABC123") {
		t.Fatalf("tracking endpoint response = %d %v %q", response.Code, response.Header(), response.Body.String())
	}

	withoutConsent := httptest.NewRecorder()
	handler.ServeHTTP(withoutConsent, httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil))
	if withoutConsent.Code != http.StatusNotFound {
		t.Fatalf("tracking endpoint without consent status = %d, want 404", withoutConsent.Code)
	}
}

func TestTrackingCSPAddsOnlyConfiguredProviderHosts(t *testing.T) {
	tests := []struct {
		name     string
		tracking config.TrackingConfig
		want     []string
	}{
		{name: "disabled", want: []string{"script-src 'self'", "connect-src 'self'"}},
		{name: "Google GA4", tracking: config.TrackingConfig{Type: "google", ID: "G-ABC123"}, want: []string{"https://www.googletagmanager.com", "https://www.google-analytics.com"}},
		{name: "Google Universal", tracking: config.TrackingConfig{Type: "google", ID: "UA-123-4"}, want: []string{"https://www.google-analytics.com"}},
		{name: "Matomo", tracking: config.TrackingConfig{Type: "matomo", URL: "https://stats.example.test/base"}, want: []string{"https://stats.example.test"}},
		{name: "Piwik", tracking: config.TrackingConfig{Type: "piwik", URL: "https://stats.example.test"}, want: []string{"https://stats.example.test"}},
		{name: "OWA", tracking: config.TrackingConfig{Type: "owa", URL: "https://owa.example.test"}, want: []string{"https://owa.example.test"}},
		{name: "Fathom cloud", tracking: config.TrackingConfig{Type: "fathom"}, want: []string{"https://cdn.usefathom.com"}},
		{name: "Fathom self hosted", tracking: config.TrackingConfig{Type: "fathom", URL: "https://stats.example.test"}, want: []string{"https://stats.example.test"}},
		{name: "Plausible cloud", tracking: config.TrackingConfig{Type: "plausible"}, want: []string{"https://plausible.io"}},
		{name: "Plausible self hosted", tracking: config.TrackingConfig{Type: "plausible", URL: "https://stats.example.test"}, want: []string{"https://stats.example.test"}},
		{name: "Umami", tracking: config.TrackingConfig{Type: "umami", URL: "https://stats.example.test"}, want: []string{"https://stats.example.test"}},
		{name: "Simple Analytics", tracking: config.TrackingConfig{Type: "simple"}, want: []string{"https://scripts.simpleanalyticscdn.com", "https://queue.simpleanalyticscdn.com"}},
		{name: "Cloudflare", tracking: config.TrackingConfig{Type: "cloudflare"}, want: []string{"https://static.cloudflareinsights.com"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
				Tracking: test.tracking,
				Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{
					Analytics: config.PrivacyCookieConfig{Enabled: true},
				}},
			}}
			request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
			request.Header.Set("Accept", "text/html")
			request.AddCookie(analyticsConsentCookie(t))
			response := httptest.NewRecorder()
			securityHeaders(cfg)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(response, request)
			policy := response.Header().Get("Content-Security-Policy")
			for _, host := range test.want {
				if !strings.Contains(policy, host) {
					t.Fatalf("CSP %q does not include %q", policy, host)
				}
			}
			for _, directive := range strings.Split(policy, ";") {
				if strings.HasPrefix(strings.TrimSpace(directive), "script-src") && strings.Contains(directive, "unsafe-inline") {
					t.Fatalf("tracking weakened script CSP: %s", directive)
				}
			}
			if strings.Contains(policy, "stats.example.test") && test.tracking.URL == "" {
				t.Fatalf("CSP contains an unconfigured host: %s", policy)
			}
		})
	}
}

func TestTrackingCSPRequiresConsentAndClearnetHTMLPage(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Tracking: config.TrackingConfig{Type: "google", ID: "G-ABC123"},
		Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{
			Analytics: config.PrivacyCookieConfig{Enabled: true},
		}},
	}}
	for _, test := range []struct {
		name    string
		prepare func(*http.Request)
		want    bool
	}{
		{name: "no consent", want: false},
		{name: "consented page", prepare: func(request *http.Request) { request.AddCookie(analyticsConsentCookie(t)) }, want: true},
		{name: "json", prepare: func(request *http.Request) {
			request.Header.Set("Accept", "application/json")
			request.AddCookie(analyticsConsentCookie(t))
		}, want: false},
		{name: "onion", prepare: func(request *http.Request) {
			request.Host = "example.onion"
			request.AddCookie(analyticsConsentCookie(t))
		}, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
			request.Header.Set("Accept", "text/html")
			if test.prepare != nil {
				test.prepare(request)
			}
			response := httptest.NewRecorder()
			securityHeaders(cfg)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(response, request)
			containsHost := strings.Contains(response.Header().Get("Content-Security-Policy"), "www.googletagmanager.com")
			if containsHost != test.want {
				t.Fatalf("analytics CSP host present=%t, want %t: %s", containsHost, test.want, response.Header().Get("Content-Security-Policy"))
			}
		})
	}
}

func analyticsConsentCookie(t *testing.T) *http.Cookie {
	t.Helper()
	value, err := json.Marshal(consentState{Essential: true, Analytics: true, Timestamp: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(value))}
}

func TestPrivacyAPIReflectsConfiguredTracking(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Tracking: config.TrackingConfig{Type: "matomo", ID: "7", URL: "https://stats.example.test"},
		Privacy: config.PrivacyConfig{
			Data: config.PrivacyDataConfig{Sold: true},
			Cookies: config.PrivacyCookiesConfig{Analytics: config.PrivacyCookieConfig{
				Enabled: true, Description: "Analytics", DescriptionSuffixSold: "Shared when consented.",
			}},
			ThirdParty: config.PrivacyThirdPartyConfig{Services: []config.PrivacyThirdPartyService{{Name: "Mail relay"}}},
		},
	}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil)
	response := httptest.NewRecorder()
	privacyAPIHandler(cfg)(response, request)
	var payload struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	var tracking struct {
		Enabled bool   `json:"enabled"`
		Type    string `json:"type"`
		Name    string `json:"type_name"`
	}
	if err := json.Unmarshal(payload.Data["tracking"], &tracking); err != nil {
		t.Fatal(err)
	}
	if !tracking.Enabled || tracking.Type != "matomo" || tracking.Name != "Matomo" {
		t.Fatalf("privacy tracking data = %+v", tracking)
	}
	var services struct {
		Services []config.PrivacyThirdPartyService `json:"services"`
	}
	if err := json.Unmarshal(payload.Data["third_party"], &services); err != nil {
		t.Fatal(err)
	}
	if len(services.Services) != 2 || services.Services[0].Name != "Mail relay" || services.Services[1].Name != "Matomo" {
		t.Fatalf("privacy third parties = %+v", services.Services)
	}
	var cookies struct {
		Analytics struct {
			Description string `json:"description"`
		} `json:"analytics"`
	}
	if err := json.Unmarshal(payload.Data["cookies"], &cookies); err != nil {
		t.Fatal(err)
	}
	if cookies.Analytics.Description != "Analytics Shared when consented." {
		t.Fatalf("analytics description = %q", cookies.Analytics.Description)
	}
}
