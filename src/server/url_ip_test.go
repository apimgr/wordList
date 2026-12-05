package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
)

func TestOnionLocationUsesRequestAwareURLAndNavigationGate(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "https://public.example/server/security?lang=fr", nil)
	request.RemoteAddr = "127.0.0.1:8080"
	request.Header.Set("X-Forwarded-Host", "leak.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Prefix", "/wordlist")
	if !onionLocationEligible(request, http.StatusOK) {
		t.Fatal("top-level successful GET was not eligible")
	}
	if got, want := buildOnionLocation(request, "service.onion", ""), "http://service.onion/wordlist/server/security?lang=fr"; got != want {
		t.Fatalf("onion location = %q, want %q", got, want)
	}
	configuredPrefix := request.Clone(request.Context())
	configuredPrefix.Header.Del("X-Forwarded-Prefix")
	if got, want := buildOnionLocation(configuredPrefix, "service.onion", "/configured"), "http://service.onion/configured/server/security?lang=fr"; got != want {
		t.Fatalf("configured-prefix onion location = %q, want %q", got, want)
	}
	if got := onionLocationValue(request, http.StatusOK, false, "service.onion", ""); got != "" {
		t.Fatalf("disabled Onion-Location = %q", got)
	}
	if got, want := onionLocationValue(request, http.StatusOK, true, "service.onion", ""), "http://service.onion/wordlist/server/security?lang=fr"; got != want {
		t.Fatalf("exposed Onion-Location = %q, want %q", got, want)
	}
	for _, test := range []struct {
		name   string
		method string
		status int
		dest   string
		mode   string
	}{
		{name: "redirect", method: http.MethodGet, status: http.StatusFound},
		{name: "head", method: http.MethodHead, status: http.StatusOK},
		{name: "subresource", method: http.MethodGet, status: http.StatusOK, dest: "script", mode: "no-cors"},
		{name: "fetch", method: http.MethodGet, status: http.StatusOK, mode: "cors"},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := request.Clone(request.Context())
			candidate.Method = test.method
			candidate.Header.Set("Sec-Fetch-Dest", test.dest)
			candidate.Header.Set("Sec-Fetch-Mode", test.mode)
			if onionLocationEligible(candidate, test.status) {
				t.Fatal("request was incorrectly eligible for Onion-Location")
			}
		})
	}
}

func TestGeneratedURLDocumentsUseBuildURLWithConfiguredPrefix(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := &config.ServerConfig{}
	cfg.Server.Port = "64851"
	cfg.Server.BaseURL = "/configured"
	ConfigureURLResolver(cfg)
	request := httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/llms.txt", nil)
	request.RemoteAddr = "198.51.100.10:8080"
	swaggerResponse := httptest.NewRecorder()
	swaggerJSONHandler(cfg).ServeHTTP(swaggerResponse, request)
	var document struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(swaggerResponse.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Servers) != 1 || document.Servers[0].URL != "http://example.com:64851/configured/api/v1" {
		t.Fatalf("OpenAPI server URL = %#v", document.Servers)
	}
	llmsResponse := httptest.NewRecorder()
	llmsHandler(cfg).ServeHTTP(llmsResponse, request)
	for _, expected := range []string{
		"http://example.com:64851/configured/api/v1/server/swagger",
		"http://example.com:64851/configured/api/v1/server/graphql",
		"http://example.com:64851/configured/api/v1/server/healthz",
		"http://example.com:64851/configured/api/autodiscover",
	} {
		if !strings.Contains(llmsResponse.Body.String(), expected) {
			t.Errorf("llms.txt omitted resolved URL %q", expected)
		}
	}
}

func TestSelectPublicInterfaceIPsPrefersOnlyGloballyRoutableAddresses(t *testing.T) {
	addresses := []net.Addr{
		mustIPNet(t, "fd00::1/64"),
		mustIPNet(t, "fe80::1/64"),
		mustIPNet(t, "10.0.0.4/24"),
		mustIPNet(t, "2001:4860:4860::8888/64"),
		mustIPNet(t, "8.8.8.8/24"),
		mustIPNet(t, "1.1.1.1/24"),
	}

	ipv6, ipv4 := selectPublicInterfaceIPs(addresses)
	if ipv6 != "2001:4860:4860::8888" {
		t.Errorf("public IPv6 = %q", ipv6)
	}
	if ipv4 != "8.8.8.8" {
		t.Errorf("public IPv4 = %q", ipv4)
	}
}

func mustIPNet(t *testing.T, value string) *net.IPNet {
	t.Helper()
	ip, network, err := net.ParseCIDR(value)
	if err != nil {
		t.Fatal(err)
	}
	return &net.IPNet{IP: ip, Mask: network.Mask}
}
