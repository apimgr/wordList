package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
)

func TestScanCLIBinariesRequiresPublishedChecksum(t *testing.T) {
	directory := t.TempDir()
	binary := []byte("test cli binary")
	if err := os.WriteFile(filepath.Join(directory, "wordList-cli-linux-amd64"), binary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(binary)
	checksum := hex.EncodeToString(hash[:])
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(fmt.Sprintf("%s  wordList-cli-linux-amd64\n", checksum)), 0o600); err != nil {
		t.Fatal(err)
	}
	result := scanCLIBinaries(directory)
	if result["linux-amd64"].Version != "1.2.3" || result["linux-amd64"].SHA256 != checksum {
		t.Fatalf("published CLI metadata = %#v", result)
	}
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(strings.Repeat("0", 64)+"  wordList-cli-linux-amd64\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if result := scanCLIBinaries(directory); len(result) != 0 {
		t.Fatalf("mismatched binary was published: %#v", result)
	}
}

func TestCLIBinaryHandlerRequiresBearerWhenConfigured(t *testing.T) {
	directory := t.TempDir()
	binary := []byte("private cli binary")
	if err := os.WriteFile(filepath.Join(directory, "wordList-cli-linux-amd64"), binary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(binary)
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(hex.EncodeToString(hash[:])+"  wordList-cli-linux-amd64\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{}
	cfg.CLI.BinaryDownload.Dir = directory
	cfg.CLI.BinaryDownload.RequireAuth = true
	cfg.Secrets.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	handler := cliBinaryHandler(cfg, nil)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/wordList-cli-linux-amd64", nil)
	request.Header.Set("User-Agent", "wordList-cli/1.0")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), cfg.Secrets.Server.Token) {
		t.Fatalf("unauthorized download status/body = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/wordList-cli-linux-amd64", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Secrets.Server.Token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != string(binary) {
		t.Fatalf("authorized download status/body = %d %q", response.Code, response.Body.String())
	}
}

func TestCLIRejectedTokenAuditStoresOnlyHashedPrefix(t *testing.T) {
	directory := t.TempDir()
	binary := []byte("private cli binary")
	if err := os.WriteFile(filepath.Join(directory, "wordList-cli-linux-amd64"), binary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(binary)
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(hex.EncodeToString(hash[:])+"  wordList-cli-linux-amd64\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logDir := t.TempDir()
	t.Setenv("LOG_DIR", logDir)
	SetSecurityLogConfig(config.LogFileConfig{Filename: "security.jsonl", Format: "json", Rotate: "never", Keep: "none"})
	t.Cleanup(func() { SetSecurityLogConfig(config.LogFileConfig{}) })
	secret := "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	invalidToken := "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	cfg := &config.ServerConfig{}
	cfg.CLI.BinaryDownload.Dir = directory
	cfg.CLI.BinaryDownload.RequireAuth = true
	cfg.Secrets.Server.Token = secret
	request := httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/wordList-cli-linux-amd64", nil)
	request.Header.Set("User-Agent", "wordList-cli/1.0.0")
	request.Header.Set("Authorization", "bEaReR "+invalidToken)
	response := httptest.NewRecorder()
	cliBinaryHandler(cfg, nil)(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token status = %d, want 401", response.Code)
	}
	data, err := os.ReadFile(filepath.Join(logDir, "security.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Event  string            `json:"event"`
		Fields map[string]string `json:"fields"`
	}
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("decode security record: %v: %s", err, data)
	}
	tokenHash := sha256.Sum256([]byte(invalidToken))
	if entry.Event != "cli.token_rejected" || entry.Fields["token_prefix_sha256"] != hex.EncodeToString(tokenHash[:])[:8] || strings.Contains(string(data), invalidToken) {
		t.Fatalf("rejected CLI token audit event contains unexpected data: %s", data)
	}
}

func TestDiscoveryOverlayFieldsRespectExposureAndRequestNetwork(t *testing.T) {
	tests := []struct {
		name       string
		torRequest bool
		i2pRequest bool
		torExposed bool
		i2pExposed bool
		wantOnion  string
		wantI2P    string
		wantFields int
	}{
		{name: "clearnet publishes only exposed addresses", torExposed: true, i2pExposed: true, wantOnion: "service.onion", wantI2P: "site.b32.i2p", wantFields: 2},
		{name: "Tor request only publishes exposed onion", torRequest: true, torExposed: true, i2pExposed: true, wantOnion: "service.onion", wantFields: 1},
		{name: "Tor request omits onion when exposure is disabled", torRequest: true, i2pExposed: true},
		{name: "I2P request only publishes exposed eepsite", i2pRequest: true, torExposed: true, i2pExposed: true, wantI2P: "site.b32.i2p", wantFields: 1},
		{name: "I2P request omits eepsite when exposure is disabled", i2pRequest: true, torExposed: true},
		{name: "disabled overlays publish nothing"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := discoveryOverlayFields(test.torRequest, test.i2pRequest, test.torExposed, test.i2pExposed, "service.onion", "site.b32.i2p")
			if got["onion"] != test.wantOnion || got["i2p"] != test.wantI2P || len(got) != test.wantFields {
				t.Fatalf("discovery overlay fields = %#v, want onion=%q i2p=%q", got, test.wantOnion, test.wantI2P)
			}
		})
	}
}

func TestAutodiscoverReportsConfiguredAPIVersion(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.APIVersion = "v2"
	cfg.CLI.BinaryDownload.Dir = t.TempDir()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	autodiscoverHandler(cfg, "test")(response, request)
	var document struct {
		Data struct {
			API map[string]string `json:"api"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || document.Data.API["current_version"] != "v2" {
		t.Fatalf("autodiscover API version = %#v, status %d", document.Data.API, response.Code)
	}
}

func TestAutodiscoverIncludesLearnedReverseProxyHosts(t *testing.T) {
	t.Setenv("DOMAIN", "")
	clearLearnedDomains()
	t.Cleanup(clearLearnedDomains)
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		TrustedProxies: config.TrustedProxyConfig{Additional: []string{"203.0.113.20/32"}},
		URLDetection:   config.URLDetectionConfig{Learning: true, LiveReload: true, MinSamples: 3, SampleWindow: "5m"},
	}}
	ConfigureURLResolver(cfg)
	for _, host := range []string{"api.example.com", "docs.example.com"} {
		request := httptest.NewRequest(http.MethodGet, "http://backend/", nil)
		request.RemoteAddr = "203.0.113.20:1234"
		request.Header.Set("X-Forwarded-Host", host)
		BuildURL(request, "/")
	}
	request := httptest.NewRequest(http.MethodGet, "http://backend/api/autodiscover", nil)
	request.RemoteAddr = "203.0.113.20:1234"
	request.Header.Set("X-Forwarded-Host", "portal.example.com")
	response := httptest.NewRecorder()
	autodiscoverHandler(cfg, "test")(response, request)
	var document struct {
		Data struct {
			URLs []string `json:"urls"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"http://portal.example.com", "http://api.example.com", "http://docs.example.com"} {
		found := false
		for _, origin := range document.Data.URLs {
			if origin == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("autodiscover URLs %v do not contain learned origin %q", document.Data.URLs, want)
		}
	}
}
