package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/common/display"
)

func TestPrintCommandHelpAndTerminalDetection(t *testing.T) {
	previousOfficialSite := OfficialSite
	t.Cleanup(func() { OfficialSite = previousOfficialSite })
	var output bytes.Buffer
	if err := printCommandHelp(&output, "wordList-cli", "passphrase"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "passphrase") || !strings.Contains(output.String(), "--words N") {
		t.Fatalf("passphrase help = %q", output.String())
	}
	output.Reset()
	if err := printCommandHelp(&output, "wordList-cli", "unknown"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "wordList-cli") {
		t.Fatalf("general help omitted binary name: %q", output.String())
	}
	OfficialSite = "https://official.example.test"
	output.Reset()
	if err := printHelp(&output, "wordList-cli"); err != nil || !strings.Contains(output.String(), "default https://official.example.test") {
		t.Fatalf("help did not show embedded OfficialSite default: %v; %q", err, output.String())
	}
	OfficialSite = ""
	output.Reset()
	if err := printCommandHelp(&output, "wordList-cli", "stats"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "] stats") {
		t.Fatalf("stats help = %q", output.String())
	}
	_ = isInteractiveTerminal()
	settings := &clientConfig{}
	settings.Display.Mode = "unsupported"
	if err := runConfiguredDisplayMode(settings, &output, "", "", "wordList-cli", false); err == nil || !strings.Contains(err.Error(), "display.mode") {
		t.Fatalf("invalid display mode error = %v", err)
	}
	settings.Display.Mode = "gui"
	if err := runConfiguredDisplayMode(settings, &output, "", "", "wordList-cli", false); err == nil || !strings.Contains(err.Error(), "gui_unavailable") {
		t.Fatalf("disabled GUI mode error = %v", err)
	}
	if localDisplayAvailable() {
		t.Fatal("GUI-disabled build reported a local display")
	}
	if err := launchClientGUI("", "", "", ""); err == nil || !strings.Contains(err.Error(), "gui_unavailable") {
		t.Fatalf("GUI launch error = %v", err)
	}
}

func TestResolveClientServerChecksPriorityAndDiscoveryIdentity(t *testing.T) {
	previousOfficialSite := OfficialSite
	t.Cleanup(func() { OfficialSite = previousOfficialSite })
	OfficialSite = ""
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	requests := make([]string, 0, 4)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests = append(requests, request.URL.Path)
		_, _ = io.WriteString(writer, `{"ok":true,"data":{"name":"wordList","version":"1.2.3"}}`)
	}))
	defer server.Close()
	t.Setenv("WORDLIST_SERVER_PRIMARY", server.URL)
	got, err := resolveClientServer("", false, os.Getenv("WORDLIST_SERVER_PRIMARY"), "https://configured.example.test")
	if err != nil || got != server.URL {
		t.Fatalf("resolved server = %q, %v; want %q", got, err, server.URL)
	}
	if len(requests) != 1 || requests[0] != "/api/autodiscover" {
		t.Fatalf("discovery requests = %v", requests)
	}

	OfficialSite = server.URL
	t.Setenv("WORDLIST_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "wrong.example.test")
	t.Setenv("PORT", "")
	_, err = resolveClientServer("", false, "", "https://configured.example.test")
	if err == nil || !strings.Contains(err.Error(), "DOMAIN") {
		t.Fatalf("invalid explicit DOMAIN error = %v", err)
	}
}

func TestResolveClientServerDomainPortAndOfficialSite(t *testing.T) {
	previousOfficialSite := OfficialSite
	t.Cleanup(func() { OfficialSite = previousOfficialSite })
	t.Setenv("WORDLIST_SERVER_PRIMARY", "")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(writer, `{"ok":true,"data":{"name":"wordList","version":"1.2.3"}}`)
	}))
	defer server.Close()
	t.Setenv("DOMAIN", server.URL)
	t.Setenv("PORT", "1234")
	OfficialSite = "https://official.example.test"
	got, err := resolveClientServer("", false, "", "")
	if err != nil || got != server.URL {
		t.Fatalf("DOMAIN/PORT server = %q, %v; want %q", got, err, server.URL)
	}
	t.Setenv("DOMAIN", "")
	got, err = resolveClientServer("", false, "", "")
	if err == nil || got != "" || !strings.Contains(err.Error(), "official.example.test") {
		t.Fatalf("invalid OfficialSite fallback = %q, %v", got, err)
	}
}

func TestClientColorPriority(t *testing.T) {
	previousColorMode := clientColorMode
	t.Cleanup(func() { clientColorMode = previousColorMode })
	t.Setenv("TERM", "dumb")
	t.Setenv("NO_COLOR", "")
	clientColorMode = "on"
	terminal := display.DisplayEnv{IsTerminal: true, TerminalType: "dumb"}
	if !clientColorEnabledFor(clientColorMode, terminal) {
		t.Fatal("explicit color on did not enable ANSI under TERM=dumb")
	}
	clientColorMode = "off"
	if clientColorEnabledFor(clientColorMode, terminal) {
		t.Fatal("explicit color off did not disable ANSI")
	}
	clientColorMode = "auto"
	if clientColorEnabledFor(clientColorMode, terminal) {
		t.Fatal("automatic color ignored TERM=dumb")
	}
	clientColorMode = "on"
	t.Setenv("NO_COLOR", "1")
	if clientColorEnabledFor(clientColorMode, terminal) {
		t.Fatal("explicit color on overrode NO_COLOR")
	}
	t.Setenv("NO_COLOR", "")
	clientColorMode = "true"
	terminal.TerminalType = "xterm"
	if !clientColorEnabledFor(clientColorMode, terminal) {
		t.Fatal("truthy boolean color mode was rejected")
	}
	clientColorMode = "on"
	if clientColorEnabledFor(clientColorMode, display.DisplayEnv{}) {
		t.Fatal("explicit color on enabled ANSI on a non-terminal")
	}
}

func TestDumbTerminalDoesNotStartInteractiveDisplay(t *testing.T) {
	t.Setenv("TERM", "dumb")
	err := runConfiguredDisplayMode(&clientConfig{}, &bytes.Buffer{}, "", "", "wordList-cli", false)
	if err == nil || !strings.Contains(err.Error(), "TERM=dumb disables interactive display modes") {
		t.Fatalf("TERM=dumb display mode error = %v", err)
	}
}

func TestClientDisplayModeFallsBackToTerminalWhenGUIIsUnavailable(t *testing.T) {
	displayEnv := display.DisplayEnv{Mode: display.DisplayModeGUI, IsTerminal: true, HasDisplay: true}
	if got := selectClientDisplayMode(displayEnv, false); got != display.DisplayModeTUI {
		t.Fatalf("client display mode = %v, want TUI fallback", got)
	}
	displayEnv.IsTerminal = false
	if got := selectClientDisplayMode(displayEnv, false); got != display.DisplayModeCLI {
		t.Fatalf("client display mode = %v, want CLI without GUI support or terminal", got)
	}
}

func TestApplyClientServerTimeoutEnvironment(t *testing.T) {
	settings := &clientConfig{}
	t.Setenv("WORDLIST_SERVER_TIMEOUT", "45s")
	if err := applyClientServerTimeout(settings); err != nil {
		t.Fatal(err)
	}
	if time.Duration(settings.Server.Timeout) != 45*time.Second {
		t.Fatalf("server timeout = %s, want 45s", time.Duration(settings.Server.Timeout))
	}
	for _, value := range []string{"invalid", "0s", "-1s"} {
		t.Setenv("WORDLIST_SERVER_TIMEOUT", value)
		if err := applyClientServerTimeout(settings); err == nil {
			t.Errorf("WORDLIST_SERVER_TIMEOUT=%q was accepted", value)
		}
	}
}

func TestApplyClientEmojiEnvironment(t *testing.T) {
	settings := &clientConfig{}
	t.Setenv("WORDLIST_OUTPUT_EMOJI", "enabled")
	if err := applyClientEmojiEnvironment(settings); err != nil {
		t.Fatal(err)
	}
	if settings.Output.Emoji == nil || !*settings.Output.Emoji {
		t.Fatal("WORDLIST_OUTPUT_EMOJI did not enable emoji")
	}
	t.Setenv("WORDLIST_OUTPUT_EMOJI", "invalid")
	if err := applyClientEmojiEnvironment(settings); err != nil {
		t.Fatal(err)
	}
	if settings.Output.Emoji == nil || !*settings.Output.Emoji {
		t.Fatal("invalid WORDLIST_OUTPUT_EMOJI did not preserve the lower-layer value")
	}
}

func TestRunStatsCommand(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/autodiscover":
			_, _ = io.WriteString(writer, `{"ok":true,"data":{"name":"wordList","version":"1.2.3","cli_versions":{}}}`)
		case "/api/v1/stats":
			if request.Header.Get("Accept") != "application/json" {
				t.Errorf("stats Accept = %q, want application/json", request.Header.Get("Accept"))
			}
			_, _ = io.WriteString(writer, `{"ok":true,"data":{"count":7776,"minimum_length":1,"maximum_length":6}}`)
		default:
			t.Errorf("unexpected request path %q", request.URL.Path)
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	for _, format := range []string{"table", "json"} {
		t.Run(format, func(t *testing.T) {
			setClientTestDirs(t, t.TempDir())
			t.Setenv("WORDLIST_OUTPUT_FORMAT", format)
			var output, stderr bytes.Buffer
			if err := run([]string{"--server", server.URL, "stats"}, &output, &stderr); err != nil {
				t.Fatalf("run stats: %v; stderr=%q", err, stderr.String())
			}
			for _, value := range []string{"count", "7776", "minimum_length", "maximum_length"} {
				if !strings.Contains(output.String(), value) {
					t.Errorf("stats output %q omitted %q", output.String(), value)
				}
			}
			if format == "json" {
				var envelope struct {
					Data map[string]any `json:"data"`
				}
				if err := json.Unmarshal(output.Bytes(), &envelope); err != nil {
					t.Fatalf("stats JSON output is invalid: %v", err)
				}
				if envelope.Data["count"] != float64(7776) {
					t.Errorf("stats JSON count = %v", envelope.Data["count"])
				}
			}
		})
	}
}

func TestRemoteClientSessionEnvironment(t *testing.T) {
	for _, name := range []string{"SSH_CLIENT", "SSH_TTY", "SSH_CONNECTION", "MOSH"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("SSH_CLIENT", "")
			t.Setenv("SSH_TTY", "")
			t.Setenv("SSH_CONNECTION", "")
			t.Setenv("MOSH", "")
			if remoteClientSession() {
				t.Fatal("empty remote-session environment detected as remote")
			}
			t.Setenv(name, "present")
			if !remoteClientSession() {
				t.Fatalf("%s was not detected", name)
			}
		})
	}
}

func TestRunServerFlagPreservesValidSavedServer(t *testing.T) {
	root := t.TempDir()
	setClientTestDirs(t, root)
	t.Setenv("WORDLIST_OUTPUT_FORMAT", "plain")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"wordList","version":"1.2.3","cli_versions":{}}}`))
		case "/api/v1/passphrase/1.txt":
			_, _ = w.Write([]byte("safe-word\n"))
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
	}))
	defer server.Close()
	configFile := filepath.Join(root, "apimgr", "wordList", "cli.yml")
	if err := os.MkdirAll(filepath.Dir(configFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte("server:\n  primary: https://saved.example\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var output, stderr bytes.Buffer
	err := run([]string{"--server", server.URL, "passphrase", "--words=1"}, &output, &stderr)
	if err != nil {
		t.Fatalf("run() error = %v, want local passphrase command to work without server access", err)
	}
	contents, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "https://saved.example") || strings.Contains(string(contents), server.URL) {
		t.Fatalf("valid saved server was overwritten: %s", contents)
	}
}

func TestRunEnvironmentConnectionSettingsAreNotSaved(t *testing.T) {
	root := t.TempDir()
	setClientTestDirs(t, root)
	t.Setenv("WORDLIST_OUTPUT_FORMAT", "plain")
	t.Setenv("WORDLIST_TOKEN", "own_"+strings.Repeat("a", 32))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"wordList","version":"1.2.3","cli_versions":{}}}`))
		case "/api/v1/passphrase/1.txt":
			_, _ = w.Write([]byte("word\n"))
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
	}))
	defer server.Close()
	t.Setenv("WORDLIST_SERVER_PRIMARY", server.URL)
	configFile := filepath.Join(root, "apimgr", "wordList", "cli.yml")
	if err := os.MkdirAll(filepath.Dir(configFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte("server:\n  primary: https://saved.example\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var output, stderr bytes.Buffer
	if err := run([]string{"passphrase", "--words=1"}, &output, &stderr); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	contents, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "https://saved.example") || strings.Contains(string(contents), server.URL) || strings.Contains(string(contents), "own_") {
		t.Fatalf("environment connection settings changed saved configuration: %s", contents)
	}
}

func TestRunRejectsInvalidEnvironmentToken(t *testing.T) {
	setClientTestDirs(t, t.TempDir())
	t.Setenv("WORDLIST_TOKEN", "invalid-token")
	var output, stderr bytes.Buffer
	err := run([]string{"passphrase", "--words=1"}, &output, &stderr)
	if err == nil || exitCode(err) != 77 || !strings.Contains(err.Error(), "API token has an invalid format") {
		t.Fatalf("run() error = %v, want invalid token error with exit code 77", err)
	}
}

func TestRunInvalidServerFlagDoesNotOverwriteSavedServer(t *testing.T) {
	root := t.TempDir()
	setClientTestDirs(t, root)
	configFile := filepath.Join(root, "apimgr", "wordList", "cli.yml")
	if err := os.MkdirAll(filepath.Dir(configFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte("server:\n  primary: https://saved.example\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var output, stderr bytes.Buffer
	for _, args := range [][]string{{"--server", "ftp://invalid.example", "unknown"}, {"--server=", "unknown"}} {
		err := run(args, &output, &stderr)
		if err == nil || !strings.Contains(err.Error(), "server URL must") {
			t.Errorf("run(%v) error = %v, want server URL validation error", args, err)
		}
	}
	contents, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "https://saved.example") || strings.Contains(string(contents), "ftp://invalid.example") {
		t.Fatalf("invalid server flag changed saved configuration: %s", contents)
	}
}

func TestRunExplicitEmptyTokenDoesNotFallBackToSavedToken(t *testing.T) {
	root := t.TempDir()
	setClientTestDirs(t, root)
	configFile := filepath.Join(root, "apimgr", "wordList", "cli.yml")
	if err := os.MkdirAll(filepath.Dir(configFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte("server:\n  primary: https://saved.example\nauth:\n  token: own_12345678901234567890123456789012\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var output, stderr bytes.Buffer
	err := run([]string{"--token=", "count"}, &output, &stderr)
	if err == nil || !strings.Contains(err.Error(), "API token has an invalid format") {
		t.Fatalf("run() error = %v, want explicit empty token validation error", err)
	}
}

func TestValidateServerURL(t *testing.T) {
	for _, value := range []string{"https://example.test", "http://localhost:8080"} {
		if err := validateServerURL(value); err != nil {
			t.Errorf("validateServerURL(%q): %v", value, err)
		}
	}
	for _, value := range []string{"", "ftp://example.test", "https://user@example.test", "https://example.test/path", "https://example.test?token=secret"} {
		if err := validateServerURL(value); err == nil {
			t.Errorf("validateServerURL(%q) accepted an invalid URL", value)
		}
	}
}

func TestLoadConfigSecuresFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows permissions are governed by the inherited user ACL")
	}
	root := t.TempDir()
	setClientTestDirs(t, root)
	configFile := filepath.Join(root, "apimgr", "wordList", "cli.yml")
	if err := os.MkdirAll(filepath.Dir(configFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte("auth:\n  token: example-token\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("config mode = %#o, want 0600", got)
	}
}

func TestLoadConfigRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	configDir := filepath.Join(root, "apimgr", "wordList")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside.yml")
	if err := os.WriteFile(target, []byte("auth:\n  token: example-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "cli.yml")
	if err := os.Symlink(target, configFile); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := loadConfig(); err == nil {
		t.Fatal("loadConfig() accepted a symlink")
	}
}

func TestLoadConfigResolvesThemeModeAndRejectsInvalidValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("tui:\n  theme: light\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := loadConfigAt(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := clientThemeMode(settings); got != "auto" {
		t.Fatalf("GUI theme default = %q, want auto", got)
	}
	if got := clientTUIThemeMode(settings); got != "light" {
		t.Fatalf("TUI theme = %q, want light", got)
	}
	if err := os.WriteFile(path, []byte("theme:\n  mode: dark\ntui:\n  theme: light\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err = loadConfigAt(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := clientThemeMode(settings); got != "dark" {
		t.Fatalf("GUI theme = %q, want dark", got)
	}
	if got := clientTUIThemeMode(settings); got != "light" {
		t.Fatalf("explicit TUI theme = %q, want light", got)
	}
	if err := os.WriteFile(path, []byte("theme:\n  mode: neon\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfigAt(path); err == nil {
		t.Fatal("invalid theme mode was accepted")
	}
}

func TestEnsureClientDirectoriesAndLog(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	if err := ensureClientDirectories(); err != nil {
		t.Fatal(err)
	}
	if err := ensureClientLog(); err != nil {
		t.Fatal(err)
	}
	paths := []string{clientConfigDir(), clientDataRoot(), clientCacheDir(), clientLogDir()}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat directory %s: %v", path, err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
			t.Errorf("directory mode for %s = %#o, want 0700", path, info.Mode().Perm())
		}
	}
	logPath := filepath.Join(clientLogDir(), "cli.log")
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat CLI log: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Errorf("CLI log mode = %#o, want 0600", info.Mode().Perm())
	}
}

func setClientTestDirs(t *testing.T, root string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
}

func setClientTestOutputFormat(t *testing.T, format string) {
	t.Helper()
	previous := clientOutputFormat
	clientOutputFormat = format
	t.Cleanup(func() { clientOutputFormat = previous })
}

func TestRequestText(t *testing.T) {
	setClientTestOutputFormat(t, "plain")
	previousLanguage := clientLanguage
	clientLanguage = "fr"
	t.Cleanup(func() { clientLanguage = previousLanguage })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/count.txt" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Accept") != "text/plain" || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("request headers missing negotiation or auth")
		}
		if r.Header.Get("Accept-Language") != "fr" {
			t.Errorf("Accept-Language = %q, want fr", r.Header.Get("Accept-Language"))
		}
		_, _ = w.Write([]byte("7776\n"))
	}))
	defer server.Close()

	var output bytes.Buffer
	if err := requestText(&output, server.URL, "test-token", "/api/v1/count.txt"); err != nil {
		t.Fatal(err)
	}
	if got := output.String(); got != "7776\n" {
		t.Fatalf("response = %q", got)
	}
}

func TestRequestTextUsesConfiguredAPIVersionAndRetriesTransientErrors(t *testing.T) {
	setClientTestOutputFormat(t, "plain")
	previousVersion, previousRetries, previousDelay := apiVersion, requestRetries, requestRetryDelay
	apiVersion, requestRetries, requestRetryDelay = "v2", 1, time.Millisecond
	t.Cleanup(func() {
		apiVersion, requestRetries, requestRetryDelay = previousVersion, previousRetries, previousDelay
	})
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if r.URL.Path != "/api/v2/count.txt" {
			t.Errorf("request path = %q, want configured API version", r.URL.Path)
		}
		if attempts == 1 {
			http.Error(w, "temporary", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("7776\n"))
	}))
	defer server.Close()
	var output bytes.Buffer
	if err := requestText(&output, server.URL, "", "/api/v1/count.txt"); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || output.String() != "7776\n" {
		t.Fatalf("attempts=%d response=%q, want one retry and successful output", attempts, output.String())
	}
}

func TestLoadConfigUsesDocumentedRequestDefaults(t *testing.T) {
	setClientTestDirs(t, t.TempDir())
	settings, err := loadConfigAt(filepath.Join(clientConfigDir(), "missing.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if settings.Server.APIVersion != "v1" || time.Duration(settings.Server.Timeout) != 30*time.Second || settings.Server.Retry != 3 || time.Duration(settings.Server.RetryDelay) != time.Second {
		t.Fatalf("client request defaults = %#v", settings.Server)
	}
	if settings.Output.Format != "table" || settings.Output.Color != "auto" {
		t.Fatalf("client output defaults = %#v", settings.Output)
	}
	if language, ok, err := clientDefaultString(settings.Defaults, "lang"); err != nil || !ok || language != "auto" {
		t.Fatalf("client language default = %q, %v, %v; want auto", language, ok, err)
	}
}

func TestLoadConfigDoesNotCreateMissingExternalPath(t *testing.T) {
	root := t.TempDir()
	setClientTestDirs(t, filepath.Join(root, "home"))
	externalPath := filepath.Join(root, "external", "nested", "config.yml")
	if _, err := loadConfigAt(externalPath); err == nil {
		t.Fatal("loadConfigAt() accepted a missing external config")
	}
	if _, err := os.Lstat(filepath.Dir(externalPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("external parent directory stat error = %v, want not-exist", err)
	}
}

func TestSaveConfigRejectsExternalPath(t *testing.T) {
	setClientTestDirs(t, t.TempDir())
	path := filepath.Join(t.TempDir(), "external.yml")
	original := []byte("server:\n  primary: https://original.example\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveConfigAt(path, &clientConfig{}); err == nil {
		t.Fatal("saveConfigAt() accepted an external config path")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != string(original) {
		t.Fatalf("external config changed: %s", contents)
	}
}

func TestLoadConfigCreatesMissingManagedPath(t *testing.T) {
	setClientTestDirs(t, t.TempDir())
	path := filepath.Join(clientConfigDir(), "profiles", "new.yml")
	settings, err := loadConfigAt(path)
	if err != nil {
		t.Fatalf("loadConfigAt() error = %v", err)
	}
	if settings.Theme.Mode != "auto" {
		t.Fatalf("theme mode = %q, want auto", settings.Theme.Mode)
	}
	if settings.TUI.Theme != "dark" {
		t.Fatalf("TUI theme = %q, want dark", settings.TUI.Theme)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("managed config was not created: %v", err)
	}
}

func TestLoadConfigLeavesExternalPermissionsUnchanged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ACLs do not use Unix mode bits")
	}
	setClientTestDirs(t, t.TempDir())
	path := filepath.Join(t.TempDir(), "external.yml")
	if err := os.WriteFile(path, []byte("server:\n  primary: https://example.test\n"), 0400); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfigAt(path); err != nil {
		t.Fatalf("loadConfigAt() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0400 {
		t.Fatalf("external config mode = %#o, want unchanged 0400", got)
	}
}

func TestExternalConfigSymlinkRemainsReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows symlink creation requires platform-specific privileges")
	}
	root := t.TempDir()
	setClientTestDirs(t, root)
	if err := os.MkdirAll(clientConfigDir(), 0700); err != nil {
		t.Fatal(err)
	}
	externalPath := filepath.Join(t.TempDir(), "external.yml")
	original := []byte("server:\n  primary: https://example.test\n")
	if err := os.WriteFile(externalPath, original, 0400); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(t.TempDir(), "linked.yml")
	if err := os.Symlink(externalPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if managed, err := clientConfigPathIsManaged(linkPath); err != nil || managed {
		t.Fatalf("external symlink managed = %t, error = %v", managed, err)
	}
	if _, err := loadConfigAt(linkPath); err != nil {
		t.Fatalf("loadConfigAt() external symlink error = %v", err)
	}
	contents, err := os.ReadFile(externalPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(contents, original) {
		t.Fatalf("external symlink target changed: %q", contents)
	}
	info, err := os.Stat(externalPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0400 {
		t.Fatalf("external symlink target mode = %#o, want unchanged 0400", got)
	}
}

func TestLoadConfigRejectsWritableExternalConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ACLs do not use Unix mode bits")
	}
	setClientTestDirs(t, t.TempDir())
	path := filepath.Join(t.TempDir(), "external.yml")
	if err := os.WriteFile(path, []byte("server:\n  primary: https://example.test\n"), 0660); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfigAt(path); err == nil {
		t.Fatal("loadConfigAt() accepted an external config writable by group")
	}
}

func TestFormatClientTable(t *testing.T) {
	got, err := formatClientTable([]byte(`{"data":[{"word":"apple","length":5},{"word":"pear","length":4}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "WORD") || !strings.Contains(string(got), "apple") || !strings.Contains(string(got), "pear") {
		t.Fatalf("formatted table = %q", got)
	}
}

func TestResolveClientConfigPath(t *testing.T) {
	root := t.TempDir()
	setClientTestDirs(t, root)
	configDir := clientConfigDir()
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "staging.yaml"), []byte("server:\n  primary: https://staging.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveClientConfigPath("staging")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(configDir, "staging.yaml"); got != want {
		t.Fatalf("resolved config = %q, want %q", got, want)
	}
	got, err = resolveClientConfigPath(filepath.Join(root, "custom.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(root, "custom.yml"); got != want {
		t.Fatalf("absolute config = %q, want %q", got, want)
	}
}

func TestLoadConfigParsesServerDurations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	config := "server:\n  timeout: 45s\n  retry: 2\n  retry_delay: 250ms\n"
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := loadConfigAt(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := time.Duration(settings.Server.Timeout); got != 45*time.Second {
		t.Errorf("timeout = %s, want 45s", got)
	}
	if got := time.Duration(settings.Server.RetryDelay); got != 250*time.Millisecond {
		t.Errorf("retry_delay = %s, want 250ms", got)
	}
	if settings.Server.Retry != 2 {
		t.Errorf("retry = %d, want 2", settings.Server.Retry)
	}
}

func TestLoadConfigNormalizesInvalidConfiguredValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	config := "server:\n  api_version: ../v2\n  timeout: 0s\n  retry: -1\n  retry_delay: -1s\noutput:\n  format: ''\n  color: ''\nupdate:\n  check_interval: ''\n  channel: ''\ncache:\n  ttl: 0s\n"
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := loadConfigAt(path)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Server.APIVersion != "v1" || time.Duration(settings.Server.Timeout) != 30*time.Second || settings.Server.Retry != 3 || time.Duration(settings.Server.RetryDelay) != time.Second {
		t.Errorf("normalized server settings = %#v", settings.Server)
	}
	if settings.Output.Format != "table" || settings.Output.Color != "auto" || settings.Update.CheckInterval != "per_invocation" || time.Duration(settings.Cache.TTL) != 5*time.Minute {
		t.Errorf("normalized client settings = output=%#v update=%#v cache=%#v", settings.Output, settings.Update, settings.Cache)
	}
}

func TestLoadConfigRejectsInvalidDurationYAML(t *testing.T) {
	for _, test := range []struct {
		name   string
		config string
	}{
		{name: "invalid duration string", config: "server:\n  timeout: soon\n"},
		{name: "non-scalar duration", config: "server:\n  timeout:\n    value: 1s\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cli.yml")
			if err := os.WriteFile(path, []byte(test.config), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfigAt(path); err == nil {
				t.Fatal("loadConfigAt() accepted invalid duration YAML")
			}
		})
	}
}

func TestFormatClientTableHandlesEmptyAndMalformedData(t *testing.T) {
	got, err := formatClientTable([]byte(`{"data":[]}`))
	if err != nil || string(got) != "No results.\n" {
		t.Fatalf("empty table = (%q, %v), want No results", got, err)
	}
	for _, body := range [][]byte{
		[]byte(`not json`),
		[]byte(`{"ok":true}`),
		[]byte(`{"data":[{"word":"safe"},"inconsistent"]}`),
	} {
		if _, err := formatClientTable(body); err == nil {
			t.Errorf("formatClientTable(%q) succeeded, want malformed-data error", body)
		}
	}
}

func TestRequestTextFormatsJSONAndClassifiesServerErrors(t *testing.T) {
	previousRetries := requestRetries
	requestRetries = 0
	t.Cleanup(func() { requestRetries = previousRetries })
	setClientTestOutputFormat(t, "json")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/json" || r.URL.Path != "/api/v1/count" {
			t.Errorf("request = %s %s Accept=%q", r.Method, r.URL.Path, r.Header.Get("Accept"))
		}
		_, _ = w.Write([]byte(`{"data":{"count":2}}`))
	}))
	var output bytes.Buffer
	if err := requestText(&output, server.URL, "", "/api/v1/count.txt"); err != nil {
		server.Close()
		t.Fatal(err)
	}
	server.Close()
	if output.String() != "{\n  \"data\": {\n    \"count\": 2\n  }\n}\n" {
		t.Errorf("JSON output = %q, want indented JSON with trailing newline", output.String())
	}

	setClientTestOutputFormat(t, "plain")
	for _, test := range []struct {
		status int
		code   int
	}{
		{status: http.StatusBadRequest, code: 65},
		{status: http.StatusNotFound, code: 66},
		{status: http.StatusUnauthorized, code: 77},
	} {
		failureServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"message":"request rejected"}`, test.status)
		}))
		err := requestText(io.Discard, failureServer.URL, "", "/api/v1/count.txt")
		failureServer.Close()
		if err == nil || exitCode(err) != test.code || !strings.Contains(err.Error(), "request rejected") {
			t.Errorf("status %d error = %v, want code %d and API message", test.status, err, test.code)
		}
	}
}

func TestRunClientUpdateRequiresServerAndRejectsUnknownMode(t *testing.T) {
	if err := runClientUpdate("", "", "check", &clientConfig{}, nil); err == nil || exitCode(err) != 78 {
		t.Errorf("update without server = %v, want configuration error code 78", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"cli_versions":{}}}`))
	}))
	defer server.Close()
	err := runClientUpdate(server.URL, "", "unknown", &clientConfig{}, nil)
	if err == nil || exitCode(err) != 2 || !strings.Contains(err.Error(), "usage:") {
		t.Errorf("unsupported update mode error = %v, want usage error code 2", err)
	}
}

func TestFetchClientDiscoveryRequiresSuccessEnvelope(t *testing.T) {
	for _, body := range []string{`{"ok":false,"data":{"cli_versions":{}}}`, `{"data":{"cli_versions":{}}}`} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				_, _ = io.WriteString(writer, body)
			}))
			defer server.Close()
			if _, err := fetchClientDiscovery(server.URL, ""); err == nil || !strings.Contains(err.Error(), "unsuccessful response") {
				t.Fatalf("fetchClientDiscovery error = %v, want unsuccessful envelope error", err)
			}
		})
	}
}

func TestClientUpdateRequiresHTTPSAndCreatesAuditLog(t *testing.T) {
	if err := installClientUpdate("http://updates.example.test", "", "v1", "linux-amd64", struct {
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
	}{Version: "1.2.3", SHA256: strings.Repeat("a", 64)}); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("installClientUpdate accepted HTTP: %v", err)
	}
	root := t.TempDir()
	setClientTestDirs(t, root)
	writeClientAudit("cli.update_completed", "old=1.0.0 new=1.1.0 platform=linux-amd64")
	logPath := filepath.Join(clientLogDir(), "cli.log")
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read newly created client audit log: %v", err)
	}
	if !strings.Contains(string(data), "cli.update_completed old=1.0.0 new=1.1.0 platform=linux-amd64") {
		t.Fatalf("client audit log = %q", data)
	}
	if info, err := os.Stat(logPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("client audit log mode = %v, %v; want 0600", info, err)
	}
}

func TestClientUpdateReplaceErrorsReportPermissionOnlyWhenApplicable(t *testing.T) {
	permissionErr := clientUpdateReplaceError("/usr/local/bin/wordList-cli", os.ErrPermission)
	if !strings.Contains(permissionErr.Error(), "you do not have permission to update") || !errors.Is(permissionErr, os.ErrPermission) {
		t.Fatalf("permission replacement error = %v", permissionErr)
	}
	storageErr := errors.New("disk is full")
	otherErr := clientUpdateReplaceError("/usr/local/bin/wordList-cli", storageErr)
	if strings.Contains(otherErr.Error(), "you do not have permission") || !errors.Is(otherErr, storageErr) {
		t.Fatalf("non-permission replacement error = %v", otherErr)
	}
}

func TestClientUpdateRequestsConfiguredAPIVersion(t *testing.T) {
	requestedPath := ""
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestedPath = request.URL.Path
		http.NotFound(writer, request)
	}))
	defer server.Close()
	previousClient := updateHTTPClient
	updateHTTPClient = server.Client()
	t.Cleanup(func() { updateHTTPClient = previousClient })
	err := installClientUpdate(server.URL, "", "v2", "linux-amd64", struct {
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
	}{Version: "1.2.3", SHA256: strings.Repeat("a", 64)})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("installClientUpdate error = %v, want 404 from test server", err)
	}
	if requestedPath != "/api/v2/cli/binaries/wordList-cli-linux-amd64" {
		t.Fatalf("CLI binary request path = %q", requestedPath)
	}
}

func TestSetupConfirmationAndPersistence(t *testing.T) {
	for _, test := range []struct {
		name       string
		answer     string
		defaultYes bool
		language   string
		want       bool
		wantErr    bool
	}{{"english yes", " yes \n", false, "en", true, false}, {"french yes", "oui\n", false, "fr", true, false}, {"no", "n\n", true, "en", false, false}, {"default yes", "\n", true, "en", true, false}, {"default no at EOF", "", false, "en", false, false}, {"invalid", "maybe\n", false, "en", false, true}} {
		t.Run(test.name, func(t *testing.T) {
			got, err := readSetupYesNo(bufio.NewReader(strings.NewReader(test.answer)), test.defaultYes, test.language)
			if (err != nil) != test.wantErr || got != test.want {
				t.Fatalf("readSetupYesNo() = %t, %v; want %t, error=%t", got, err, test.want, test.wantErr)
			}
		})
	}
	if err := runSetupWizard("", &clientConfig{}, io.Discard, io.Discard); err == nil || exitCode(err) != 2 {
		t.Fatalf("non-interactive setup wizard error = %v, want usage code 2", err)
	}

	root := t.TempDir()
	setClientTestDirs(t, root)
	settings := &clientConfig{}
	path := filepath.Join(clientConfigDir(), "staging.yml")
	if err := persistSetup(path, settings, "https://api.example.test", "", true, true); err != nil {
		t.Fatalf("persist setup: %v", err)
	}
	staging, err := loadConfigAt(path)
	if err != nil || staging.Server.Primary != "https://api.example.test" {
		t.Fatalf("staging setup = %#v, %v", staging, err)
	}
	defaults, err := loadConfigAt(configPathDefault())
	if err != nil || defaults.Server.Primary != "https://api.example.test" {
		t.Fatalf("default setup = %#v, %v", defaults, err)
	}
}

func TestTestClientConnectionDiscoveryAndTokenPaths(t *testing.T) {
	status := http.StatusOK
	kind := "owner"
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/autodiscover":
			writer.WriteHeader(status)
			if status == http.StatusOK {
				_, _ = io.WriteString(writer, `{"ok":true,"data":{"name":"wordList","version":"1.2.3"}}`)
			}
		case "/api/v1/server/auth/check":
			writer.WriteHeader(status)
			if status == http.StatusOK {
				_, _ = io.WriteString(writer, `{"ok":true,"data":{"kind":"`+kind+`"}}`)
			}
		default:
			t.Errorf("unexpected setup request path %q", request.URL.Path)
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	if got, err := testClientConnection(server.URL, ""); err != nil || got.Name != "wordList" || got.Version != "1.2.3" || got.TokenKind != "" {
		t.Fatalf("discovery without token = %+v, %v", got, err)
	}
	if got, err := testClientConnection(server.URL, "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"); err != nil || got.TokenKind != "owner" {
		t.Fatalf("discovery and token check = %+v, %v", got, err)
	}
	status = http.StatusUnauthorized
	if _, err := testClientConnection(server.URL, "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"); err == nil || !strings.Contains(err.Error(), "discovery returned") {
		t.Fatalf("failed discovery error = %v", err)
	}
	status = http.StatusOK
	tokenServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api/autodiscover" {
			_, _ = io.WriteString(writer, `{"ok":true,"data":{"name":"wordList","version":"1.2.3"}}`)
			return
		}
		writer.WriteHeader(http.StatusForbidden)
	}))
	defer tokenServer.Close()
	if _, err := testClientConnection(tokenServer.URL, "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"); err == nil || err.Error() != "token check returned 403 Forbidden" {
		t.Fatalf("indeterminate token check error = %v", err)
	}
	invalidKindServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/autodiscover":
			_, _ = io.WriteString(writer, `{"ok":true,"data":{"name":"wordList","version":"1.2.3"}}`)
		case "/api/v1/server/auth/check":
			_, _ = io.WriteString(writer, `{"ok":true,"data":{"kind":"unknown"}}`)
		}
	}))
	defer invalidKindServer.Close()
	if _, err := testClientConnection(invalidKindServer.URL, "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"); err == nil || !strings.Contains(err.Error(), "invalid response") {
		t.Fatalf("invalid token-check response error = %v", err)
	}
}

func TestMayPersistSuppliedTokenOnlyAfterConfirmedAuthorization(t *testing.T) {
	const supplied = "own_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	const existing = "own_abcdefghijklmnopqrstuvwxyzABCDEF"
	for _, test := range []struct {
		name           string
		statuses       map[string]int
		wantPersist    bool
		wantAuthChecks int
	}{
		{name: "confirmed new token", statuses: map[string]int{supplied: http.StatusOK}, wantPersist: true, wantAuthChecks: 1},
		{name: "rejected new token", statuses: map[string]int{supplied: http.StatusUnauthorized}, wantAuthChecks: 1},
		{name: "indeterminate new token", statuses: map[string]int{supplied: http.StatusServiceUnavailable}, wantAuthChecks: 1},
		{name: "confirmed existing token is retained", statuses: map[string]int{existing: http.StatusOK}, wantAuthChecks: 1},
		{name: "rejected existing token allows confirmed replacement", statuses: map[string]int{existing: http.StatusUnauthorized, supplied: http.StatusOK}, wantPersist: true, wantAuthChecks: 2},
		{name: "indeterminate existing token blocks replacement", statuses: map[string]int{existing: http.StatusServiceUnavailable, supplied: http.StatusOK}, wantAuthChecks: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			checks := 0
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				checks++
				if request.URL.Path != "/api/v1/server/auth/check" {
					t.Errorf("request path = %q", request.URL.Path)
				}
				token := strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")
				status, ok := test.statuses[token]
				if !ok {
					t.Errorf("unexpected token check")
					http.Error(writer, "unexpected token", http.StatusInternalServerError)
					return
				}
				writer.WriteHeader(status)
				if status == http.StatusOK {
					_, _ = io.WriteString(writer, `{"ok":true,"data":{"kind":"owner"}}`)
				}
			}))
			defer server.Close()

			current := ""
			if _, hasExisting := test.statuses[existing]; hasExisting {
				current = existing
			}
			if got := mayPersistSuppliedToken(server.URL, current, supplied); got != test.wantPersist {
				t.Fatalf("mayPersistSuppliedToken() = %t, want %t", got, test.wantPersist)
			}
			if checks != test.wantAuthChecks {
				t.Fatalf("authorization checks = %d, want %d", checks, test.wantAuthChecks)
			}
		})
	}
}

func TestRunUsesSelectedConfigAndAuthToken(t *testing.T) {
	root := t.TempDir()
	setClientTestDirs(t, root)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"wordList","version":"1.2.3","cli_versions":{}}}`))
			return
		}
		if r.URL.Path != "/api/v1/words.txt" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer own_"+strings.Repeat("a", 32) {
			t.Errorf("Authorization = %q, want configured token", got)
		}
		_, _ = w.Write([]byte("word\n"))
	}))
	defer server.Close()
	configDir := clientConfigDir()
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "profile.yml")
	config := "server:\n  primary: " + server.URL + "\nauth:\n  token: own_" + strings.Repeat("a", 32) + "\noutput:\n  format: plain\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	var output, stderr bytes.Buffer
	if err := run([]string{"--config", "profile", "words"}, &output, &stderr); err != nil {
		t.Fatal(err)
	}
	if got := output.String(); got != "word\n" {
		t.Fatalf("output = %q, want word list", got)
	}
}

func TestRunWordListReadCommands(t *testing.T) {
	t.Setenv("WORDLIST_OUTPUT_FORMAT", "plain")
	for _, test := range []struct {
		name string
		args []string
		path string
	}{
		{"count", []string{"count"}, "/api/v1/count.txt"},
		{"letter", []string{"letter", "a"}, "/api/v1/letters/a.txt"},
		{"length", []string{"length", "5"}, "/api/v1/lengths/5.txt"},
		{"list alias", []string{"list"}, "/api/v1/words.txt"},
	} {
		t.Run(test.name, func(t *testing.T) {
			setClientTestDirs(t, t.TempDir())
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/autodiscover" {
					_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"wordList","version":"1.2.3","cli_versions":{}}}`))
					return
				}
				if r.URL.Path != test.path {
					t.Errorf("request path = %q, want %q", r.URL.Path, test.path)
				}
				_, _ = w.Write([]byte("ok\n"))
			}))
			defer server.Close()
			args := append([]string{"--server", server.URL}, test.args...)
			var output, stderr bytes.Buffer
			if err := run(args, &output, &stderr); err != nil {
				t.Fatalf("run(%v): %v", args, err)
			}
			if output.String() != "ok\n" {
				t.Fatalf("output = %q", output.String())
			}
		})
	}
}

func TestRunSearchEncodesSmartArgumentsAndOptions(t *testing.T) {
	setClientTestOutputFormat(t, "plain")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.EscapedPath() != "/api/v1/search/green%20tea.txt" {
			t.Errorf("escaped path = %q", request.URL.EscapedPath())
		}
		if request.URL.Query().Get("limit") != "12" || request.URL.Query().Get("mode") != "contains" {
			t.Errorf("query = %q", request.URL.RawQuery)
		}
		_, _ = writer.Write([]byte("green\ntea\n"))
	}))
	defer server.Close()

	var output bytes.Buffer
	if err := runSearch([]string{"green", "tea", "--limit", "12", "--mode=contains"}, &output, server.URL, ""); err != nil {
		t.Fatal(err)
	}
	if output.String() != "green\ntea\n" {
		t.Fatalf("output = %q", output.String())
	}
}

func TestRunSearchValidatesQueryAndOptions(t *testing.T) {
	for _, test := range []struct {
		args []string
		want string
		code int
	}{
		{args: []string{"--limit"}, want: "flag needs an argument", code: 2},
		{args: []string{"--limit", "0", "word"}, want: "limit must be", code: 65},
		{args: []string{"--mode", "fuzzy", "word"}, want: "mode must be", code: 65},
		{args: []string{"  "}, want: "usage:", code: 2},
	} {
		err := runSearch(test.args, io.Discard, "https://example.test", "")
		if err == nil || !strings.Contains(err.Error(), test.want) || exitCode(err) != test.code {
			t.Errorf("runSearch(%v) = %v, want code %d and %q", test.args, err, test.code, test.want)
		}
	}
}

func TestRunAcceptsSearchOptionsBeforeBareSearchTerms(t *testing.T) {
	root := t.TempDir()
	setClientTestDirs(t, root)
	t.Setenv("WORDLIST_OUTPUT_FORMAT", "plain")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api/autodiscover" {
			_, _ = writer.Write([]byte(`{"ok":true,"data":{"name":"wordList","version":"1.2.3","cli_versions":{}}}`))
			return
		}
		if request.URL.EscapedPath() != "/api/v1/search/green%20tea.txt" {
			t.Errorf("escaped path = %q", request.URL.EscapedPath())
		}
		if request.URL.Query().Get("limit") != "12" || request.URL.Query().Get("mode") != "contains" {
			t.Errorf("query = %q", request.URL.RawQuery)
		}
		_, _ = writer.Write([]byte("green\ntea\n"))
	}))
	defer server.Close()

	var output, stderr bytes.Buffer
	if err := run([]string{"--server", server.URL, "--limit", "12", "--mode=contains", "green", "tea"}, &output, &stderr); err != nil {
		t.Fatal(err)
	}
	if output.String() != "green\ntea\n" {
		t.Fatalf("output = %q", output.String())
	}
}

func TestRunPassphraseLocally(t *testing.T) {
	var output bytes.Buffer
	if err := runPassphrase([]string{"--words=3", "--separator=|", "--capitalize=false"}, &output, "", ""); err != nil {
		t.Fatal(err)
	}
	words := strings.Split(strings.TrimSpace(output.String()), "|")
	if len(words) != 3 {
		t.Fatalf("passphrase word count = %d, want 3", len(words))
	}
}

func TestRunPassphraseAcceptsSharedBooleanValues(t *testing.T) {
	for _, value := range []string{"yes", "on", "enable", "enabled", "1", "no", "off", "disable", "disabled", "0"} {
		t.Run(value, func(t *testing.T) {
			var output bytes.Buffer
			if err := runPassphrase([]string{"--words=1", "--capitalize=" + value}, &output, "", ""); err != nil {
				t.Fatalf("runPassphrase with %q: %v", value, err)
			}
			if strings.TrimSpace(output.String()) == "" {
				t.Fatal("passphrase output is empty")
			}
		})
	}
}

func TestRunPassphraseValidatesSeparatorByCharacters(t *testing.T) {
	var output bytes.Buffer
	if err := runPassphrase([]string{"--words=1", "--separator=éééééééé"}, &output, "", ""); err != nil {
		t.Fatalf("eight Unicode separator characters rejected: %v", err)
	}
	if err := runPassphrase([]string{"--words=1", "--separator=ééééééééé"}, &output, "", ""); err == nil || exitCode(err) != 2 {
		t.Fatalf("nine Unicode separator characters error = %v, want usage error", err)
	}
}

func TestRunShellIntegration(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "fish completions", args: []string{"--shell", "completions", "fish"}, want: "complete -c 'wordList-cli'"},
		{name: "zsh init", args: []string{"--shell", "init", "zsh"}, want: "source <('wordList-cli' --shell completions zsh)"},
		{name: "shell help flag", args: []string{"--shell", "--help"}, want: "Shell integration"},
		{name: "shell help command", args: []string{"--shell", "help"}, want: "completions [SHELL]"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			handled, err := runShellCommand(test.args, &output, "wordList-cli")
			if err != nil {
				t.Fatal(err)
			}
			if !handled {
				t.Fatal("runShellCommand() did not handle shell command")
			}
			if !strings.Contains(output.String(), test.want) {
				t.Fatalf("shell output %q does not contain %q", output.String(), test.want)
			}
		})
	}
}

func TestRunShellIntegrationRejectsUnsupportedShell(t *testing.T) {
	var output bytes.Buffer
	handled, err := runShellCommand([]string{"--shell", "completions", "unknown"}, &output, "wordList-cli")
	if !handled || err == nil || !strings.Contains(err.Error(), "unsupported shell") {
		t.Fatalf("runShellCommand() = (%t, %v), want handled unsupported-shell error", handled, err)
	}
}

func TestRunShellCompletionPOSIXUsageError(t *testing.T) {
	for _, shellName := range []string{"sh", "dash", "ksh"} {
		_, err := runShellCommand([]string{"--shell", "completions", shellName}, io.Discard, "wordList-cli")
		if err == nil || exitCode(err) != 2 || !strings.Contains(err.Error(), "no programmable completion") {
			t.Errorf("completions %s error = %v, want usage error code 2", shellName, err)
		}
		var output bytes.Buffer
		handled, err := runShellCommand([]string{"--shell", "init", shellName}, &output, "wordList-cli")
		if !handled || err != nil || !strings.HasPrefix(output.String(), "# ") {
			t.Errorf("init %s = (%t, %q, %v), want harmless comment", shellName, handled, output.String(), err)
		}
	}
}

func TestRunShellHelpIsHandledBeforeGeneralHelp(t *testing.T) {
	setClientTestDirs(t, t.TempDir())
	for _, args := range [][]string{{"--shell", "--help"}, {"--shell", "help"}} {
		var output, stderr bytes.Buffer
		if err := run(args, &output, &stderr); err != nil {
			t.Fatalf("run(%v): %v", args, err)
		}
		if !strings.Contains(output.String(), "Shell integration") || strings.Contains(output.String(), "Usage:") {
			t.Fatalf("run(%v) output did not contain shell-specific help: %q", args, output.String())
		}
	}
}

func TestClientHelpAndVersionAreFlagsNotSubcommands(t *testing.T) {
	root := t.TempDir()
	setClientTestDirs(t, root)
	name := filepath.Base(os.Args[0])
	var output, stderr bytes.Buffer
	if err := run([]string{"--help"}, &output, &stderr); err != nil {
		t.Fatalf("run(--help): %v", err)
	}
	wantIdentity := name + " " + Version + " — WordList command-line client"
	if !strings.HasPrefix(output.String(), wantIdentity) {
		t.Fatalf("help starts with %q, want %q", output.String(), wantIdentity)
	}
	if strings.Contains(strings.SplitN(output.String(), "\n", 2)[0], " v") {
		t.Fatal("help identity contains a literal v version prefix")
	}
	if !strings.Contains(output.String(), "Use CLI commands with --output plain for screen-reader text") || !strings.Contains(output.String(), "the TUI redraws the full screen") {
		t.Fatalf("help does not explain screen-reader access: %s", output.String())
	}
	for _, command := range []string{"help", "version"} {
		output.Reset()
		if err := run([]string{command}, &output, &stderr); err == nil || !strings.Contains(err.Error(), "setup") {
			t.Errorf("run(%q) error = %v, want bare search to require a server", command, err)
		}
	}
}

func TestClientVersionShowsReachableServerAndMajorCompatibility(t *testing.T) {
	setClientTestDirs(t, t.TempDir())
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/autodiscover" {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"ok":true,"data":{"version":"2.0.0"}}`)
	}))
	defer server.Close()
	var output, stderr bytes.Buffer
	if err := run([]string{"--version", "--server", server.URL}, &output, &stderr); err != nil {
		t.Fatalf("run(--version): %v", err)
	}
	if !strings.Contains(output.String(), "Server: "+server.URL) || !strings.Contains(output.String(), "Server Version: 2.0.0 (incompatible: major version differs)") {
		t.Fatalf("version output omitted server compatibility: %q", output.String())
	}
}

func TestCommandArgumentValidation(t *testing.T) {
	root := t.TempDir()
	setClientTestDirs(t, root)
	var output, stderr bytes.Buffer
	for _, test := range []struct {
		args []string
		want string
	}{
		{args: []string{"--token", "secret"}, want: "API token has an invalid format"},
		{args: []string{"passphrase", "--words=0"}, want: "words must be 1-20"},
		{args: []string{"passphrase", "--separator=123456789"}, want: "separator at most 8"},
		{args: []string{"random"}, want: "setup"},
		{args: []string{"words"}, want: "setup"},
		{args: []string{"search"}, want: "setup"},
		{args: []string{"dice"}, want: "setup"},
		{args: []string{"unknown"}, want: "setup"},
	} {
		output.Reset()
		err := run(test.args, &output, &stderr)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("run(%v) error = %v, want %q", test.args, err, test.want)
		}
	}
	if err := runRemoteCount([]string{"--count=101"}, &output, "https://example.test", "", "random"); err == nil || !strings.Contains(err.Error(), "count must be between") {
		t.Errorf("runRemoteCount invalid count error = %v", err)
	}
}

func TestClientExitCodeClassification(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{name: "usage", err: withExitCode(2, errors.New("bad arguments")), want: 2},
		{name: "invalid input", err: withExitCode(65, errors.New("invalid input")), want: 65},
		{name: "not found", err: withExitCode(66, errors.New("missing")), want: 66},
		{name: "connection", err: withExitCode(69, errors.New("unreachable")), want: 69},
		{name: "authentication", err: withExitCode(77, errors.New("unauthorized")), want: 77},
		{name: "configuration", err: withExitCode(78, errors.New("bad config")), want: 78},
		{name: "general", err: errors.New("unexpected"), want: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := exitCode(test.err); got != test.want {
				t.Fatalf("exitCode(%v) = %d, want %d", test.err, got, test.want)
			}
		})
	}
}

func TestReadClientToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("  own_01234567890123456789012345678901\n"), 0644); err != nil {
		t.Fatal(err)
	}
	token, err := readClientToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if token != "own_01234567890123456789012345678901" {
		t.Fatalf("readClientToken() = %q, want trimmed token", token)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0600 {
			t.Errorf("token file mode = %#o, want 0600", got)
		}
	}
}

func TestReadClientTokenRejectsInvalidFiles(t *testing.T) {
	root := t.TempDir()
	for _, test := range []struct {
		name string
		data []byte
	}{
		{name: "empty"},
		{name: "multiple lines", data: []byte("first\nsecond\n")},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(path, test.data, 0600); err != nil {
				t.Fatal(err)
			}
			if token, err := readClientToken(path); err == nil || token != "" {
				t.Fatalf("readClientToken() = (%q, %v), want empty token and error", token, err)
			}
		})
	}

	directory := filepath.Join(root, "directory")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := readClientToken(directory); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("readClientToken(directory) error = %v, want regular-file error", err)
	}
	if _, err := readClientToken(filepath.Join(root, "missing")); err == nil {
		t.Error("readClientToken(missing) succeeded, want filesystem error")
	}

	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("token"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := readClientToken(link); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("readClientToken(symlink) error = %v, want regular-file error", err)
	}
}

func TestConfigureRequestsAppliesDefaultsAndValidatesAPIVersion(t *testing.T) {
	previousVersion, previousTimeout, previousRetries, previousDelay := apiVersion, requestTimeout, requestRetries, requestRetryDelay
	previousHTTPTimeout := updateHTTPClient.Timeout
	t.Cleanup(func() {
		apiVersion, requestTimeout, requestRetries, requestRetryDelay = previousVersion, previousTimeout, previousRetries, previousDelay
		updateHTTPClient.Timeout = previousHTTPTimeout
	})

	settings := &clientConfig{}
	settings.Server.APIVersion = " /v2/ "
	settings.Server.Timeout = clientDuration(-time.Second)
	settings.Server.Retry = -1
	settings.Server.RetryDelay = 0
	configureRequests(settings)
	if apiVersion != "v2" || requestTimeout != 30*time.Second || updateHTTPClient.Timeout != 30*time.Second || requestRetries != 3 || requestRetryDelay != time.Second {
		t.Fatalf("configured defaults = (%q, request=%s, update=%s, retries=%d, delay=%s)", apiVersion, requestTimeout, updateHTTPClient.Timeout, requestRetries, requestRetryDelay)
	}

	settings.Server.APIVersion = "v3"
	settings.Server.Timeout = clientDuration(2 * time.Second)
	settings.Server.Retry = 0
	settings.Server.RetryDelay = clientDuration(250 * time.Millisecond)
	configureRequests(settings)
	if apiVersion != "v3" || requestTimeout != 2*time.Second || updateHTTPClient.Timeout != 2*time.Second || requestRetries != 0 || requestRetryDelay != 250*time.Millisecond {
		t.Fatalf("configured values = (%q, request=%s, update=%s, retries=%d, delay=%s)", apiVersion, requestTimeout, updateHTTPClient.Timeout, requestRetries, requestRetryDelay)
	}

	settings.Server.APIVersion = "../v4"
	configureRequests(settings)
	if apiVersion != "v1" {
		t.Errorf("unsafe API version selected %q, want v1", apiVersion)
	}
}

func TestClientLanguagePriority(t *testing.T) {
	t.Setenv("WORDLIST_LANG", "it_IT.UTF-8")
	t.Setenv("LC_ALL", "fr_CA.UTF-8")
	t.Setenv("LANG", "de_DE.UTF-8")
	if got := languageFromEnvironment(); got != "fr" {
		t.Fatalf("languageFromEnvironment() = %q, want LC_ALL language fr", got)
	}
	if got := resolveClientLanguage("es", "de"); got != "es" {
		t.Fatalf("explicit language = %q, want es", got)
	}
	if got := resolveClientLanguage("", "de"); got != "de" {
		t.Fatalf("configured language = %q, want de", got)
	}
	if got := resolveClientLanguage("", "auto"); got != "fr" {
		t.Fatalf("automatic language = %q, want LC_ALL language fr", got)
	}
	if got := resolveClientLanguage("", "es"); got != "es" {
		t.Fatalf("defaults.lang language = %q, want es", got)
	}
	t.Setenv("LC_ALL", "unsupported.UTF-8")
	if got := languageFromEnvironment(); got != "en" {
		t.Fatalf("unsupported system language = %q, want en", got)
	}
}

func TestShouldRetryStatus(t *testing.T) {
	for _, test := range []struct {
		status int
		want   bool
	}{
		{status: http.StatusOK, want: false},
		{status: http.StatusBadRequest, want: false},
		{status: http.StatusRequestTimeout, want: true},
		{status: http.StatusTooManyRequests, want: true},
		{status: http.StatusInternalServerError, want: true},
		{status: 599, want: true},
	} {
		if got := shouldRetryStatus(test.status); got != test.want {
			t.Errorf("shouldRetryStatus(%d) = %t, want %t", test.status, got, test.want)
		}
	}
}

func TestClientLogRejectsSymlinkWithoutChangingTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix symlink log security is covered on Unix")
	}
	previousFile, previousLevel, previousRotate := clientLoggingFile, clientLogLevel, clientLogRotate
	t.Cleanup(func() {
		clientLoggingFile, clientLogLevel, clientLogRotate = previousFile, previousLevel, previousRotate
	})
	root := t.TempDir()
	target := filepath.Join(root, "target")
	link := filepath.Join(root, "cli.log")
	if err := os.WriteFile(target, []byte("preserve this file\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	clientLoggingFile, clientLogLevel, clientLogRotate = link, "debug", "never"
	if err := ensureClientLog(); err == nil {
		t.Fatal("ensureClientLog accepted a symlink")
	}
	appendClientLogLine("must not reach the symlink target")
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "preserve this file\n" {
		t.Fatalf("symlink target contents = %q", contents)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("symlink target mode = %#o, want 0644", info.Mode().Perm())
	}
}

func TestClientLogLevelAndRotation(t *testing.T) {
	previousLevel, previousRotate, previousKeep, previousFile := clientLogLevel, clientLogRotate, clientLogKeep, clientLoggingFile
	root := t.TempDir()
	clientLoggingFile = filepath.Join(root, "cli.log")
	clientLogLevel, clientLogRotate, clientLogKeep = "warn", "daily,50MB", "1"
	t.Cleanup(func() {
		clientLogLevel, clientLogRotate, clientLogKeep, clientLoggingFile = previousLevel, previousRotate, previousKeep, previousFile
	})
	if clientLogAllows("info") || !clientLogAllows("warn") || !clientLogAllows("error") {
		t.Fatal("configured warn log level did not filter lower-severity entries")
	}
	path := clientLogPath()
	writeClientLog("error", "client logging uses slog")
	clientLog, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(clientLog), "level=ERROR") || !strings.Contains(string(clientLog), "msg=\"client logging uses slog\"") {
		t.Fatalf("client slog log = %q, error = %v", clientLog, err)
	}
	if err := os.WriteFile(path, []byte("older log\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := rotateClientLog(path, 12, time.Now()); err != nil {
		t.Fatal(err)
	}
	archives, err := filepath.Glob(path + ".*")
	if err != nil || len(archives) != 1 {
		t.Fatalf("rotated archives = %v, error = %v; want one retained archive", archives, err)
	}
}
