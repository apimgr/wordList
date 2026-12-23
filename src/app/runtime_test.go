package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/privilege"
	"github.com/apimgr/wordList/src/scheduler"
	"github.com/apimgr/wordList/src/server"
	"github.com/apimgr/wordList/src/words"
)

func TestRunServesRequestAndStopsOnContextCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ready")
	})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	result := make(chan error, 1)
	shutdownStarted := make(chan struct{})
	go func() {
		_, runErr := runWithShutdown(ctx, srv, []net.Listener{listener}, ready, nil, func() { close(shutdownStarted) })
		result <- runErr
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not signal readiness")
	}
	response, err := http.Get("http://" + listener.Addr().String())
	if err != nil {
		t.Fatalf("request to running server: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil {
		t.Fatalf("read response: %v", readErr)
	}
	if response.StatusCode != http.StatusOK || string(body) != "ready" {
		t.Fatalf("unexpected response: status=%d body=%q", response.StatusCode, body)
	}
	cancel()
	select {
	case <-shutdownStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown callback was not called")
	}
	select {
	case runErr := <-result:
		if runErr != nil {
			t.Fatalf("run returned error after cancellation: %v", runErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not stop after context cancellation")
	}
}

func TestReconfigureEmailStopsWhenParentContextIsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	manager := email.NewManager(email.Config{})
	started := time.Now()
	err := reconfigureEmail(ctx, manager, email.Config{Host: "127.0.0.1", Port: 25})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("reconfigureEmail() error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("canceled reconfiguration took %s", elapsed)
	}
}

func TestRunStatusCommand(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	paths.InitAll(paths.Overrides{
		Config: configDir,
		Data:   filepath.Join(root, "data"),
		Cache:  filepath.Join(root, "cache"),
		Log:    filepath.Join(root, "logs"),
		Backup: filepath.Join(root, "backups"),
		PID:    filepath.Join(root, "run", "wordList.pid"),
	})
	if _, err := config.LoadFirstRun(); err != nil {
		t.Fatalf("initialize test config: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("health request path = %q", request.URL.Path)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"uptime":"1 minute","features":{"tor":{"enabled":false,"running":false},"i2p":{"state":"disabled","provider":"none"}}}`)
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	t.Setenv("PORT", strconv.Itoa(server.Listener.Addr().(*net.TCPAddr).Port))
	cfg := config.ServerConfig{}
	cfg.CLI.Runtime.Status = true
	cfg.CLI.Runtime.Color = "auto"
	cfg.CLI.Runtime.ConfigDir = configDir
	cfg.CLI.Runtime.DataDir = filepath.Join(root, "data")
	cfg.CLI.Runtime.CacheDir = filepath.Join(root, "cache")
	cfg.CLI.Runtime.LogDir = filepath.Join(root, "logs")
	cfg.CLI.Runtime.BackupDir = filepath.Join(root, "backups")
	cfg.CLI.Runtime.PIDFile = filepath.Join(root, "run", "wordList.pid")
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("Run status command: %v", err)
	}
}

func TestRunShellCommands(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		t.Run(shell, func(t *testing.T) {
			cfg := config.ServerConfig{}
			cfg.CLI.Runtime.Color = "auto"
			cfg.CLI.Runtime.Shell = "completions"
			cfg.CLI.Runtime.Args = []string{shell}
			output := captureStdout(t, func() {
				if err := Run(context.Background(), cfg); err != nil {
					t.Fatalf("Run shell completions: %v", err)
				}
			})
			if output == "" {
				t.Fatal("Run shell completions returned no output")
			}
		})
	}
}

func TestRunRequiresServerAndListener(t *testing.T) {
	if _, err := run(context.Background(), nil, nil, nil, nil); err == nil {
		t.Fatal("expected nil server error")
	}
	if _, err := run(context.Background(), &http.Server{}, nil, nil, nil); err == nil {
		t.Fatal("expected no listener error")
	}
	if _, err := run(context.Background(), &http.Server{}, []net.Listener{nil}, nil, nil); err == nil {
		t.Fatal("expected nil listener error")
	}
}

func TestRunReturnsListenerErrorsAndSignalsRestartRequests(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, runErr := run(context.Background(), &http.Server{}, []net.Listener{listener}, ready, nil)
		result <- runErr
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not signal readiness")
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case runErr := <-result:
		if runErr == nil {
			t.Fatal("listener failure was not returned")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not report listener failure")
	}

	restartListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	restart := make(chan struct{}, 1)
	restart <- struct{}{}
	restartRequested, runErr := run(context.Background(), &http.Server{}, []net.Listener{restartListener}, nil, restart)
	if runErr != nil || !restartRequested {
		t.Fatalf("restart run = %t, %v", restartRequested, runErr)
	}
}

func TestMaintenanceCommandRejectsMalformedInputs(t *testing.T) {
	tests := []struct {
		name    string
		command string
		args    []string
	}{{
		name: "unknown command", command: "unknown",
	}, {
		name: "restore without file", command: "restore",
	}, {
		name: "email without test action", command: "email",
	}, {
		name: "backup test with too many files", command: "backup", args: []string{"test", "one", "two"},
	}, {
		name: "PGP without action", command: "pgp",
	}, {
		name: "Tor without action", command: "tor",
	}, {
		name: "security report without action", command: "security",
	}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := handleMaintenanceCommand(test.command, test.args); err == nil {
				t.Fatal("malformed maintenance command succeeded")
			}
		})
	}
	if err := handleServiceCommand("unknown"); err == nil {
		t.Fatal("unknown service command succeeded")
	}
	if err := handleUpdateCommand("unknown", nil); err == nil {
		t.Fatal("unknown update command succeeded")
	}
	if err := handleMaintenanceMode("invalid"); err == nil {
		t.Fatal("invalid maintenance mode succeeded")
	}
	if err := handleMaintenanceCommand("unknown", nil, config.RuntimeCLIConfig{Lang: "es"}); err == nil || !strings.Contains(err.Error(), "comando de mantenimiento desconocido") {
		t.Fatalf("Spanish unknown maintenance command = %v", err)
	}
	if err := handleMaintenanceCommand("restore", nil, config.RuntimeCLIConfig{Lang: "es"}); err == nil || !strings.Contains(err.Error(), "uso:") {
		t.Fatalf("Spanish restore usage = %v", err)
	}
	if err := handleMaintenanceCommand("email", []string{"unknown"}, config.RuntimeCLIConfig{Lang: "es"}); err == nil || !strings.Contains(err.Error(), "uso:") {
		t.Fatalf("Spanish email usage = %v", err)
	}
	if err := handleMaintenanceCommand("pgp", nil, config.RuntimeCLIConfig{Lang: "es"}); err == nil || !strings.Contains(err.Error(), "uso:") {
		t.Fatalf("Spanish PGP usage = %v", err)
	}
	if err := handleSchedulerMaintenance([]string{"run"}, "es"); err == nil || !strings.Contains(err.Error(), "Uso:") || !strings.Contains(err.Error(), "scheduler run") {
		t.Fatalf("Spanish scheduler run usage = %v", err)
	}
	if err := handleTorVanity(&config.ServerConfig{}, []string{"start", "--workers", "invalid", "--prefix", "word"}, true); err == nil {
		t.Fatal("invalid Tor vanity worker count succeeded")
	}
}

func TestDatabaseStartupHelpersRejectUnsupportedConfiguration(t *testing.T) {
	if _, err := openConfiguredDatabase(nil, "/tmp/server.db", 1); err == nil {
		t.Fatal("nil database configuration succeeded")
	}
	for _, settings := range []config.DatabaseConfig{{Driver: "sqlite", URL: "postgres://example.test/db"}, {Driver: "sqlite", URL: "file://remote/path.db"}, {Driver: "sqlite", URL: "file:///path.db?mode=ro"}, {Driver: "sqlite", URL: "relative.db?mode=ro"}} {
		if _, err := configuredSQLiteDatabasePath(settings, "/tmp/server.db"); err == nil {
			t.Errorf("configuredSQLiteDatabasePath(%+v) succeeded", settings)
		}
	}
	if _, err := openConfiguredDatabase(&config.ServerConfig{Server: config.ServerSectionConfig{Database: config.DatabaseConfig{Driver: "unknown"}}}, "/tmp/server.db", 1); err == nil {
		t.Fatal("unsupported database driver succeeded")
	}
	if _, err := openConfiguredDatabase(&config.ServerConfig{Server: config.ServerSectionConfig{Database: config.DatabaseConfig{Driver: "libsql"}}}, "/tmp/server.db", 1); err == nil {
		t.Fatal("libsql without a URL succeeded")
	}
	if got, err := configuredSQLiteDatabasePath(config.DatabaseConfig{Driver: "sqlite", URL: "file:///tmp/custom.db"}, "/tmp/server.db"); err != nil || got != "/tmp/custom.db" {
		t.Fatalf("file URL path = %q, %v", got, err)
	}
	if got, err := configuredSQLiteDatabasePath(config.DatabaseConfig{Driver: "sqlite", URL: "custom.db"}, "/tmp/data/server.db"); err != nil || got != "/tmp/data/custom.db" {
		t.Fatalf("relative SQLite path = %q, %v", got, err)
	}
	if got, err := configuredSQLiteDatabasePath(config.DatabaseConfig{}, "relative/server.db"); err != nil || !filepath.IsAbs(got) {
		t.Fatalf("default SQLite path = %q, %v; want an absolute path", got, err)
	}
}

func TestUsesRemoteDatabaseMirror(t *testing.T) {
	tests := []struct {
		name   string
		driver string
		want   bool
	}{
		{name: "sqlite", driver: "sqlite"},
		{name: "libsql", driver: "libsql", want: true},
		{name: "postgresql", driver: "postgresql", want: true},
		{name: "mysql", driver: "mysql", want: true},
		{name: "mssql", driver: "mssql", want: true},
		{name: "unsupported", driver: "unsupported"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := usesRemoteDatabaseMirror(config.DatabaseConfig{Driver: test.driver}); got != test.want {
				t.Fatalf("usesRemoteDatabaseMirror(%q) = %t, want %t", test.driver, got, test.want)
			}
		})
	}
}

func TestMaintenanceUtilityHelpers(t *testing.T) {
	if got := databaseStartupGuidance(); len(got) < 3 {
		t.Fatalf("database guidance = %#v", got)
	}
	if got := filesystemStartupGuidance(); len(got) < 3 {
		t.Fatalf("filesystem guidance = %#v", got)
	}
	if err := cleanupMaintenanceStorage(context.Background(), nil, ""); err == nil {
		t.Fatal("cleanup accepted a nil configuration")
	}
	if err := renewCertificates(context.Background(), nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("renewCertificates without SSL components: %v", err)
	}
	if got := diskCheckDirectories(); len(got) != 3 || got[0] == "" || got[1] == "" || got[2] == "" {
		t.Fatalf("disk check directories = %#v", got)
	}
	_ = publicInterfaceAddress(true)
	_ = publicInterfaceAddress(false)
}

func TestCheckStatusReportsServerHealthAndFailures(t *testing.T) {
	root := t.TempDir()
	paths.Init(root, root)
	if _, err := config.LoadFirstRun(); err != nil {
		t.Fatalf("initialize test config: %v", err)
	}
	i2pSiteDir := filepath.Join(root, "i2p", "site")
	if err := os.MkdirAll(i2pSiteDir, 0700); err != nil {
		t.Fatal(err)
	}
	i2pAddress := strings.Repeat("a", 52) + ".b32.i2p"
	if err := os.WriteFile(filepath.Join(i2pSiteDir, "hostname"), []byte(i2pAddress+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	torSiteDir := filepath.Join(root, "tor", "site")
	if err := os.MkdirAll(torSiteDir, 0700); err != nil {
		t.Fatal(err)
	}
	torAddress := strings.Repeat("b", 56) + ".onion"
	if err := os.WriteFile(filepath.Join(torSiteDir, "hostname"), []byte(torAddress+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("health request path = %q", request.URL.Path)
		}
		if status == http.StatusOK {
			_, _ = io.WriteString(writer, `{"uptime":"2 days 5 hours","features":{"tor":{"enabled":true,"running":true},"i2p":{"enabled":true,"running":true,"state":"running","status":"healthy","provider":"i2pd"}}}`)
			return
		}
		writer.WriteHeader(status)
	}))
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	t.Setenv("PORT", strconv.Itoa(port))
	var statusErr error
	output := captureStdout(t, func() { statusErr = checkStatus("en") })
	for _, expected := range []string{"Server Status: Running", "  Port: " + strconv.Itoa(port), "  Uptime: 2 days 5 hours", "Tor Hidden Service: Connected", "Address: " + torAddress, "I2P Eepsite: running (i2pd)", "Address: " + i2pAddress} {
		if statusErr != nil || !strings.Contains(output, expected) {
			t.Fatalf("healthy checkStatus() = %v, output %q", statusErr, output)
		}
	}
	if !strings.Contains(output, "  Mode: ") {
		t.Fatalf("status output omitted the configured mode: %q", output)
	}
	localizedOutput := captureStdout(t, func() { statusErr = checkStatus("es") })
	for _, expected := range []string{"Estado del servidor: En ejecución", "  Puerto: ", "Servicio oculto de Tor: Conectado", "Eepsite de I2P: en ejecución (i2pd)"} {
		if statusErr != nil || !strings.Contains(localizedOutput, expected) {
			t.Fatalf("localized checkStatus() = %v, output %q", statusErr, localizedOutput)
		}
	}
	status = http.StatusServiceUnavailable
	if err := checkStatus("en"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("unhealthy checkStatus() error = %v", err)
	}
	t.Setenv("PORT", "1")
	if err := checkStatus("en"); err == nil || !strings.Contains(err.Error(), "service is not healthy") {
		t.Fatalf("unreachable checkStatus() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(paths.ConfigDir(), "server.yml"), []byte("server: [invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkStatus("en"); err == nil || !strings.Contains(err.Error(), "unable to read server configuration") {
		t.Fatalf("invalid configuration checkStatus() error = %v", err)
	}
}

func TestStatusHealthPortSelectsHTTPPort(t *testing.T) {
	tests := []struct {
		configured string
		want       string
		wantError  bool
	}{
		{configured: "8090", want: "8090"},
		{configured: "8090,8443", want: "8090"},
		{configured: " 80 , 443 ", want: "80"},
		{configured: "", wantError: true},
		{configured: "0,443", wantError: true},
		{configured: "8090,invalid", wantError: true},
		{configured: "8090,8090", wantError: true},
	}
	for _, test := range tests {
		got, err := statusHealthPort(test.configured)
		if (err != nil) != test.wantError || got != test.want {
			t.Errorf("statusHealthPort(%q) = %q, %v; want %q, error=%v", test.configured, got, err, test.want, test.wantError)
		}
	}
}

func TestBackupHeaderAndMaintenanceNoticeHelpers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backup.bin")
	if _, err := isEncryptedBackup(path); err == nil {
		t.Fatal("encrypted backup detector accepted a missing file")
	}
	if err := os.WriteFile(path, []byte("BKUP1 encrypted content"), 0600); err != nil {
		t.Fatal(err)
	}
	if encrypted, err := isEncryptedBackup(path); err != nil || !encrypted {
		t.Fatalf("encrypted backup = %v, %v", encrypted, err)
	}
	if err := os.WriteFile(path, []byte("plain"), 0600); err != nil {
		t.Fatal(err)
	}
	if encrypted, err := isEncryptedBackup(path); err != nil || encrypted {
		t.Fatalf("plain backup = %v, %v", encrypted, err)
	}
	sendMaintenanceNotice(nil, nil, "database_connection", false, 0, 0)
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w

	fn()

	os.Stdout = orig
	if err := w.Close(); err != nil {
		t.Errorf("close captured stdout: %v", err)
	}

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("read captured stdout: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Errorf("close captured stdout reader: %v", err)
	}
	return buf.String()
}

func TestCleanupRetiredPGPKey(t *testing.T) {
	configDir := t.TempDir()
	keyDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(keyDir, "pgp.priv.old.asc.enc")
	now := time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)
	if err := os.WriteFile(keyPath, []byte("encrypted"), 0600); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-30*24*time.Hour - time.Second)
	if err := os.Chtimes(keyPath, old, old); err != nil {
		t.Fatal(err)
	}
	if err := cleanupRetiredPGPKey(configDir, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("retired key without a rotation marker must be retained: %v", err)
	}
	retiredAtPath := keyPath + ".retired_at"
	if err := os.WriteFile(retiredAtPath, []byte(old.Format(time.RFC3339Nano)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cleanupRetiredPGPKey(configDir, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("expired retired key still exists: %v", err)
	}
	if _, err := os.Stat(retiredAtPath); !os.IsNotExist(err) {
		t.Fatalf("retirement marker still exists: %v", err)
	}
	if err := cleanupRetiredPGPKey(t.TempDir(), now); err != nil {
		t.Fatalf("missing retired key: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("encrypted"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(retiredAtPath, []byte(now.Format(time.RFC3339Nano)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cleanupRetiredPGPKey(configDir, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("new retired key was removed: %v", err)
	}
}

func TestPrintHelp(t *testing.T) {
	out := captureStdout(t, func() { printHelp("en") })
	if !strings.Contains(out, "Usage: wordList") {
		t.Errorf("printHelp() output missing usage: %q", out)
	}
	if !strings.Contains(out, Version) {
		t.Errorf("printHelp() output missing version: %q", out)
	}
	if strings.Contains(out, "nightly") || !strings.Contains(out, "branch {stable,beta,devel}") || !strings.Contains(out, "--update [check|yes|rollback|") {
		t.Errorf("printHelp() has stale update channel guidance: %q", out)
	}
}

func TestPrintHelpUsesRequestedLanguage(t *testing.T) {
	out := captureStdout(t, func() { printHelp("es") })
	if !strings.Contains(out, "Uso: wordList") || strings.Contains(out, "Usage: wordList") {
		t.Fatalf("Spanish server help = %q", out)
	}
}

func TestCommandHelpAndSubcommandHelp(t *testing.T) {
	if got, ok := commandHelp([]string{"--update", "--help"}, "update"); !ok || got != "update" {
		t.Fatalf("commandHelp() = %q, %v", got, ok)
	}
	if _, ok := commandHelp([]string{"--version"}, "update"); ok {
		t.Fatal("commandHelp matched a non-help argument")
	}
	serviceHelp := captureStdout(t, func() { printServiceHelp("en") })
	maintenanceHelp := captureStdout(t, func() { printMaintenanceHelp("en") })
	if !strings.Contains(serviceHelp, "--install") || !strings.Contains(serviceHelp, "start ") || !strings.Contains(maintenanceHelp, "backup test [FILE]") || !strings.Contains(maintenanceHelp, "restore [FILE]") || !strings.Contains(maintenanceHelp, "update [check|yes|rollback|branch NAME]") || !strings.Contains(maintenanceHelp, "security list|show|export|update") || !strings.Contains(maintenanceHelp, "token list|revoke PREFIX") || !strings.Contains(maintenanceHelp, "data export|delete --owner PREFIX") || !strings.Contains(maintenanceHelp, "compliance report") {
		t.Fatalf("subcommand help is incomplete: service=%q maintenance=%q", serviceHelp, maintenanceHelp)
	}
	spanishHelp := captureStdout(t, func() { printMaintenanceHelp("es") })
	if !strings.Contains(spanishHelp, "comandos de mantenimiento") || !strings.Contains(spanishHelp, "Crear una copia de seguridad") || !strings.Contains(spanishHelp, "token list|revoke PREFIX") || !strings.Contains(spanishHelp, "compliance report") || strings.Contains(spanishHelp, "maintenance commands") || strings.Contains(spanishHelp, "{backup_dir}") || strings.Contains(spanishHelp, "{project_name}") {
		t.Fatalf("Spanish maintenance help = %q", spanishHelp)
	}
	spanishServiceHelp := captureStdout(t, func() { printServiceHelp("es") })
	if !strings.Contains(spanishServiceHelp, "Comandos de administración del servicio") || !strings.Contains(spanishServiceHelp, "Estado:") || strings.Contains(spanishServiceHelp, "Service management commands") {
		t.Fatalf("Spanish service help = %q", spanishServiceHelp)
	}
}

func TestUpdateCommandBranchAliasesPersistCanonicalChannel(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	paths.InitAll(paths.Overrides{Config: configDir})
	output := captureStdout(t, func() {
		if err := handleUpdateCommand("branch", []string{"daily"}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(output, "Update channel set to devel") {
		t.Fatalf("branch output = %q", output)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "branch: devel") {
		t.Fatalf("persisted update branch = %q", data)
	}
	localized := captureStdout(t, func() {
		if err := handleUpdateCommand("branch", []string{"stable"}, "es"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(localized, "Rama de actualización configurada como stable") {
		t.Fatalf("Spanish branch output = %q", localized)
	}
	if err := handleUpdateCommand("branch", nil, "es"); err == nil || !strings.Contains(err.Error(), "uso:") {
		t.Fatalf("Spanish branch usage = %v", err)
	}
	if err := handleUpdateCommand("branch", nil); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("branch without a channel = %v", err)
	}
	if err := handleUpdateCommand("branch", []string{"invalid-channel"}, "es"); err == nil || err.Error() != "Rama de actualización no válida: invalid-channel." {
		t.Fatalf("Spanish invalid branch error = %v", err)
	}
	if err := handleUpdateCommand("branch", []string{"unknown"}); err == nil {
		t.Fatal("unsupported update branch was accepted")
	}
	if err := handleUpdateCommand("check", []string{"unexpected"}); err == nil {
		t.Fatal("unexpected update arguments were accepted")
	}
}

func TestArgumentNormalizationAndConfigProjection(t *testing.T) {
	serviceArgs := normalizeServiceArgs([]string{"--service", "--restart", "--verbose"})
	if strings.Join(serviceArgs, " ") != "--service --restart --verbose" {
		t.Fatalf("normalizeServiceArgs() = %v", serviceArgs)
	}
	if got := normalizeCommandArgs([]string{"--update", "--help"}); strings.Join(got, " ") != "--update --help" {
		t.Fatalf("normalizeCommandArgs(help) = %v", got)
	}
	if got := normalizeCommandArgs([]string{"--update", "--version"}); strings.Join(got, " ") != "--update=yes --version" {
		t.Fatalf("normalizeCommandArgs(default) = %v", got)
	}
	if got := auditNullable(""); got != nil {
		t.Fatalf("auditNullable(empty) = %#v", got)
	}
	if got := auditNullable("value"); got != "value" {
		t.Fatalf("auditNullable(value) = %#v", got)
	}
	if auditTargetType(nil) != nil || auditTargetID(nil) != nil || auditTargetID(&audit.Target{Type: "token"}) != nil {
		t.Fatal("empty audit target values must be omitted")
	}
	if auditTargetType(&audit.Target{Type: "token"}) != "token" || auditTargetID(&audit.Target{ID: "42"}) != "42" {
		t.Fatal("audit target values were not projected")
	}
	if got := maintenanceStoragePaths("/backups"); got.Backup != "/backups" || got.Config == "" || got.Data == "" || got.Database == "" || got.Logs == "" || got.Temp == "" {
		t.Fatalf("maintenanceStoragePaths() = %+v", got)
	}
}

func TestSMTPConfigProjectionAndSchedulerRetryDefaults(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Notifications.Email.SMTP = config.SMTPConfig{Host: "mail.example.test", Port: 587, Username: "user", Password: "secret", TLS: "starttls"}
	got := smtpConfigFrom(cfg)
	if got.Host != "mail.example.test" || got.Port != 587 || got.Username != "user" || got.Password != "secret" || string(got.TLS) != "starttls" {
		t.Fatalf("smtpConfigFrom() = %+v", got)
	}
	cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{
		"valid":   {RetryOnFail: true, RetryDelay: "2m"},
		"invalid": {RetryOnFail: true, RetryDelay: "invalid"},
		"off":     {RetryOnFail: false, RetryDelay: "3m"},
	}
	tasks := scheduler.New()
	for _, name := range []string{"valid", "invalid", "off", "missing"} {
		name := name
		tasks.AddTask(name, time.Minute, func() error { return nil })
	}
	configureSchedulerRetries(tasks, cfg)
	for _, task := range tasks.GetTasks() {
		switch task.Name {
		case "valid":
			if !task.RetryOnFail || task.RetryDelay != 2*time.Minute {
				t.Errorf("valid retry task = %+v", task)
			}
		case "invalid":
			if !task.RetryOnFail || task.RetryDelay != 5*time.Minute {
				t.Errorf("invalid retry task = %+v", task)
			}
		default:
			if task.RetryOnFail {
				t.Errorf("unexpected retry enabled for %s", task.Name)
			}
		}
	}
}

func TestSMTPDetectionUsesSharedResolvedFQDN(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.FQDN = "operator-reference-only.invalid"
	t.Setenv("DOMAIN", "public.example.test")
	if got := smtpDetectionFQDN(cfg); got != "public.example.test" {
		t.Fatalf("SMTP detection FQDN = %q, want resolved public host", got)
	}

	t.Setenv("DOMAIN", "")
	if got := smtpDetectionFQDN(cfg); got == "operator-reference-only.invalid" {
		t.Fatalf("SMTP detection used operator-reference server.fqdn: %q", got)
	}
}

func TestOverlayServiceConfigurationConversion(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Tor = config.TorConfig{
		Binary: "/usr/bin/tor", Expose: true, ContactEmail: "tor@example.test", UseNetwork: true,
		MaxCircuits: 40, StartupTimeout: 75, CircuitTimeout: 65, BootstrapTimeout: 240,
		SafeLogging: true, MaxStreamsPerCircuit: 120, CloseCircuitOnStreamLimit: true,
		BandwidthRate: "2 MB", BandwidthBurst: "4 MB", MaxMonthlyBandwidth: "200 GB",
		NumIntroPoints: 5, VirtualPort: 8080,
	}
	tor := torServiceConfig(cfg)
	if tor.Binary != "/usr/bin/tor" || !tor.Expose || tor.ContactEmail != "tor@example.test" || !tor.UseNetwork || tor.MaxCircuits != 40 {
		t.Fatalf("Tor config identity fields = %+v", tor)
	}
	if tor.StartupTimeout != 75*time.Second || tor.CircuitTimeout != 65*time.Second || tor.BootstrapTimeout != 240*time.Second || !tor.SafeLogging || tor.MaxStreamsPerCircuit != 120 || !tor.CloseCircuitOnStreamLimit {
		t.Fatalf("Tor config runtime fields = %+v", tor)
	}
	if tor.BandwidthRate != "2 MB" || tor.BandwidthBurst != "4 MB" || tor.MaxMonthlyBandwidth != "200 GB" || tor.NumIntroPoints != 5 || tor.VirtualPort != 8080 {
		t.Fatalf("Tor config bandwidth/service fields = %+v", tor)
	}
	cfg.Server.I2P = config.I2PConfig{
		Enabled: true, Expose: true, Binary: "/usr/bin/i2pd", SAMAddress: "127.0.0.1:7657", VirtualPort: 8081,
		InboundLength: 2, OutboundLength: 4, InboundQuantity: 6, OutboundQuantity: 7, SignatureType: 9, BootstrapTimeout: 400,
	}
	i2p := i2pServiceConfig(cfg)
	if !i2p.Enabled || !i2p.Expose || i2p.Binary != "/usr/bin/i2pd" || i2p.SAMAddress != "127.0.0.1:7657" || i2p.VirtualPort != 8081 {
		t.Fatalf("I2P config identity fields = %+v", i2p)
	}
	if i2p.InboundLength != 2 || i2p.OutboundLength != 4 || i2p.InboundQuantity != 6 || i2p.OutboundQuantity != 7 || i2p.SignatureType != 9 || i2p.BootstrapTimeout != 400*time.Second {
		t.Fatalf("I2P config runtime fields = %+v", i2p)
	}
}

func TestSchedulerTaskEnablementAndScheduleOverrides(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{
		"configured": {Enabled: false, Schedule: "@hourly"},
	}
	if schedulerTaskEnabled(cfg, "configured", true) {
		t.Fatal("explicitly disabled scheduler task was enabled")
	}
	if !schedulerTaskEnabled(cfg, "missing", true) || schedulerTaskEnabled(cfg, "missing", false) {
		t.Fatal("scheduler task fallback was ignored")
	}
	if got := schedulerTaskSchedule(cfg, "configured", "@daily"); got != "@hourly" {
		t.Fatalf("configured scheduler schedule = %q", got)
	}
	if got := schedulerTaskSchedule(cfg, "missing", "@daily"); got != "@daily" {
		t.Fatalf("fallback scheduler schedule = %q", got)
	}
	tasks := scheduler.New()
	if err := tasks.AddScheduledTask("configured", "@hourly", time.UTC, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "configured", true)
	for _, task := range tasks.GetTasks() {
		if task.Name == "configured" && task.Enabled {
			t.Fatal("configured disabled task remained enabled")
		}
	}
}

func TestNonSkippableSchedulerTasksRemainEnabledAfterReload(t *testing.T) {
	names := []string{
		"health_probe", "healthcheck_self", "notification_queue", "ssl_renewal", "security_cleanup", "keyserver_retry",
		"token_cleanup", "ip_block_cleanup", "log_rotation", "tor_health", "i2p_health",
	}
	cfg := &config.ServerConfig{}
	cfg.Server.Scheduler.Tasks = make(map[string]config.SchedulerTaskConfig, len(names))
	tasks := scheduler.New()
	for _, name := range names {
		cfg.Server.Scheduler.Tasks[name] = config.SchedulerTaskConfig{Enabled: false, Schedule: "@every 1h"}
		if err := tasks.AddScheduledTask(name, "@every 1h", time.UTC, func() error { return nil }); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}
	applySchedulerTaskEnablement(tasks, cfg)
	for _, task := range tasks.GetTasks() {
		if !task.Enabled {
			t.Errorf("non-skippable task %q became disabled", task.Name)
		}
	}
}

func TestRunShellCommand(t *testing.T) {
	output := captureStdout(t, func() {
		if err := runShellCommand("completions", []string{"bash"}, "wordList"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(output, "wordList") || !strings.Contains(output, "--help") {
		t.Fatalf("shell completions output = %q", output)
	}
	if err := runShellCommand("unsupported", nil, "wordList"); err == nil {
		t.Fatal("unsupported shell command was accepted")
	}
}

func TestSchedulerConfigHelpersAndDisable(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{
		"custom": {Enabled: false, Schedule: "@every 10m"},
	}}}}
	if schedulerTaskEnabled(cfg, "custom", true) || schedulerTaskEnabled(cfg, "missing", false) {
		t.Fatal("scheduler task enable fallback is incorrect")
	}
	if got := schedulerTaskSchedule(cfg, "custom", "@hourly"); got != "@every 10m" {
		t.Fatalf("scheduler task schedule = %q", got)
	}
	tasks := scheduler.New()
	tasks.AddTask("custom", time.Minute, func() error { return nil })
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "custom", true)
	if tasks.GetTasks()[0].Enabled {
		t.Fatal("configured-disabled task remained enabled")
	}
}

func TestPrintHelpUsesRenamedExecutable(t *testing.T) {
	original := os.Args
	os.Args = []string{"/usr/local/bin/renamed-wordlist"}
	t.Cleanup(func() { os.Args = original })
	out := captureStdout(t, func() { printHelp("en") })
	if !strings.Contains(out, "Usage: renamed-wordlist [options]") || !strings.Contains(out, "renamed-wordlist --port 8080") {
		t.Fatalf("renamed executable help is not consistent: %q", out)
	}
}

func TestSSLStartupHelpers(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.FQDN = "configured.example"
	t.Setenv("DOMAIN", " first.example, ,second.example ")
	if got, want := strings.Join(configuredSSLDomains(cfg), ","), "first.example,second.example"; got != want {
		t.Fatalf("environment SSL domains = %q, want %q", got, want)
	}
	t.Setenv("DOMAIN", " ")
	if got, want := strings.Join(configuredSSLDomains(cfg), ","), smtpDetectionFQDN(cfg); got != want || got == "configured.example" {
		t.Fatalf("resolved SSL domains = %q, want shared resolver %q and not operator-reference FQDN", got, want)
	}
	cfg.Server.SSL.LetsEncrypt.Domains = []string{"primary.example", "alternate.example", "PRIMARY.example."}
	if got := strings.Join(configuredSSLDomains(cfg), ","); got != "primary.example,alternate.example" {
		t.Fatalf("explicit SSL domains = %q", got)
	}
	credentials := map[string]string{"DNS_TOKEN": "secret"}
	cfg.Server.SSL.LetsEncrypt = config.LetsEncryptConfig{Email: "admin@example.test", Challenge: "dns", Staging: true, DNSProvider: "provider", DNSCredentials: credentials}
	acme := acmeConfig(cfg, "/etc/wordlist")
	if acme.ConfigDir != filepath.Join("/etc/wordlist", "ssl", "letsencrypt") || acme.Email != "admin@example.test" || acme.Challenge != "dns" || !acme.Staging || acme.DNSProvider != "provider" {
		t.Fatalf("ACME settings = %+v", acme)
	}
	acme.DNSCredentials["DNS_TOKEN"] = "changed"
	if credentials["DNS_TOKEN"] != "secret" {
		t.Fatal("ACME credentials alias the configuration map")
	}
	if got := cloneCredentials(nil); got == nil || len(got) != 0 {
		t.Fatalf("empty credential clone = %#v", got)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if got := listenerPort(listener); got == 0 {
		t.Fatalf("listenerPort(%s) = 0", listener.Addr())
	}
	if got := listenerPort(namedListener{Listener: listener}); got != 0 {
		t.Fatalf("malformed listener port = %d", got)
	}
	cfg.Server.SSL.MinVersion = "TLS1.3"
	if _, err := serverTLSConfig(cfg, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "no valid certificate") {
		t.Fatalf("TLS without a certificate error = %v", err)
	}
	cfg.Server.SSL.Cert, cfg.Server.SSL.Key = "missing-cert.pem", "missing-key.pem"
	if _, err := serverTLSConfig(cfg, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "load configured TLS certificate") {
		t.Fatalf("TLS invalid certificate error = %v", err)
	}
}

func TestDNSValidationStateClearsWhenProviderCredentialsChange(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := &config.ServerConfig{}
	cfg.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "first-value"}
	if err := syncDNSValidationFingerprint(context.Background(), store, cfg); err != nil {
		t.Fatal(err)
	}
	if err := store.SetAppSecret(context.Background(), "dns_validated_at", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	cfg.Server.SSL.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] = "second-value"
	if err := syncDNSValidationFingerprint(context.Background(), store, cfg); err != nil {
		t.Fatal(err)
	}
	value, err := store.AppSecret(context.Background(), "dns_validated_at")
	if err != nil || value != "" {
		t.Fatalf("DNS validation timestamp after credential change = %q, %v", value, err)
	}
	fingerprint, err := store.AppSecret(context.Background(), "dns_credentials_fingerprint")
	if err != nil || len(fingerprint) != 64 {
		t.Fatalf("credential fingerprint = %q, %v", fingerprint, err)
	}
}

func TestPublicLEDomainsRejectsPrivateAndDevNames(t *testing.T) {
	got := publicLEDomains(context.Background(), []string{"localhost", "127.0.0.1", "wordlist.test", "hidden.onion", "site.i2p"})
	if len(got) != 0 {
		t.Fatalf("invalid Let's Encrypt domains = %v", got)
	}
}

func TestNonPublicHostnameSuffixFiltering(t *testing.T) {
	for _, domain := range []string{
		"service.onion", "service.i2p", "service.exit", "service.local", "service.localhost",
		"service.test", "service.example", "service.invalid", "service.lan", "service.internal",
		"service.home", "service.localdomain", "service.home.arpa", "service.intranet",
		"service.corp", "service.private",
	} {
		if !hasNonPublicHostnameSuffix(domain) {
			t.Errorf("hasNonPublicHostnameSuffix(%q) = false", domain)
		}
	}
	for _, domain := range []string{"example.com", "notonion", "site.localhost.com"} {
		if hasNonPublicHostnameSuffix(domain) {
			t.Errorf("hasNonPublicHostnameSuffix(%q) = true", domain)
		}
	}
}

func TestDNSCredentialsFingerprintIsStableAndTracksProviderAndValues(t *testing.T) {
	if got := dnsCredentialsFingerprint(nil); got != "" {
		t.Fatalf("nil config fingerprint = %q", got)
	}
	first := &config.ServerConfig{}
	first.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	first.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "token", "CF_API_EMAIL": "admin@example.test"}
	second := &config.ServerConfig{}
	second.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	second.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_API_EMAIL": "admin@example.test", "CF_DNS_API_TOKEN": "token"}
	baseline := dnsCredentialsFingerprint(first)
	if len(baseline) != 64 || baseline != dnsCredentialsFingerprint(second) {
		t.Fatalf("fingerprints differ for equivalent credentials: %q and %q", baseline, dnsCredentialsFingerprint(second))
	}
	second.Server.SSL.LetsEncrypt.DNSProvider = "route53"
	if got := dnsCredentialsFingerprint(second); got == baseline {
		t.Fatal("changing DNS provider did not change the fingerprint")
	}
	second.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	second.Server.SSL.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] = "different"
	if got := dnsCredentialsFingerprint(second); got == baseline {
		t.Fatal("changing a DNS credential did not change the fingerprint")
	}
}

func TestSyncDNSValidationFingerprintPreservesValidationUntilConfigurationChanges(t *testing.T) {
	ctx := context.Background()
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := &config.ServerConfig{}
	cfg.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "token"}
	if err := syncDNSValidationFingerprint(ctx, store, cfg); err != nil {
		t.Fatal(err)
	}
	validatedAt := "2026-11-27T12:00:00Z"
	if err := store.SetAppSecret(ctx, "dns_validated_at", validatedAt); err != nil {
		t.Fatal(err)
	}
	if err := syncDNSValidationFingerprint(ctx, store, cfg); err != nil {
		t.Fatal(err)
	}
	if got, err := store.AppSecret(ctx, "dns_validated_at"); err != nil || got != validatedAt {
		t.Fatalf("unchanged credentials validation timestamp = %q, %v; want %q", got, err, validatedAt)
	}
	cfg.Server.SSL.LetsEncrypt.DNSProvider = "route53"
	if err := syncDNSValidationFingerprint(ctx, store, cfg); err != nil {
		t.Fatal(err)
	}
	if got, err := store.AppSecret(ctx, "dns_validated_at"); err != nil || got != "" {
		t.Fatalf("validation timestamp after provider change = %q, %v; want cleared", got, err)
	}
	if err := syncDNSValidationFingerprint(ctx, store, cfg); err != nil {
		t.Fatalf("repeating fingerprint sync: %v", err)
	}
}

func TestServerTLSConfigBuildsConfiguredCertificateAtTLS12OrAbove(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.test"},
		DNSNames: []string{"example.test"}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{}
	cfg.Server.SSL.Cert, cfg.Server.SSL.Key = certPath, keyPath
	tlsConfig, err := serverTLSConfig(cfg, nil, nil, nil)
	if err != nil {
		t.Fatalf("serverTLSConfig() error = %v", err)
	}
	if tlsConfig.MinVersion != tls.VersionTLS12 || len(tlsConfig.Certificates) != 1 {
		t.Fatalf("default TLS config = min version %d, certificates %d; want TLS 1.2 and one certificate", tlsConfig.MinVersion, len(tlsConfig.Certificates))
	}
	cfg.Server.SSL.MinVersion = " TLS1.3 "
	tlsConfig, err = serverTLSConfig(cfg, nil, nil, nil)
	if err != nil || tlsConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLS 1.3 config = %#v, error %v", tlsConfig, err)
	}
}

type namedListener struct{ net.Listener }

func (listener namedListener) Addr() net.Addr { return stringAddr("bad-address") }

type stringAddr string

func (address stringAddr) Network() string { return "tcp" }
func (address stringAddr) String() string  { return string(address) }

func TestPrintStartup(t *testing.T) {
	t.Setenv("DOMAIN", "startup.example.test")
	if err := words.Load(); err != nil {
		t.Fatalf("words.Load() error = %v", err)
	}
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "8080", Address: "0.0.0.0"}}
	out := captureStdout(t, func() { printStartup(cfg, nil, nil) })
	if !strings.Contains(out, "wordList") || !strings.Contains(out, "v"+Version) {
		t.Errorf("printStartup() output missing banner: %q", out)
	}
	if !strings.Contains(out, "8080") {
		t.Errorf("printStartup() output missing port: %q", out)
	}
	for _, expected := range []string{"Listening on http://startup.example.test:8080"} {
		if !strings.Contains(out, expected) {
			t.Errorf("printStartup() output missing configured URL %q: %q", expected, out)
		}
	}
}

func TestPrintStartupOmitsUnresolvedOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Port: "8080", Address: "0.0.0.0"}}
	out := captureStdout(t, func() { printStartup(cfg, nil, nil) })
	for _, label := range []string{"Listening on "} {
		if strings.Contains(out, label) {
			t.Errorf("printStartup() displayed an unresolved origin (%q): %q", label, out)
		}
	}
}

func TestBuildURLUsesDetectedHostAndNeverConfiguredFQDN(t *testing.T) {
	t.Setenv("DOMAIN", "example.com, www.example.com")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{FQDN: "stale.example.net", Port: "8080"}}
	server.ConfigureURLResolver(cfg)
	if got := server.BuildURL(nil, ""); got != "http://example.com:8080" {
		t.Errorf("BuildURL() = %q, want DOMAIN primary", got)
	}

	t.Setenv("DOMAIN", "")
	cfg = &config.ServerConfig{Server: config.ServerSectionConfig{FQDN: "stale.example.net", Address: "0.0.0.0", Port: "8080"}}
	server.ConfigureURLResolver(cfg)
	if got := server.BuildURL(nil, ""); got == "" || strings.Contains(got, "stale.example.net") || strings.Contains(got, "localhost") {
		t.Errorf("BuildURL() used an unresolved or configured host: %q", got)
	}
}

func TestHandleServiceCommand(t *testing.T) {
	if err := handleServiceCommand("unknown"); err == nil {
		t.Fatal("handleServiceCommand(unknown) returned nil")
	}
	if err := handleServiceCommandWithLanguage("unknown", "es"); err == nil || !strings.Contains(err.Error(), "Comando de servicio desconocido") {
		t.Fatalf("Spanish unknown service command = %v", err)
	}
	if err := handleServiceCommandWithLanguage("status", "en"); err == nil {
		t.Fatal("service status subcommand was accepted; use --status")
	}
}

func TestNormalizeServiceArgs(t *testing.T) {
	got := normalizeServiceArgs([]string{"--config", "/tmp/app", "--service", "--install"})
	want := []string{"--config", "/tmp/app", "--service", "--install"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("normalizeServiceArgs() = %q, want %q", got, want)
	}
}

func TestNormalizeCommandArgsDefaultsUpdate(t *testing.T) {
	for _, input := range [][]string{{"--update"}, {"--update", "--help"}} {
		got := normalizeCommandArgs(input)
		want := "--update=yes"
		if input[1:] != nil && len(input) > 1 {
			want = "--update"
		}
		if len(got) == 0 || got[0] != want {
			t.Errorf("normalizeCommandArgs(%q) = %q, want first arg %q", input, got, want)
		}
	}
}

func TestHandleMaintenanceMode(t *testing.T) {
	for _, input := range []string{"on", "off", "invalid"} {
		if err := handleMaintenanceMode(input); err == nil {
			t.Errorf("handleMaintenanceMode(%q) accepted an unsupported mode", input)
		}
	}
	if err := handleMaintenanceMode("invalid", "es"); err == nil || !strings.Contains(err.Error(), "Modo de servidor no válido") {
		t.Fatalf("Spanish invalid-mode error = %v", err)
	}
}

func TestHandleMaintenanceModePersistsForRoot(t *testing.T) {
	if !privilege.IsElevated() {
		t.Skip("persistent mode changes require root in this test")
	}
	previousConfig, previousData := paths.ConfigDir(), paths.DataDir()
	dir := t.TempDir()
	paths.Init(dir, dir)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	var modeErr error
	out := captureStdout(t, func() { modeErr = handleMaintenanceMode("development", "es") })
	if modeErr != nil {
		t.Fatal(modeErr)
	}
	if !strings.Contains(out, "Modo del servidor establecido en development") {
		t.Fatalf("mode change output = %q", out)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "mode: development") {
		t.Fatalf("server mode was not persisted in server.yml: %s", data)
	}
}

func TestCommandHelpRoutesShellHelpBeforeFlagParsing(t *testing.T) {
	for _, args := range [][]string{{"--shell", "--help"}, {"--shell", "-h"}, {"--shell", "help"}} {
		if command, ok := commandHelp(args, "shell"); !ok || command != "shell" {
			t.Errorf("commandHelp(%q) = %q, %t", args, command, ok)
		}
	}
	if _, ok := commandHelp([]string{"--help"}, "shell"); ok {
		t.Fatal("plain --help was treated as shell-specific help")
	}
}

func TestServiceEscalationDecisionAndLocalizedAffirmativeAnswers(t *testing.T) {
	for _, cmd := range []string{"--uninstall", "start", "stop", "restart", "reload", "--disable"} {
		if !systemServiceAction(cmd) {
			t.Errorf("systemServiceAction(%q) = false", cmd)
		}
	}
	for _, cmd := range []string{"", "install", "status", "--status", "--start", "--stop", "--restart", "--reload", "--install", "unknown"} {
		if systemServiceAction(cmd) {
			t.Errorf("systemServiceAction(%q) = true", cmd)
		}
	}
	for _, test := range []struct {
		lang   string
		answer string
		want   bool
	}{{"en", " Y ", true}, {"en", "yes", true}, {"es", "sí", true}, {"fr", "oui", true}, {"de", "ja", true}, {"it", "sì", true}, {"ar", "نعم", true}, {"fr", "non", false}, {"en", "maybe", false}} {
		if got := affirmativeResponse(test.lang, test.answer); got != test.want {
			t.Errorf("affirmativeResponse(%q, %q) = %t, want %t", test.lang, test.answer, got, test.want)
		}
	}
}

func TestStartupConfigHelpers(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Notifications.Email.SMTP = config.SMTPConfig{Host: "mail.example.test", Port: 587, Username: "mailer", Password: "secret", TLS: "starttls"}
	got := smtpConfigFrom(cfg)
	if got.Host != "mail.example.test" || got.Port != 587 || got.Username != "mailer" || got.Password != "secret" || string(got.TLS) != "starttls" {
		t.Fatalf("smtpConfigFrom() = %+v", got)
	}

	cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{
		"retry":         {Enabled: true, RetryOnFail: true, RetryDelay: "2m"},
		"invalid-delay": {Enabled: true, RetryOnFail: true, RetryDelay: "invalid"},
		"disabled":      {Enabled: true, RetryOnFail: false},
	}
	tasks := scheduler.New()
	for _, name := range []string{"retry", "invalid-delay", "disabled", "unconfigured"} {
		if err := tasks.AddScheduledTask(name, "@hourly", time.UTC, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	configureSchedulerRetries(tasks, cfg)
	policies := make(map[string]scheduler.Task)
	for _, task := range tasks.GetTasks() {
		policies[task.Name] = task
	}
	if !policies["retry"].RetryOnFail || policies["retry"].RetryDelay != 2*time.Minute {
		t.Fatalf("configured retry policy = %+v", policies["retry"])
	}
	if !policies["invalid-delay"].RetryOnFail || policies["invalid-delay"].RetryDelay != 5*time.Minute {
		t.Fatalf("invalid delay did not use fallback: %+v", policies["invalid-delay"])
	}
	if policies["disabled"].RetryOnFail || policies["unconfigured"].RetryOnFail {
		t.Fatal("retry policy enabled without explicit retry_on_fail")
	}
}

func TestAuditValueHelpers(t *testing.T) {
	if auditNullable("") != nil || auditNullable("value") != "value" {
		t.Fatal("auditNullable() did not preserve nil and non-empty values")
	}
	if auditTargetType(nil) != nil || auditTargetID(nil) != nil {
		t.Fatal("nil audit targets must produce nil values")
	}
	if auditTargetID(&audit.Target{Type: "user"}) != nil {
		t.Fatal("empty audit target ID must produce nil")
	}
	if auditTargetType(&audit.Target{Type: "user", ID: "42"}) != "user" || auditTargetID(&audit.Target{Type: "user", ID: "42"}) != "42" {
		t.Fatal("audit target fields were not preserved")
	}
}

func TestSSLEmailValues(t *testing.T) {
	t.Setenv("DOMAIN", "wordlist.example.test")
	expires := time.Date(2027, time.January, 2, 3, 4, 5, 0, time.FixedZone("offset", 3600))
	cfg := &config.ServerConfig{}
	cfg.Server.Scheduler.Timezone = "UTC"
	values := sslEmailValues(cfg, "certificate.example.test", 42, expires, "failed")
	if values["fqdn"] != "wordlist.example.test" || values["certificate_domain"] != "certificate.example.test" || values["expires_in"] != "42" || values["error"] != "failed" {
		t.Fatalf("SSL email values = %#v", values)
	}
	if values["expiry_date"] != expires.UTC().Format(time.RFC3339) || values["valid_until"] != values["expiry_date"] {
		t.Fatalf("SSL expiry values are not UTC-consistent: %#v", values)
	}
	if _, err := time.Parse(time.RFC3339, values["timestamp"]); err != nil {
		t.Fatalf("timestamp is not RFC3339: %v", err)
	}
	if _, err := time.Parse(time.RFC3339, values["next_retry"]); err != nil {
		t.Fatalf("next_retry is not RFC3339: %v", err)
	}
}

func TestSSLNextRetryUsesConfiguredRetryOrSchedule(t *testing.T) {
	now := time.Date(2026, time.December, 3, 12, 30, 0, 0, time.UTC)
	cfg := &config.ServerConfig{}
	cfg.Server.Scheduler.Timezone = "America/New_York"
	cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{
		"ssl_renewal": {Schedule: "0 3 * * *"},
	}
	wantSchedule := time.Date(2026, time.December, 4, 8, 0, 0, 0, time.UTC)
	if got := sslNextRetry(cfg, now); !got.Equal(wantSchedule) {
		t.Fatalf("scheduled SSL retry = %s, want %s", got, wantSchedule)
	}
	cfg.Server.Scheduler.Tasks["ssl_renewal"] = config.SchedulerTaskConfig{
		Schedule: "0 3 * * *", RetryOnFail: true, RetryDelay: "7m",
	}
	if got, want := sslNextRetry(cfg, now), now.Add(7*time.Minute); !got.Equal(want) {
		t.Fatalf("configured SSL retry = %s, want %s", got, want)
	}
	cfg.Server.Scheduler.Tasks["ssl_renewal"] = config.SchedulerTaskConfig{
		Schedule: "0 3 * * *", RetryOnFail: true, RetryDelay: "invalid",
	}
	if got, want := sslNextRetry(cfg, now), now.Add(5*time.Minute); !got.Equal(want) {
		t.Fatalf("defaulted SSL retry = %s, want %s", got, want)
	}
}

func TestSSLExpiryNoticeThresholds(t *testing.T) {
	for _, test := range []struct {
		days       int
		logWarning bool
		email      bool
	}{{30, true, false}, {14, true, false}, {7, true, true}, {3, true, true}, {1, true, true}, {6, false, false}, {0, false, false}, {-1, false, false}} {
		logWarning, emailWarning := sslExpiryNotice(test.days)
		if logWarning != test.logWarning || emailWarning != test.email {
			t.Errorf("sslExpiryNotice(%d) = (%t, %t), want (%t, %t)", test.days, logWarning, emailWarning, test.logWarning, test.email)
		}
	}
}

func TestWarmRuntimeMetadataStoresOnlyDatasetSummaries(t *testing.T) {
	cache := newMemoryMetadataCache()
	warmRuntimeMetadata(context.Background(), cache, nil, nil)

	var blocklist struct {
		Sources    []map[string]any `json:"sources"`
		TotalRules int              `json:"total_rules"`
	}
	found, err := cache.GetMetadata(context.Background(), "security:blocklist", &blocklist)
	if err != nil || !found || blocklist.Sources == nil || blocklist.TotalRules != 0 {
		t.Fatalf("blocklist cache summary = %#v, found=%t, err=%v", blocklist, found, err)
	}
	var geoInfo struct {
		Databases []map[string]any `json:"databases"`
	}
	found, err = cache.GetMetadata(context.Background(), "geoip:info", &geoInfo)
	if err != nil || !found || geoInfo.Databases == nil {
		t.Fatalf("GeoIP cache metadata = %#v, found=%t, err=%v", geoInfo, found, err)
	}
}
