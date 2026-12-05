package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestLibSQLRuntimeIntegration(t *testing.T) {
	endpoint := os.Getenv("WORDLIST_TEST_LIBSQL_URL")
	if endpoint == "" {
		t.Skip("WORDLIST_TEST_LIBSQL_URL is not set")
	}
	parsedEndpoint, err := url.Parse(endpoint)
	if err != nil || parsedEndpoint.Scheme != "https" || parsedEndpoint.Port() != "8443" || net.ParseIP(parsedEndpoint.Hostname()) == nil || !net.ParseIP(parsedEndpoint.Hostname()).IsPrivate() {
		t.Fatal("the runtime integration test requires the isolated local TLS proxy endpoint")
	}
	token := os.Getenv("WORDLIST_TEST_LIBSQL_TOKEN")
	if token == "" {
		t.Fatal("the runtime integration test requires its isolated test token")
	}
	root := t.TempDir()
	localPath := filepath.Join(root, "database", "server.db")
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Database: config.DatabaseConfig{
		Driver: "libsql",
		URL:    endpoint,
		Token:  token,
	}}}
	store, err := openConfiguredDatabase(cfg, localPath, 5)
	if err != nil {
		t.Fatalf("open runtime libSQL database: %v", err)
	}
	secret, err := store.InstallationSecret(context.Background())
	if err != nil || len(secret) != 32 {
		t.Fatalf("initialize runtime installation secret: length=%d err=%v", len(secret), err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close runtime libSQL database: %v", err)
	}
	if _, err := os.Stat(localPath); !os.IsNotExist(err) {
		t.Fatalf("runtime libSQL selection created a local SQLite database: stat err=%v", err)
	}
	serverBinary := os.Getenv("WORDLIST_TEST_SERVER_BINARY")
	if serverBinary == "" {
		t.Fatal("the runtime integration test requires the isolated server binary")
	}
	if err := runLibSQLServerIntegration(t, root, serverBinary, endpoint, token, secret); err != nil {
		t.Fatal(err)
	}
}

func runLibSQLServerIntegration(t *testing.T, root, serverBinary, endpoint, token string, expectedSecret []byte) error {
	t.Helper()
	runtimeUser, err := user.Lookup("nobody")
	if err != nil {
		return fmt.Errorf("find unprivileged runtime test user: %w", err)
	}
	uid, err := strconv.Atoi(runtimeUser.Uid)
	if err != nil {
		return fmt.Errorf("parse unprivileged runtime test UID: %w", err)
	}
	gid, err := strconv.Atoi(runtimeUser.Gid)
	if err != nil {
		return fmt.Errorf("parse unprivileged runtime test GID: %w", err)
	}
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(root, "cache")
	logDir := filepath.Join(root, "logs")
	backupDir := filepath.Join(root, "backups")
	for _, directory := range []string{configDir, dataDir, cacheDir, logDir, backupDir} {
		if err := os.MkdirAll(directory, 0755); err != nil {
			return fmt.Errorf("create runtime integration directory: %w", err)
		}
	}
	serverConfig := fmt.Sprintf("server:\n  database:\n    driver: libsql\n    url: %q\n  i2p:\n    enabled: false\n", endpoint)
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(serverConfig), 0644); err != nil {
		return fmt.Errorf("write runtime integration server config: %w", err)
	}
	secretsConfig := fmt.Sprintf("server:\n  database:\n    token: %q\n", token)
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secretsConfig), 0600); err != nil {
		return fmt.Errorf("write runtime integration secrets: %w", err)
	}
	serverPath := filepath.Join(root, "wordList")
	serverData, err := os.ReadFile(serverBinary)
	if err != nil {
		return fmt.Errorf("read isolated server binary: %w", err)
	}
	if err := os.WriteFile(serverPath, serverData, 0700); err != nil {
		return fmt.Errorf("copy isolated server binary: %w", err)
	}
	if err := os.Chmod(serverPath, 0755); err != nil {
		return fmt.Errorf("set isolated server binary permissions: %w", err)
	}
	runtimeParent := filepath.Dir(root)
	for _, path := range []string{runtimeParent, root, configDir, dataDir, cacheDir, logDir, backupDir, serverPath,
		filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "secrets.yml")} {
		if err := os.Chown(path, uid, gid); err != nil {
			return fmt.Errorf("assign isolated runtime path to test user: %w", err)
		}
	}
	if err := os.Chmod(runtimeParent, 0700); err != nil {
		return fmt.Errorf("secure isolated runtime parent directory: %w", err)
	}
	if err := os.Chmod(root, 0700); err != nil {
		return fmt.Errorf("secure isolated runtime directory: %w", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("reserve runtime integration port: %w", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		return fmt.Errorf("release runtime integration port: %w", err)
	}
	logFile, err := os.OpenFile(filepath.Join(root, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create runtime integration log: %w", err)
	}
	defer func() { _ = logFile.Close() }()
	command := exec.Command(serverPath,
		"--config", configDir, "--data", dataDir, "--cache", cacheDir,
		"--log", logDir, "--backup", backupDir,
		"--address", "127.0.0.1", "--port", strconv.Itoa(port), "--mode", "development",
	)
	command.Env = append(os.Environ(), "DATABASE_DIR="+filepath.Join(dataDir, "db"))
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	command.Stdout = logFile
	command.Stderr = logFile
	if err := command.Start(); err != nil {
		return fmt.Errorf("start application with remote libSQL: %w (runtime=%s parent=%s binary=%s)", err,
			libSQLFileMode(root), libSQLFileMode(filepath.Dir(root)), libSQLFileMode(serverPath))
	}
	processDone := make(chan error, 1)
	go func() { processDone <- command.Wait() }()
	processWaited := false
	defer func() {
		if !processWaited && command.Process != nil {
			_ = command.Process.Kill()
		}
		if !processWaited {
			select {
			case processErr := <-processDone:
				_ = processErr
			case <-time.After(2 * time.Second):
			}
		}
	}()
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	ready := false
	deadline := time.NewTimer(45 * time.Second)
	defer deadline.Stop()
	for !ready {
		request, requestErr := http.NewRequest(http.MethodGet, baseURL+"/api/v1/server/healthz", nil)
		if requestErr != nil {
			return fmt.Errorf("create runtime health request: %w", requestErr)
		}
		response, requestErr := client.Do(request)
		if requestErr == nil {
			var health struct {
				Checks map[string]string `json:"checks"`
			}
			decodeErr := json.NewDecoder(response.Body).Decode(&health)
			_ = response.Body.Close()
			if decodeErr == nil && response.StatusCode == http.StatusOK && health.Checks["database"] == "ok" {
				ready = true
			}
		}
		if ready {
			break
		}
		select {
		case processErr := <-processDone:
			processWaited = true
			return fmt.Errorf("application exited before remote database health passed: %v; startup log: %s", processErr, safeLibSQLStartupLog(filepath.Join(root, "server.log"), token))
		case <-deadline.C:
			return fmt.Errorf("application did not become healthy on remote libSQL")
		case <-time.After(250 * time.Millisecond):
		}
	}
	response, err := client.Get(baseURL + "/api/v1/count")
	if err != nil {
		return fmt.Errorf("request application API with remote libSQL: %w", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("remote-libSQL application API returned HTTP %d", response.StatusCode)
	}
	if err := command.Process.Signal(os.Interrupt); err != nil {
		return fmt.Errorf("send graceful application shutdown: %w", err)
	}
	select {
	case processErr := <-processDone:
		processWaited = true
		if processErr != nil {
			return fmt.Errorf("application shutdown with remote libSQL: %w", processErr)
		}
	case <-time.After(30 * time.Second):
		return fmt.Errorf("application did not stop gracefully with remote libSQL")
	}
	if _, err := os.Stat(filepath.Join(dataDir, "db", "server.db")); !os.IsNotExist(err) {
		return fmt.Errorf("application startup created a local SQLite fallback: %v", err)
	}
	settings := &config.ServerConfig{Server: config.ServerSectionConfig{Database: config.DatabaseConfig{
		Driver: "libsql",
		URL:    endpoint,
		Token:  token,
	}}}
	store, err := openConfiguredDatabase(settings, filepath.Join(dataDir, "db", "server.db"), 2)
	if err != nil {
		return fmt.Errorf("reopen remote libSQL after application shutdown: %w", err)
	}
	defer func() { _ = store.Close() }()
	secret, err := store.InstallationSecret(context.Background())
	if err != nil || string(secret) != string(expectedSecret) {
		return fmt.Errorf("application did not preserve the remote installation secret: %w", err)
	}
	return nil
}

func safeLibSQLStartupLog(path, token string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unavailable"
	}
	lines := strings.Split(strings.ReplaceAll(string(data), token, "[redacted]"), "\n")
	if len(lines) > 30 {
		lines = lines[len(lines)-30:]
	}
	return strings.Join(lines, "\n")
}

func libSQLFileMode(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return "unavailable"
	}
	return info.Mode().String()
}
