package app

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/server"
)

func TestInstalledUpdateNoticeRoundTripAndDeduplication(t *testing.T) {
	dataDir := t.TempDir()
	if err := writeInstalledUpdateNotice(dataDir, "v1.2.2", "v1.2.3"); err != nil {
		t.Fatal(err)
	}

	notice, err := consumeInstalledUpdateNotice(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if notice == nil || notice.PreviousVersion != "v1.2.2" || notice.NewVersion != "v1.2.3" {
		t.Fatalf("unexpected installed update notice: %#v", notice)
	}

	notice, err = consumeInstalledUpdateNotice(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if notice != nil {
		t.Fatalf("consumed notice was returned again: %#v", notice)
	}
}

func TestInstalledUpdateNoticeRejectsNonPrivateOrInvalidFiles(t *testing.T) {
	dataDir := t.TempDir()
	path := filepath.Join(dataDir, installedUpdateNoticeFile)
	if err := os.WriteFile(path, []byte(`{"previous_version":"v1.0.0","new_version":"v1.1.0"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := consumeInstalledUpdateNotice(dataDir); err == nil {
		t.Fatal("expected a notice with group/world permissions to be rejected")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"previous_version":"v1.0.0"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if notice, err := consumeInstalledUpdateNotice(dataDir); err == nil || notice != nil {
		t.Fatalf("invalid notice returned %#v, error %v", notice, err)
	}
}

func TestInstalledUpdateNoticeIsConsumedWithoutInstallEligibility(t *testing.T) {
	dataDir := t.TempDir()
	if err := writeInstalledUpdateNotice(dataDir, "v1.2.2", "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	// A non-elevated restart must not replay the notification later as an ordinary startup.
	sendInstalledUpdateNotice(nil, nil, false, dataDir)
	if _, err := os.Stat(filepath.Join(dataDir, installedUpdateNoticeFile)); !os.IsNotExist(err) {
		t.Fatalf("notice remains after an ineligible restart: %v", err)
	}
}

func TestInstalledUpdateNoticeSendsPreviousAndNewVersions(t *testing.T) {
	logger, auditDir := openLifecycleAudit(t)
	defer closeLifecycleAudit(t, logger)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	captured := make(chan string, 1)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go serveTestSMTP(conn, captured)
		}
	}()

	previousConfig, previousData := paths.ConfigDir(), paths.DataDir()
	configDir, dataDir := t.TempDir(), t.TempDir()
	paths.Init(configDir, dataDir)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	cfg := &config.ServerConfig{}
	cfg.Server.FQDN = "wordlist.example.test"
	t.Setenv("DOMAIN", "wordlist.example.test")
	cfg.Server.Contact.Admin.Email = "operator@example.test"
	cfg.Server.Notifications.Email.Events.UpdateInstalled = true
	cfg.Server.Update.AutoInstall = true
	address, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	mailer := email.NewManager(email.Config{Host: address, Port: port, TLS: email.TLSNone, Timeout: time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := mailer.Reconfigure(ctx, email.Config{Host: address, Port: port, TLS: email.TLSNone, Timeout: time.Second}); err != nil {
		t.Fatalf("SMTP readiness check: %v", err)
	}
	if err := writeInstalledUpdateNotice(dataDir, "v1.2.2", "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	sendInstalledUpdateNotice(cfg, mailer, true, dataDir)
	select {
	case message := <-captured:
		for _, expected := range []string{"operator@example.test", "Previous version: v1.2.2", "New version: v1.2.3"} {
			if !strings.Contains(message, expected) {
				t.Errorf("update-installed message lacks %q: %s", expected, message)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("update-installed notification was not delivered")
	}
	events := readLifecycleAudit(t, auditDir)
	if len(events) != 1 || events[0].Event != "server.updated" || events[0].Details["old_version"] != "v1.2.2" || events[0].Details["new_version"] != "v1.2.3" {
		t.Fatalf("update audit event = %#v", events)
	}
}

func TestStagedUpdateFailureNotificationDelivery(t *testing.T) {
	logger, auditDir := openLifecycleAudit(t)
	defer closeLifecycleAudit(t, logger)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	captured := make(chan string, 1)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go serveTestSMTP(conn, captured)
		}
	}()

	previousConfig, previousData := paths.ConfigDir(), paths.DataDir()
	configDir, dataDir := t.TempDir(), t.TempDir()
	paths.Init(configDir, dataDir)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	cfg := &config.ServerConfig{}
	cfg.Server.FQDN = "wordlist.example.test"
	t.Setenv("DOMAIN", "wordlist.example.test")
	cfg.Server.Contact.Admin.Email = "operator@example.test"
	cfg.Server.Notifications.Email.Events.UpdateFailed = true
	cfg.Server.Contact.Admin.Webhooks = map[string]string{"generic": "https://example.invalid/webhook"}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "update-failure.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	server.NewWithStore(cfg, "test", store)
	t.Cleanup(func() {
		server.NewWithStore(&config.ServerConfig{}, "test", nil)
		if err := store.Close(); err != nil {
			t.Errorf("close update-failure database: %v", err)
		}
	})
	address, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	mailer := email.NewManager(email.Config{Host: address, Port: port, TLS: email.TLSNone, Timeout: time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := mailer.Reconfigure(ctx, email.Config{Host: address, Port: port, TLS: email.TLSNone, Timeout: time.Second}); err != nil {
		t.Fatalf("SMTP readiness check: %v", err)
	}
	notifyStagedUpdateFailure(cfg, mailer, "v1.2.2", "v1.2.3", "apply_failed", fmt.Errorf("checksum mismatch"))
	select {
	case message := <-captured:
		for _, expected := range []string{"operator@example.test", "Previous version: v1.2.2", "Attempted version: v1.2.3", "Failure stage: apply_failed", "Failure reason: checksum mismatch"} {
			if !strings.Contains(message, expected) {
				t.Errorf("update-failed message lacks %q: %s", expected, message)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("update-failed notification was not delivered")
	}
	due, err := store.DueWebhookDeliveries(context.Background(), time.Now().UTC().Add(time.Second), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 1 || due[0].Event != "update.failed" || due[0].Role != "admin" {
		t.Fatalf("update-failed webhook delivery = %#v", due)
	}
	events := readLifecycleAudit(t, auditDir)
	if len(events) != 1 || events[0].Event != "update.failed" || events[0].Reason != "apply_failed" || events[0].Details["version"] != "v1.2.3" || events[0].Details["error"] != "checksum mismatch" {
		t.Fatalf("update-failed audit event = %#v", events)
	}
}
