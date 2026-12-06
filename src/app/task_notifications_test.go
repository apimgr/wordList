package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/backup"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/server"
)

func TestAdminWebhookProducerFamiliesQueueSummaryEvents(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "webhook-test.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		server.NewWithStore(&config.ServerConfig{}, "test", nil)
		if err := store.Close(); err != nil {
			t.Errorf("close webhook test database: %v", err)
		}
	})
	cfg := &config.ServerConfig{}
	cfg.Server.Contact.Admin.Webhooks = map[string]string{"generic": "https://example.invalid/webhook"}
	server.NewWithStore(cfg, "test", store)
	events := []struct {
		family   string
		event    string
		severity string
	}{
		{family: "lifecycle", event: "server.started", severity: "info"},
		{family: "backup", event: "backup.completed", severity: "info"},
		{family: "scheduler", event: "scheduler.task_failed", severity: "critical"},
		{family: "security", event: "security.alert", severity: "warning"},
		{family: "certificate", event: "ssl.renewal_failed", severity: "critical"},
		{family: "update", event: "update.available", severity: "info"},
		{family: "disk", event: "disk.space_low", severity: "warning"},
		{family: "database", event: "database.connection_problem", severity: "warning"},
		{family: "maintenance", event: "server.self_healing_exhausted", severity: "critical"},
	}
	for _, test := range events {
		t.Run(test.family, func(t *testing.T) {
			enqueueAdminWebhook(context.Background(), test.event, "Safe summary", "Summary only.", test.severity)
			due, err := store.DueWebhookDeliveries(context.Background(), time.Now().UTC().Add(time.Second), 100)
			if err != nil {
				t.Fatal(err)
			}
			if len(due) != 1 || due[0].Event != test.event || due[0].Role != "admin" {
				t.Fatalf("queued delivery = %#v; want one %s admin event", due, test.event)
			}
			var payload server.WebhookEvent
			if err := json.Unmarshal(due[0].Payload, &payload); err != nil {
				t.Fatal(err)
			}
			if payload.Subject != "Safe summary" || payload.Body != "Summary only." || payload.Severity != test.severity || payload.Timestamp == "" {
				t.Fatalf("queued webhook payload = %#v", payload)
			}
			if err := store.DeleteWebhookDelivery(context.Background(), due[0].ID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSchedulerFailureHandlerAndBackupNotificationDisabledPaths(t *testing.T) {
	config := &config.ServerConfig{}
	handler := schedulerFailureHandler(config, nil)
	handler("database_check", errors.New("database unavailable"), time.Now().UTC(), false)
	handler("backup_daily", errors.New("backup unavailable"), time.Now().UTC(), false)
	handler("backup_daily", errors.New("terminal backup unavailable"), time.Now().UTC(), true)
	handler("scheduler_error", errors.New("terminal task failure"), time.Now().UTC(), true)
	notifyBackupComplete(config, nil, "/tmp/backup.tar", 12)
	if sendOperatorEmail(nil, nil, true, "scheduler_error", nil) {
		t.Fatal("email without configuration reported successful delivery")
	}
}

func TestSchedulerFailureNotificationDeduplicatesSubsystemEmails(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Notifications.Email.Events.SchedulerError = true
	cfg.Server.Notifications.Email.Events.BackupFailed = true
	tests := []struct {
		name     string
		taskName string
		backup   bool
		enabled  bool
		template string
	}{
		{name: "ordinary task", taskName: "database_check", enabled: true, template: "scheduler_error"},
		{name: "backup task", taskName: "backup_daily", backup: true, enabled: true, template: "backup_failed"},
		{name: "SSL renewal task", taskName: "ssl_renewal", enabled: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			enabled, template := schedulerFailureNotification(cfg, test.taskName, test.backup)
			if enabled != test.enabled || template != test.template {
				t.Fatalf("notification = (%v, %q), want (%v, %q)", enabled, template, test.enabled, test.template)
			}
		})
	}
}

func TestSchedulerFailureAuditSuppressesDuplicateBackupFailure(t *testing.T) {
	packageError := errors.New("backup creation failed")
	markedError := &backupAuditReportedError{err: packageError}
	tests := []struct {
		name      string
		taskName  string
		err       error
		wantEvent string
		wantWrite bool
	}{
		{name: "backup package already audited", taskName: "backup_daily", err: markedError, wantWrite: false},
		{name: "backup failed before package audit", taskName: "backup_daily", err: packageError, wantEvent: "backup.failed", wantWrite: true},
		{name: "unreadable backup password already audited", taskName: "backup_daily", err: &backupAuditReportedError{err: errors.New("configured backup password cannot be decrypted")}, wantWrite: false},
		{name: "ordinary scheduled task", taskName: "database_check", err: packageError, wantEvent: "scheduler.task_failed", wantWrite: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event, category, severity, write := schedulerFailureAuditEvent(test.taskName, test.err)
			if write != test.wantWrite {
				t.Fatalf("should write audit event = %v, want %v", write, test.wantWrite)
			}
			if write && event != test.wantEvent {
				t.Fatalf("audit event = %q, want %q", event, test.wantEvent)
			}
			if write && (category == "" || severity != "error") {
				t.Fatalf("audit category/severity = %q/%q", category, severity)
			}
		})
	}
}

func TestSchedulerAuditEventsCarrySchedulerSource(t *testing.T) {
	event := schedulerAuditEvent("scheduler.task_failed", "scheduler", "error", "failure", "task_failed", map[string]any{"task_name": "database_check"})
	if event.Source != "scheduler" || event.Actor.Type != "system" || event.Result != "failure" {
		t.Fatalf("scheduler audit attribution = %#v", event)
	}
}

func TestObserveBackupFailureAuditPreservesAuditCallback(t *testing.T) {
	var observed []string
	options := backup.Options{Audit: func(event string, _ map[string]any) { observed = append(observed, event) }}
	markFailureAudited := observeBackupFailureAudit(&options)
	options.Audit("backup.created", nil)
	if err := markFailureAudited(errors.New("unrelated task failure")); err == nil {
		t.Fatal("an unrelated event was treated as a backup failure audit")
	}
	options.Audit("backup.failed", nil)
	err := markFailureAudited(errors.New("backup failed"))
	var reported *backupAuditReportedError
	if !errors.As(err, &reported) {
		t.Fatalf("backup error was not marked after backup.failed: %v", err)
	}
	if strings.Join(observed, ",") != "backup.created,backup.failed" {
		t.Fatalf("previous audit callback observed %v", observed)
	}
	options.Audit("backup.password_unreadable", nil)
	err = markFailureAudited(errors.New("configured backup password cannot be decrypted"))
	if !errors.As(err, &reported) {
		t.Fatalf("unreadable backup password was not marked as audited: %v", err)
	}
}

func TestOperatorEmailTemplateUsesConfiguredLanguageAndPreservesCustomCopy(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.I18N.DefaultLanguage = "es"
	cfg.Server.I18N.AvailableLanguages = []string{"en", "es"}
	if language := operatorEmailLanguage(cfg); language != "es" {
		t.Fatalf("operator email language = %q, want es", language)
	}
	defaultTemplate, err := email.LoadTemplate("", "backup_failed")
	if err != nil {
		t.Fatal(err)
	}
	localized := localizeOperatorEmailTemplate("backup_failed", "es", defaultTemplate)
	if localized.Subject == defaultTemplate.Subject || localized.Body == defaultTemplate.Body {
		t.Fatalf("default operator email template was not localized: %#v", localized)
	}

	cfg.Server.I18N.DefaultLanguage = "ar"
	cfg.Server.I18N.AvailableLanguages = []string{"en", "es"}
	if language := operatorEmailLanguage(cfg); language != "en" {
		t.Fatalf("unavailable operator language = %q, want en", language)
	}

	directory := t.TempDir()
	customSource := "Subject: Operator wording\n---\nCustom body for {app_name}.\n"
	if err := os.WriteFile(filepath.Join(directory, "backup_failed.txt"), []byte(customSource), 0600); err != nil {
		t.Fatal(err)
	}
	custom, err := email.LoadTemplate(directory, "backup_failed")
	if err != nil {
		t.Fatal(err)
	}
	if !custom.IsCustom() {
		t.Fatal("custom template source was not retained")
	}
	if got := localizeOperatorEmailTemplate("backup_failed", "es", custom); got != custom {
		t.Fatalf("literal custom template changed during localization: %#v", got)
	}
}

func TestOperatorNotificationTemplatesAreTranslatedInEveryLocale(t *testing.T) {
	names := []string{
		"backup_complete", "backup_failed", "database_error", "database_recovered", "disk_low", "scheduler_error",
		"security_alert", "ssl_expiring", "ssl_renewal_failed", "ssl_renewed", "update_available",
		"maintenance_recovered", "maintenance_entered", "maintenance_exhausted",
		"update_failed", "update_installed", "update_staged", "startup", "shutdown", "test",
	}
	values := map[string]string{
		"app_name": "wordList", "app_url": "https://example.test", "fqdn": "example.test", "hostname": "host",
		"timestamp": "2026-11-29T12:00:00Z", "version": "1.0.0",
		"mode": "user", "reason": "signal", "filename": "backup.tar", "size": "12 bytes",
		"error": "failed", "failure_stage": "readiness", "since": "2026-11-29T11:00:00Z", "path": "/data",
		"used_percent": "90", "free": "1 GiB", "threshold_percent": "85", "task_name": "backup_daily",
		"next_run": "2026-11-30T03:00:00Z", "event": "security.alert", "ip": "192.0.2.1",
		"replayed": "3", "conflicts": "1",
		"duration": "1h",
		"details":  "request flood", "expires_in": "7", "expiry_date": "2026-12-06T00:00:00Z",
		"certificate_domain": "certificate.example.test",
		"next_retry":         "2026-11-30T03:00:00Z", "valid_until": "2027-01-01T00:00:00Z",
		"current_version": "1.0.0", "new_version": "1.1.0", "channel": "stable",
		"manual_command": "wordList --update", "previous_version": "0.9.0", "staged_version": "1.1.0",
		"health_url": "https://example.test/api/v1/server/healthz", "attempts": "5", "elapsed": "5m0s",
	}
	for _, name := range names {
		base, err := email.LoadTemplate("", name)
		if err != nil {
			t.Fatalf("load default %s template: %v", name, err)
		}
		for _, language := range []string{"ar", "de", "es", "fr", "it"} {
			localized := localizeOperatorEmailTemplate(name, language, base)
			if localized == base {
				t.Errorf("%s template was not localized for %s", name, language)
				continue
			}
			if _, err := email.ParseTemplate("Subject: " + localized.Subject + "\n---\n" + localized.Body); err != nil {
				t.Errorf("%s template is invalid for %s: %v", name, language, err)
				continue
			}
			_, body := localized.Render(values)
			if strings.Contains(body, "{app_name}") || strings.Contains(body, "{timestamp}") {
				t.Errorf("%s template has unresolved placeholders for %s: %s", name, language, body)
			}
			if strings.HasPrefix(name, "ssl_") && (strings.Contains(body, "{certificate_domain}") || strings.Contains(body, "{next_retry}")) {
				t.Errorf("%s template has unresolved SSL placeholders for %s: %s", name, language, body)
			}
		}
	}
}

func TestMaintenanceEmailReasonIsLocalizedAndNeverExposesUnknownCodes(t *testing.T) {
	if got := localizedMaintenanceEmailReason("es", "database_connection"); got != "Falló la conexión con la base de datos" {
		t.Fatalf("Spanish database reason = %q", got)
	}
	if got := localizedMaintenanceEmailReason("es", "unrecognized_internal_code"); strings.Contains(got, "unrecognized_internal_code") {
		t.Fatalf("unknown maintenance reason leaked into email: %q", got)
	}
}

func TestDatabaseAndDiskNotificationsDeliverThroughSMTP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	captured := make(chan string, 3)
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
	configDir := t.TempDir()
	paths.Init(configDir, configDir)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	if err := os.MkdirAll(filepath.Join(configDir, "template", "email"), 0700); err != nil {
		t.Fatal(err)
	}

	addr, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatal(err)
	}
	mailer := email.NewManager(email.Config{Host: addr, Port: port, TLS: email.TLSNone, Timeout: time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := mailer.Reconfigure(ctx, email.Config{Host: addr, Port: port, TLS: email.TLSNone, Timeout: time.Second}); err != nil {
		t.Fatalf("SMTP readiness check: %v", err)
	}

	cfg := &config.ServerConfig{}
	cfg.Server.FQDN = "wordlist.example.test"
	t.Setenv("DOMAIN", "wordlist.example.test")
	cfg.Server.Contact.Admin.Email = "operator@example.test"
	cfg.Server.Branding.Title = "wordList"
	cfg.Server.Notifications.Email.From.Email = "alerts@example.test"
	cfg.Server.Notifications.DatabaseError = config.DatabaseErrorNotificationConfig{Enabled: true, Failures: 1, Repeat: "24h"}
	cfg.Server.Notifications.DiskLow = config.DiskLowNotificationConfig{Enabled: true, ThresholdPercent: 85, Repeat: "24h"}

	databaseMonitor := newDatabaseMonitor()
	databaseMonitor.observe(cfg, mailer, errors.New("database probe failed password=private-value"))
	select {
	case message := <-captured:
		if !strings.Contains(message, "operator@example.test") || !strings.Contains(message, "Database Connection Problem") || strings.Contains(message, "private-value") {
			t.Errorf("database notification was incomplete or exposed a credential: %s", message)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("database error notification was not delivered through SMTP")
	}

	checker := newDiskChecker()
	if err := checker.notifyIfNeeded(context.Background(), cfg, mailer, "volume-a", "/data", 90, 1024, 85, 24*time.Hour); err != nil {
		t.Fatalf("send disk notification: %v", err)
	}
	select {
	case message := <-captured:
		for _, expected := range []string{"operator@example.test", "Disk Space Low", "/data", "90"} {
			if !strings.Contains(message, expected) {
				t.Errorf("disk notification lacks %q: %s", expected, message)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("disk low notification was not delivered through SMTP")
	}
	if !sendOperatorEmail(cfg, mailer, true, "database_recovered", map[string]string{"since": "2026-12-04T10:00:00Z", "duration": "5m", "replayed": "2", "conflicts": "1"}) {
		t.Fatal("database recovery notification did not report successful SMTP delivery")
	}
	select {
	case message := <-captured:
		for _, expected := range []string{"Database Recovered", "2026-12-04T10:00:00Z", "5m", "2", "1"} {
			if !strings.Contains(message, expected) {
				t.Errorf("database recovery notification lacks %q: %s", expected, message)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("database recovery notification was not delivered through SMTP")
	}
}

func TestOperatorEmailUsesResolvedPublicFQDN(t *testing.T) {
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

	addr, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatal(err)
	}
	mailer := email.NewManager(email.Config{Host: addr, Port: port, TLS: email.TLSNone, Timeout: time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := mailer.Reconfigure(ctx, email.Config{Host: addr, Port: port, TLS: email.TLSNone, Timeout: time.Second}); err != nil {
		t.Fatalf("SMTP readiness check: %v", err)
	}

	cfg := &config.ServerConfig{}
	cfg.Server.FQDN = "operator-reference.invalid"
	cfg.Server.Contact.Admin.Email = "operator@example.test"
	cfg.Server.Branding.Title = "wordList"
	t.Setenv("DOMAIN", "public.example.test")
	if !sendOperatorEmailTemplateContext(ctx, cfg, mailer, "fqdn_probe", email.Template{
		Subject: "Resolved host {fqdn}", Body: "fqdn={fqdn}; url={app_url}",
	}, nil) {
		t.Fatal("operator email with a resolved public FQDN was not delivered")
	}
	select {
	case message := <-captured:
		for _, expected := range []string{"no-reply@public.example.test", "@public.example.test>", "fqdn=3Dpublic.example.test", "http://public.example.test"} {
			if !strings.Contains(message, expected) {
				t.Errorf("operator email lacks resolved FQDN value %q: %s", expected, message)
			}
		}
		if strings.Contains(message, "operator-reference.invalid") {
			t.Errorf("operator-reference-only FQDN leaked into email: %s", message)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("operator email was not delivered through SMTP")
	}
}

func TestSecurityAlertNotificationDeliveryAndSuppression(t *testing.T) {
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
	configDir := t.TempDir()
	paths.Init(configDir, configDir)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	if err := os.MkdirAll(filepath.Join(configDir, "template", "email"), 0700); err != nil {
		t.Fatal(err)
	}

	cfg := &config.ServerConfig{}
	cfg.Server.FQDN = "wordlist.example.test"
	t.Setenv("DOMAIN", "wordlist.example.test")
	cfg.Server.Contact.Admin.Email = "operator@example.test"
	cfg.Server.Branding.Title = "wordList"
	cfg.Server.Notifications.Email.From.Email = "alerts@example.test"
	cfg.Server.Notifications.Email.Events.SecurityAlert = true
	cfg.Server.Notifications.Email.Events.SchedulerError = true
	cfg.Server.Security.AbuseDetection.AutoAlert = true
	cfg.Server.Maintenance.Notify.OnExit = true
	addr, _, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(strings.Split(listener.Addr().String(), ":")[1], "%d", &port); err != nil {
		t.Fatal(err)
	}
	mailer := email.NewManager(email.Config{Host: addr, Port: port, TLS: email.TLSNone, Timeout: time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := mailer.Reconfigure(ctx, email.Config{Host: addr, Port: port, TLS: email.TLSNone, Timeout: time.Second}); err != nil {
		t.Fatalf("SMTP readiness check: %v", err)
	}

	reloaded := *cfg
	reloaded.Server.Security.AbuseDetection.AutoAlert = false
	cfg.ApplyReload(&reloaded)
	sender := securityAlertSender(cfg, mailer)
	sender(server.SecurityAlert{Event: "abuse.request_flood", IP: "192.0.2.4", Details: "flood threshold exceeded"})
	select {
	case message := <-captured:
		t.Fatalf("disabled alert was delivered: %s", message)
	case <-time.After(100 * time.Millisecond):
	}
	sender(server.SecurityAlert{Event: "Database integrity anomaly", Details: "foreign-key check failed"})
	select {
	case message := <-captured:
		for _, expected := range []string{"operator@example.test", "Database integrity anomaly", "foreign-key check failed"} {
			if !strings.Contains(message, expected) {
				t.Errorf("database-integrity alert lacks %q: %s", expected, message)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("database-integrity alert was suppressed by the abuse auto-alert setting")
	}
	reloaded = *cfg
	reloaded.Server.Security.AbuseDetection.AutoAlert = true
	cfg.ApplyReload(&reloaded)
	sender(server.SecurityAlert{Event: "abuse.request_flood", IP: "192.0.2.4", Details: "flood threshold exceeded"})
	select {
	case message := <-captured:
		for _, expected := range []string{"operator@example.test", "abuse.request_flood", "192.0.2.4", "flood threshold exceeded"} {
			if !strings.Contains(message, expected) {
				t.Errorf("delivered alert lacks %q: %s", expected, message)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("enabled security alert was not delivered through SMTP")
	}
	reloaded = *cfg
	reloaded.Server.Security.AbuseDetection.AutoAlert = false
	reloaded.Server.Notifications.Email.Events.SecurityAlert = false
	reloaded.Server.Notifications.Email.Events.IPBlocked = false
	cfg.ApplyReload(&reloaded)
	sender(server.SecurityAlert{Event: "IP blocked", IP: "192.0.2.5", Details: "configured block"})
	select {
	case message := <-captured:
		t.Fatalf("disabled IP-block alert was delivered: %s", message)
	case <-time.After(100 * time.Millisecond):
	}
	reloaded = *cfg
	reloaded.Server.Notifications.Email.Events.IPBlocked = true
	cfg.ApplyReload(&reloaded)
	sender(server.SecurityAlert{Event: "IP blocked", IP: "192.0.2.5", Details: "configured block"})
	select {
	case message := <-captured:
		for _, expected := range []string{"operator@example.test", "IP blocked", "192.0.2.5", "configured block"} {
			if !strings.Contains(message, expected) {
				t.Errorf("delivered IP-block alert lacks %q: %s", expected, message)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("enabled IP-block alert was not delivered through SMTP")
	}
	reloaded = *cfg
	reloaded.Server.Security.AbuseDetection.AutoAlert = false
	reloaded.Server.Notifications.Email.Events.SecurityAlert = false
	cfg.ApplyReload(&reloaded)
	issues := []audit.IntegrityIssue{{File: "/var/log/wordList/audit.log", Line: 8, Reason: "anchor_mismatch"}}
	notifyAuditChainBroken(cfg, mailer, issues)
	select {
	case message := <-captured:
		t.Fatalf("disabled audit-integrity alert was delivered: %s", message)
	case <-time.After(100 * time.Millisecond):
	}
	reloaded = *cfg
	reloaded.Server.Security.AbuseDetection.AutoAlert = false
	reloaded.Server.Notifications.Email.Events.SecurityAlert = true
	cfg.ApplyReload(&reloaded)
	notifyAuditChainBroken(cfg, mailer, issues)
	select {
	case message := <-captured:
		for _, expected := range []string{"Audit log integrity failure", "audit.log:8", "anchor_mismatch"} {
			if !strings.Contains(message, expected) {
				t.Errorf("audit-integrity alert lacks %q: %s", expected, message)
			}
		}
		if strings.Contains(message, "/var/log/wordList") {
			t.Errorf("audit-integrity alert exposed the absolute path: %s", message)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("audit-integrity notification was not delivered through SMTP")
	}
	if !sendOperatorEmail(cfg, mailer, true, "security_alert", map[string]string{
		"event": "abuse.request_flood", "ip": "192.0.2.4", "details": "delivery status check",
	}) {
		t.Fatal("successful SMTP delivery was reported as failed")
	}
	select {
	case message := <-captured:
		if !strings.Contains(message, "delivery status check") {
			t.Errorf("delivery status check message = %q", message)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("delivery status check email was not received")
	}
	failureCtx, failureCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer failureCancel()
	schedulerFailureHandlerContext(cfg, mailer)(failureCtx, "database_check", errors.New("temporary database probe failure"), time.Now().Add(time.Minute), false)
	select {
	case message := <-captured:
		for _, expected := range []string{"operator@example.test", "database_check", "temporary database probe failure"} {
			if !strings.Contains(message, expected) {
				t.Errorf("retry-attempt failure notification lacks %q: %s", expected, message)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("configured scheduler failure notification was not delivered before retry")
	}
	if err := writeMaintenanceRecoveryNotice(configDir, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	notifyMaintenanceRecoveredFromPreviousRun(cfg, mailer, configDir)
	select {
	case message := <-captured:
		for _, expected := range []string{"Maintenance Recovered", "normal operation", "operator restart"} {
			if !strings.Contains(message, expected) {
				t.Errorf("maintenance recovery email lacks %q: %s", expected, message)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("maintenance recovery email was not delivered through SMTP")
	}
	if _, err := os.Lstat(filepath.Join(configDir, maintenanceRecoveryNoticeFile)); !os.IsNotExist(err) {
		t.Fatalf("sent maintenance recovery notice was not removed: %v", err)
	}
}

func TestOperatorEmailDeliveryFailureDoesNotLogSMTPError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go serveTestSMTPFailure(conn)
		}
	}()

	addr, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatal(err)
	}
	mailer := email.NewManager(email.Config{Host: addr, Port: port, TLS: email.TLSNone, Timeout: time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := mailer.Reconfigure(ctx, email.Config{Host: addr, Port: port, TLS: email.TLSNone, Timeout: time.Second}); err != nil {
		t.Fatalf("SMTP readiness check: %v", err)
	}

	previousConfig, previousData := paths.ConfigDir(), paths.DataDir()
	configDir := t.TempDir()
	paths.Init(configDir, configDir)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	cfg := &config.ServerConfig{}
	cfg.Server.Contact.Admin.Email = "operator@example.test"
	cfg.Server.FQDN = "wordlist.example.test"

	var output bytes.Buffer
	previousWriter := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previousWriter) })
	if sendOperatorEmailTemplateContext(ctx, cfg, mailer, "backup_failed", email.Template{Subject: "Failed", Body: "Body"}, nil) {
		t.Fatal("failed SMTP delivery reported success")
	}
	if strings.Contains(output.String(), "smtp-private-response") || !strings.Contains(output.String(), "backup_failed email delivery failed") {
		t.Fatalf("SMTP delivery log is not safely generic: %q", output.String())
	}
}

func serveTestSMTP(conn net.Conn, captured chan<- string) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	write := func(reply string) { _, _ = fmt.Fprintln(conn, reply) }
	write("220 localhost ESMTP")
	var data strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(strings.ToUpper(command), "EHLO "):
			write("250 localhost")
		case strings.HasPrefix(strings.ToUpper(command), "HELO "):
			write("250 localhost")
		case strings.HasPrefix(strings.ToUpper(command), "MAIL FROM:"):
			write("250 sender ok")
		case strings.HasPrefix(strings.ToUpper(command), "RCPT TO:"):
			write("250 recipient ok")
		case strings.EqualFold(command, "DATA"):
			write("354 end with dot")
			for {
				bodyLine, readErr := reader.ReadString('\n')
				if readErr != nil {
					return
				}
				if strings.TrimSpace(bodyLine) == "." {
					break
				}
				data.WriteString(bodyLine)
			}
			select {
			case captured <- data.String():
			default:
			}
			write("250 queued")
		case strings.EqualFold(command, "QUIT"):
			write("221 goodbye")
			return
		default:
			write("250 ok")
		}
	}
}

func serveTestSMTPFailure(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	write := func(reply string) { _, _ = fmt.Fprintln(conn, reply) }
	write("220 localhost ESMTP")
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(strings.ToUpper(command), "EHLO "), strings.HasPrefix(strings.ToUpper(command), "HELO "):
			write("250 localhost")
		case strings.HasPrefix(strings.ToUpper(command), "MAIL FROM:"), strings.HasPrefix(strings.ToUpper(command), "RCPT TO:"):
			write("250 accepted")
		case strings.EqualFold(command, "DATA"):
			write("354 end with dot")
			for {
				bodyLine, readErr := reader.ReadString('\n')
				if readErr != nil || strings.TrimSpace(bodyLine) == "." {
					break
				}
			}
			write("550 smtp-private-response")
		case strings.EqualFold(command, "QUIT"):
			write("221 goodbye")
			return
		default:
			write("250 ok")
		}
	}
}
