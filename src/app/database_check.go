package app

import (
	"context"
	"log"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/server"
)

var (
	databaseURLCredentials = regexp.MustCompile(`(?i)(://[^/:@\s]+:)[^/@\s]+@`)
	databaseDSNCredentials = regexp.MustCompile(`(?i)([^\s:@]+:)[^\s@]+@(tcp|unix)\(`)
	databaseSecretValues   = regexp.MustCompile(`(?i)(password|passwd|user(?:name)?|login|token|secret|api[_-]?key)(\s*[:=]\s*)[^\s&,;]+`)
)

type databaseMonitorState struct {
	failures         int
	since            time.Time
	lastNotification time.Time
	lastError        string
}

type databaseMonitor struct {
	mu    sync.Mutex
	state databaseMonitorState
	now   func() time.Time
}

func newDatabaseMonitor() *databaseMonitor {
	return &databaseMonitor{now: time.Now}
}

func (monitor *databaseMonitor) outageSince() time.Time {
	if monitor == nil {
		return time.Time{}
	}
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	return monitor.state.since
}

func (monitor *databaseMonitor) reset() {
	if monitor == nil {
		return
	}
	monitor.mu.Lock()
	monitor.state = databaseMonitorState{}
	monitor.mu.Unlock()
}

func (monitor *databaseMonitor) observeDegraded(cfg *config.ServerConfig, mailer *email.Manager, probeErr error) {
	monitor.observeDegradedSince(cfg, mailer, probeErr, time.Time{})
}

func (monitor *databaseMonitor) observeDegradedSince(cfg *config.ServerConfig, mailer *email.Manager, probeErr error, since time.Time) {
	if monitor == nil || cfg == nil || probeErr == nil {
		return
	}
	cfg.ReadLock()
	threshold := cfg.Server.Notifications.DatabaseError.Failures
	cfg.ReadUnlock()
	if threshold < 1 {
		threshold = 3
	}
	monitor.mu.Lock()
	if monitor.state.since.IsZero() {
		if since.IsZero() {
			since = monitor.now().UTC()
		}
		monitor.state.since = since.UTC()
	}
	if monitor.state.lastNotification.IsZero() && monitor.state.failures < threshold-1 {
		monitor.state.failures = threshold - 1
	}
	monitor.mu.Unlock()
	monitor.observe(cfg, mailer, probeErr)
}

func (monitor *databaseMonitor) observe(cfg *config.ServerConfig, mailer *email.Manager, probeErr error) {
	cfg.ReadLock()
	settings := cfg.Server.Notifications.DatabaseError
	cfg.ReadUnlock()
	if settings.Failures < 1 {
		settings.Failures = 3
	}
	repeat, err := time.ParseDuration(settings.Repeat)
	if err != nil || repeat <= 0 {
		repeat = 24 * time.Hour
	}
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	now := monitor.now().UTC()
	if probeErr == nil {
		if !monitor.state.lastNotification.IsZero() {
			log.Printf("INFO: Database connection recovered since=%s", monitor.state.since.Format(time.RFC3339))
			server.RecordAudit(schedulerAuditEvent("database.connection_recovered", "scheduler", "info", "success", "", map[string]any{"since": monitor.state.since.Format(time.RFC3339)}))
			enqueueAdminWebhook(context.Background(), "database.connection_recovered", "Database connection recovered", "The database connection recovered.", "info")
		}
		monitor.state = databaseMonitorState{}
		return
	}
	if monitor.state.failures == 0 {
		monitor.state.since = now
	}
	monitor.state.failures++
	monitor.state.lastError = sanitizeDatabaseError(probeErr.Error())
	if !settings.Enabled {
		return
	}
	if monitor.state.failures < settings.Failures || !monitor.state.lastNotification.IsZero() && now.Sub(monitor.state.lastNotification) < repeat {
		return
	}
	monitor.state.lastNotification = now
	log.Printf("WARN: Database connection problem failures=%d since=%q error=%q", monitor.state.failures, monitor.state.since.Format(time.RFC3339), monitor.state.lastError)
	details := map[string]any{"failures": monitor.state.failures, "since": monitor.state.since.Format(time.RFC3339), "error": monitor.state.lastError}
	server.RecordAudit(schedulerAuditEvent("database.connection_problem", "scheduler", "warn", "failure", "", details))
	enqueueAdminWebhook(context.Background(), "database.connection_problem", "Database connection problem", "The application cannot connect to its database.", "warning")
	if mailer == nil || !mailer.Ready() {
		return
	}
	cfg.ReadLock()
	emailSettings := cfg.Server.Notifications.Email
	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	recipient := strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	appURL := server.BuildURL(nil, "")
	cfg.ReadUnlock()
	parsedURL, err := url.Parse(appURL)
	if err != nil || parsedURL.Hostname() == "" || recipient == "" {
		return
	}
	if appName == "" {
		appName = "wordList"
	}
	fromName := strings.TrimSpace(emailSettings.From.Name)
	if fromName == "" {
		fromName = appName
	}
	fromAddress := strings.TrimSpace(emailSettings.From.Email)
	if fromAddress == "" {
		fromAddress = "no-reply@" + parsedURL.Hostname()
	}
	template, err := email.LoadTemplate(filepath.Join(paths.ConfigDir(), "template", "email"), "database_error")
	if err != nil {
		log.Printf("WARN: database_error email template failed: %v", err)
		return
	}
	template = localizeOperatorEmailTemplate("database_error", operatorEmailLanguage(cfg), template)
	subject, body := template.Render(map[string]string{
		"app_name": appName, "app_url": appURL, "fqdn": parsedURL.Hostname(),
		"timestamp": now.Format(time.RFC3339), "since": monitor.state.since.Format(time.RFC3339),
		"error": monitor.state.lastError,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := mailer.Send(ctx, email.Message{
		FromName: fromName, FromEmail: fromAddress, ReplyTo: emailSettings.ReplyTo,
		To: recipient, Subject: subject, Text: body, MessageDomain: parsedURL.Hostname(),
	}); err != nil {
		log.Printf("WARN: database_error email delivery failed: %v", err)
	}
}

func sanitizeDatabaseError(value string) string {
	value = databaseURLCredentials.ReplaceAllString(value, "$1[redacted]@")
	value = databaseDSNCredentials.ReplaceAllString(value, "[redacted]@$2(")
	value = databaseSecretValues.ReplaceAllString(value, "$1$2[redacted]")
	value = strings.TrimSpace(value)
	if len(value) > 1024 {
		value = value[:1024]
	}
	if value == "" {
		return "database probe failed"
	}
	return value
}
