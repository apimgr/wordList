package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/backup"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/server"
)

func schedulerAuditEvent(event, category, severity, result, reason string, details map[string]any) audit.Event {
	return audit.Event{
		Event: event, Category: category, Severity: severity, Actor: audit.Actor{Type: "system"},
		Result: result, Reason: reason, Source: "scheduler", Details: details,
	}
}

func schedulerFailureHandler(cfg *config.ServerConfig, mailer *email.Manager) func(string, error, time.Time, bool) {
	return func(taskName string, taskErr error, nextRun time.Time, terminal bool) {
		schedulerFailureHandlerContext(cfg, mailer)(context.Background(), taskName, taskErr, nextRun, terminal)
	}
}

func schedulerFailureHandlerContext(cfg *config.ServerConfig, mailer *email.Manager) func(context.Context, string, error, time.Time, bool) {
	return func(ctx context.Context, taskName string, taskErr error, nextRun time.Time, _ bool) {
		errorText := sanitizeDatabaseError(taskErr.Error())
		backupFailure := strings.HasPrefix(taskName, "backup_")
		eventName, category, severity, record := schedulerFailureAuditEvent(taskName, taskErr)
		if record {
			server.RecordAudit(schedulerAuditEvent(eventName, category, severity, "failure", "task_failed", map[string]any{
				"task_name": taskName, "error": errorText, "next_run": nextRun.UTC().Format(time.RFC3339),
			}))
		}
		if backupFailure {
			enqueueAdminWebhook(ctx, "backup.failed", "Scheduled backup failed", "A scheduled backup failed. Review the server logs for details.", "critical")
		} else {
			enqueueAdminWebhook(ctx, "scheduler.task_failed", "Scheduled task failed", "A scheduled task failed. Review the server logs for details.", "critical")
		}
		emailEnabled, selectedTemplate := schedulerFailureNotification(cfg, taskName, backupFailure)
		sendOperatorEmailContext(ctx, cfg, mailer, emailEnabled, selectedTemplate, map[string]string{
			"task_name": taskName, "error": errorText, "next_run": nextRun.UTC().Format(time.RFC3339),
		})
	}
}

type backupAuditReportedError struct {
	err error
}

func (err *backupAuditReportedError) Error() string { return err.err.Error() }

func (err *backupAuditReportedError) Unwrap() error { return err.err }

func observeBackupFailureAudit(options *backup.Options) func(error) error {
	reported := &atomic.Bool{}
	previousAudit := options.Audit
	options.Audit = func(event string, fields map[string]any) {
		if event == "backup.failed" || event == "backup.password_unreadable" {
			reported.Store(true)
		}
		if previousAudit != nil {
			previousAudit(event, fields)
		}
	}
	return func(err error) error {
		if err != nil && reported.Load() {
			return &backupAuditReportedError{err: err}
		}
		return err
	}
}

func schedulerFailureAuditEvent(taskName string, taskErr error) (event, category, severity string, record bool) {
	if strings.HasPrefix(taskName, "backup_") {
		var reported *backupAuditReportedError
		if errors.As(taskErr, &reported) {
			return "", "", "", false
		}
		return "backup.failed", "backup", "error", true
	}
	return "scheduler.task_failed", "scheduler", "error", true
}

func schedulerFailureNotification(cfg *config.ServerConfig, taskName string, backupFailure bool) (bool, string) {
	if cfg == nil || taskName == "ssl_renewal" {
		return false, ""
	}
	cfg.ReadLock()
	defer cfg.ReadUnlock()
	if backupFailure {
		return cfg.Server.Notifications.Email.Events.BackupFailed, "backup_failed"
	}
	return cfg.Server.Notifications.Email.Events.SchedulerError, "scheduler_error"
}

func notifyBackupComplete(cfg *config.ServerConfig, mailer *email.Manager, filename string, size int64) {
	_ = notifyBackupCompleteContext(context.Background(), cfg, mailer, filename, size)
}

func notifyBackupCompleteContext(ctx context.Context, cfg *config.ServerConfig, mailer *email.Manager, filename string, size int64) error {
	if ctx == nil {
		return fmt.Errorf("backup notification context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	server.RecordAudit(schedulerAuditEvent("backup.completed", "backup", "info", "success", "", map[string]any{"filename": filepath.Base(filename), "size_bytes": size}))
	enqueueAdminWebhook(ctx, "backup.completed", "Backup completed", "A server backup completed successfully.", "info")
	cfg.ReadLock()
	enabled := cfg.Server.Notifications.Email.Events.BackupComplete
	cfg.ReadUnlock()
	sendOperatorEmailContext(ctx, cfg, mailer, enabled, "backup_complete", map[string]string{
		"filename": filepath.Base(filename), "size": fmt.Sprintf("%d bytes", size),
	})
	return ctx.Err()
}

func notifySecurityAlert(cfg *config.ServerConfig, mailer *email.Manager, alert server.SecurityAlert) {
	if cfg == nil {
		return
	}
	cfg.ReadLock()
	enabled := false
	if alert.Event == "IP blocked" {
		enabled = cfg.Server.Notifications.Email.Events.IPBlocked
	} else if isAbuseDetectionAlert(alert.Event) {
		enabled = cfg.Server.Security.AbuseDetection.AutoAlert && cfg.Server.Notifications.Email.Events.SecurityAlert
	} else {
		enabled = cfg.Server.Notifications.Email.Events.SecurityAlert
	}
	cfg.ReadUnlock()
	event := "security.alert"
	if alert.Event == "IP blocked" {
		event = "security.ip_blocked"
	}
	enqueueAdminWebhook(context.Background(), event, "Security alert", "A security event was recorded. Review the server audit log for details.", "warning")
	if enabled {
		go sendOperatorEmail(cfg, mailer, true, "security_alert", map[string]string{
			"event": alert.Event, "ip": alert.IP, "details": alert.Details,
		})
	}
}

func isAbuseDetectionAlert(event string) bool {
	event = strings.ToLower(strings.TrimSpace(event))
	return strings.Contains(event, "abuse") || strings.Contains(event, "flood")
}

func notifyAuditChainBroken(cfg *config.ServerConfig, mailer *email.Manager, issues []audit.IntegrityIssue) {
	if cfg == nil || len(issues) == 0 {
		return
	}
	details := make([]string, 0, len(issues))
	for _, issue := range issues {
		file := filepath.Base(strings.TrimSpace(issue.File))
		if file == "" || file == "." {
			file = "audit log"
		}
		reason := issue.Reason
		if reason != "anchor_mismatch" && reason != "anchor_missing" {
			reason = "chain_mismatch"
		}
		if issue.Line > 0 {
			details = append(details, fmt.Sprintf("%s:%d (%s)", file, issue.Line, reason))
		} else {
			details = append(details, fmt.Sprintf("%s (%s)", file, reason))
		}
	}
	cfg.ReadLock()
	enabled := cfg.Server.Notifications.Email.Events.SecurityAlert
	cfg.ReadUnlock()
	sendOperatorEmail(cfg, mailer, enabled, "security_alert", map[string]string{
		"event": "Audit log integrity failure", "ip": "", "details": strings.Join(details, "; "),
	})
}

func enqueueAdminWebhook(parent context.Context, event, subject, body, severity string) bool {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	err := server.EnqueueWebhookEvent(ctx, server.WebhookEvent{
		Role: "admin", Event: event, Subject: subject, Body: body, Severity: severity,
		Timestamp: time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
	})
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		log.Printf("WARN: unable to queue admin webhook event=%q", event)
	}
	return err == nil
}

func securityAlertSender(cfg *config.ServerConfig, mailer *email.Manager) func(server.SecurityAlert) {
	return func(alert server.SecurityAlert) { notifySecurityAlert(cfg, mailer, alert) }
}

func sendOperatorEmail(cfg *config.ServerConfig, mailer *email.Manager, enabled bool, templateName string, values map[string]string) bool {
	return sendOperatorEmailWithTimeout(cfg, mailer, enabled, templateName, values, 20*time.Second)
}

func sendOperatorEmailWithTimeout(cfg *config.ServerConfig, mailer *email.Manager, enabled bool, templateName string, values map[string]string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return sendOperatorEmailContext(ctx, cfg, mailer, enabled, templateName, values)
}

func sendOperatorEmailContext(ctx context.Context, cfg *config.ServerConfig, mailer *email.Manager, enabled bool, templateName string, values map[string]string) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	if cfg == nil || mailer == nil || !mailer.Ready() || !enabled {
		return false
	}
	template, err := email.LoadTemplate(filepath.Join(paths.ConfigDir(), "template", "email"), templateName)
	if err != nil {
		log.Printf("WARN: %s email template failed: %v", templateName, err)
		return false
	}
	return sendOperatorEmailTemplateContext(ctx, cfg, mailer, templateName, template, values)
}

func sendOperatorEmailTemplate(cfg *config.ServerConfig, mailer *email.Manager, templateName string, template email.Template, values map[string]string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return sendOperatorEmailTemplateContext(ctx, cfg, mailer, templateName, template, values)
}

func sendOperatorEmailTemplateContext(ctx context.Context, cfg *config.ServerConfig, mailer *email.Manager, templateName string, template email.Template, values map[string]string) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	if cfg == nil || mailer == nil || !mailer.Ready() {
		return false
	}
	cfg.ReadLock()
	settings := cfg.Server.Notifications.Email
	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	recipient := strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	appURL := server.BuildURL(nil, "")
	cfg.ReadUnlock()
	if recipient == "" {
		return false
	}
	parsedURL, err := url.Parse(appURL)
	if err != nil || parsedURL.Hostname() == "" {
		return false
	}
	fqdn := parsedURL.Hostname()
	if appName == "" {
		appName = "wordList"
	}
	template = localizeOperatorEmailTemplate(templateName, operatorEmailLanguage(cfg), template)
	fromName, fromAddress := strings.TrimSpace(settings.From.Name), strings.TrimSpace(settings.From.Email)
	if fromName == "" {
		fromName = appName
	}
	if fromAddress == "" {
		fromAddress = "no-reply@" + fqdn
	}
	messageValues := map[string]string{
		"app_name": appName, "app_url": appURL, "fqdn": fqdn,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	for key, value := range values {
		messageValues[key] = value
	}
	subject, body := template.Render(messageValues)
	if err := mailer.Send(ctx, email.Message{
		FromName: fromName, FromEmail: fromAddress, ReplyTo: settings.ReplyTo,
		To: recipient, Subject: subject, Text: body, MessageDomain: fqdn,
	}); err != nil {
		log.Printf("WARN: %s email delivery failed", templateName)
		return false
	}
	return true
}

func operatorEmailLanguage(cfg *config.ServerConfig) string {
	if cfg == nil {
		return "en"
	}
	cfg.ReadLock()
	language := strings.ToLower(strings.TrimSpace(cfg.Server.I18N.DefaultLanguage))
	available := false
	for _, code := range cfg.Server.I18N.AvailableLanguages {
		if strings.EqualFold(strings.TrimSpace(code), language) {
			available = true
			break
		}
	}
	cfg.ReadUnlock()
	if !available || !i18n.IsSupported(language) {
		return "en"
	}
	return language
}

func localizeOperatorEmailTemplate(name, language string, template email.Template) email.Template {
	if template.IsCustom() {
		return template
	}
	subjectKey := "email.templates." + name + "_subject"
	bodyKey := "email.templates." + name + "_body"
	if name == "startup" || name == "shutdown" {
		subjectKey = "email." + name + "_subject"
		bodyKey = "email." + name + "_body"
	}
	subject := i18n.Translate(language, subjectKey)
	body := i18n.Translate(language, bodyKey)
	if subject == subjectKey && body == bodyKey {
		return template
	}
	if subject == subjectKey {
		subject = template.Subject
	}
	if body == bodyKey {
		body = template.Body
	}
	return email.Template{Subject: subject, Body: body}
}
