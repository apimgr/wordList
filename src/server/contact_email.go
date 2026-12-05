package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/paths"
)

var errContactRecipientMissing = errors.New("contact recipient is not configured")

func sendContactReport(ctx context.Context, cfg *config.ServerConfig, requestURL *http.Request, mail *email.Manager, contactType string, values url.Values, _ string) error {
	role := contactType
	if role == "dmca" || role == "privacy" {
		role = "general"
	}
	templateName, ok := contactEmailTemplateName(contactType)
	if !ok {
		return errors.New("unsupported contact report type")
	}
	operatorLanguage := contactOperatorEmailLanguageForRequest(cfg, requestURL)
	webhookErr := EnqueueWebhookEvent(ctx, WebhookEvent{
		Role: role, Event: "contact." + contactType + ".received",
		Subject: i18n.Translate(operatorLanguage, "email.contact_report_subject"),
		Body: i18n.TranslateFormat(operatorLanguage, "email.contact_report_body", map[string]string{
			"report_type": i18n.Translate(operatorLanguage, "email.contact_report_type_"+contactType),
		}),
		Severity: "info", Timestamp: time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
	})
	if mail == nil || !mail.Ready() {
		if webhookErr == nil && len(configuredRoleWebhooks(cfg, role)) == 0 {
			return email.ErrUnavailable
		}
		return webhookErr
	}
	to := contactRecipient(cfg, contactType)
	if to == "" {
		return errContactRecipientMissing
	}
	publicURL := BuildURL(requestURL, "/")
	parsedURL, err := url.Parse(publicURL)
	if err != nil || parsedURL.Hostname() == "" {
		return errors.New("cannot resolve application hostname for email")
	}
	settings := cfg.Server.Notifications.Email
	appTitle := cfgSiteTitle(cfg)
	fromName := strings.TrimSpace(settings.From.Name)
	if fromName == "" {
		fromName = appTitle
	}
	fromEmail := strings.TrimSpace(settings.From.Email)
	if fromEmail == "" {
		fromEmail = "no-reply@" + parsedURL.Hostname()
	}
	fields := []string{"name", "email", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature", "request_kind", "subject", "message"}
	var body strings.Builder
	fmt.Fprintf(&body, "%s (%s)\n%s\n\n", appTitle, parsedURL.Hostname(), publicURL)
	fmt.Fprintf(&body, "%s: %s\n\n", i18n.Translate(operatorLanguage, "field.report_type"), i18n.Translate(operatorLanguage, "contact."+contactType))
	for _, field := range fields {
		value := strings.TrimSpace(values.Get(field))
		if value == "" {
			continue
		}
		if field == "good_faith" || field == "accuracy" {
			if value != "true" {
				continue
			}
			value = i18n.Translate(operatorLanguage, "contact."+field)
		}
		if field == "reason" {
			key := map[string]string{"illegal_content": "reason_illegal", "terms_violation": "reason_terms", "harassment": "reason_harassment", "malware_phishing": "reason_malware", "other": "reason_other"}[value]
			if key != "" {
				value = i18n.Translate(operatorLanguage, "contact."+key)
			}
		}
		if field == "request_kind" {
			value = i18n.Translate(operatorLanguage, "contact.request_"+value)
		}
		label := i18n.Translate(operatorLanguage, "field."+field)
		fmt.Fprintf(&body, "%s: %s\n", label, value)
	}
	messageTemplate, err := email.LoadTemplate(filepath.Join(paths.ConfigDir(), "template", "email"), templateName)
	if err != nil {
		return fmt.Errorf("load %s email template: %w", templateName, err)
	}
	subject, text := messageTemplate.Render(map[string]string{
		"app_name": appTitle, "app_url": publicURL, "fqdn": parsedURL.Hostname(), "subject": contactEmailSubject(appTitle, values.Get("subject")),
		"translated_body": body.String(), "timestamp": time.Now().UTC().Format(time.RFC3339), "notification_reply_to": strings.TrimSpace(settings.ReplyTo),
	})
	message := email.Message{
		FromName: fromName, FromEmail: fromEmail, ReplyTo: strings.TrimSpace(values.Get("email")),
		To: to, Subject: subject, Text: text, MessageDomain: parsedURL.Hostname(),
	}
	if err := mail.Send(ctx, message); err != nil {
		return fmt.Errorf("send contact report: %w", err)
	}
	return nil
}

func contactOperatorEmailLanguage(cfg *config.ServerConfig) string {
	return contactOperatorEmailLanguageForRequest(cfg, nil)
}

func contactOperatorEmailLanguageForRequest(cfg *config.ServerConfig, request *http.Request) string {
	if cfg == nil {
		return "en"
	}
	unlockConfig := requestConfigReadLock(cfg, request)
	language := strings.ToLower(strings.TrimSpace(cfg.Server.I18N.DefaultLanguage))
	available := false
	for _, code := range cfg.Server.I18N.AvailableLanguages {
		if strings.EqualFold(strings.TrimSpace(code), language) {
			available = true
			break
		}
	}
	unlockConfig()
	if !available || !i18n.IsSupported(language) {
		return "en"
	}
	return language
}

func contactEmailTemplateName(contactType string) (string, bool) {
	switch contactType {
	case "abuse", "dmca", "privacy":
		return "contact_" + contactType, true
	default:
		return "", false
	}
}

func contactEmailSubject(appName, subject string) string {
	appName = strings.TrimSpace(appName)
	if appName == "" {
		appName = "wordList"
	}
	return "[" + appName + " contact] " + strings.TrimSpace(subject)
}

func contactRecipient(cfg *config.ServerConfig, contactType string) string {
	var candidates []string
	switch contactType {
	case "abuse", "dmca":
		candidates = []string{cfg.Server.Contact.Abuse.Email, cfg.Server.Contact.General.Email, cfg.Server.Contact.Admin.Email}
	case "privacy":
		candidates = []string{cfg.Server.Contact.DPO.Email, cfg.Server.Contact.General.Email, cfg.Server.Contact.Admin.Email}
	default:
		return ""
	}
	for _, candidate := range candidates {
		if value := strings.TrimSpace(candidate); value != "" {
			return value
		}
	}
	return ""
}

func publicContactAbuseEmail(cfg *config.ServerConfig) string {
	if cfg == nil {
		return ""
	}
	for _, candidate := range []string{cfg.Server.Contact.Abuse.Email, cfg.Server.Contact.General.Email} {
		if value := strings.TrimSpace(candidate); value != "" {
			return value
		}
	}
	return ""
}
