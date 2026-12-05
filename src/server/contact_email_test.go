package server

import (
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
)

func TestContactRecipientFallbacks(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Contact.Admin.Email = "admin@example.test"
	cfg.Server.Contact.General.Email = "general@example.test"
	cfg.Server.Contact.Abuse.Email = "abuse@example.test"
	cfg.Server.Contact.DPO.Email = "privacy@example.test"
	for _, test := range []struct {
		contactType string
		want        string
	}{
		{"abuse", "abuse@example.test"},
		{"dmca", "abuse@example.test"},
		{"privacy", "privacy@example.test"},
		{"security", ""},
	} {
		if got := contactRecipient(cfg, test.contactType); got != test.want {
			t.Errorf("contactRecipient(%q) = %q, want %q", test.contactType, got, test.want)
		}
	}
	cfg.Server.Contact.Abuse.Email = ""
	cfg.Server.Contact.DPO.Email = ""
	if got := contactRecipient(cfg, "abuse"); got != "general@example.test" {
		t.Fatalf("abuse fallback = %q", got)
	}
	if got := contactRecipient(cfg, "privacy"); got != "general@example.test" {
		t.Fatalf("privacy fallback = %q", got)
	}
	cfg.Server.Contact.General.Email = ""
	if got := contactRecipient(cfg, "dmca"); got != "admin@example.test" {
		t.Fatalf("admin fallback = %q", got)
	}
}

func TestPublicContactAbuseEmailNeverUsesAdminFallback(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Contact.Admin.Email = "admin@example.test"
	if got := publicContactAbuseEmail(cfg); got != "" {
		t.Fatalf("public abuse email without public recipient = %q, want empty", got)
	}
	cfg.Server.Contact.General.Email = " general@example.test "
	if got := publicContactAbuseEmail(cfg); got != "general@example.test" {
		t.Fatalf("general public abuse email = %q", got)
	}
	cfg.Server.Contact.Abuse.Email = " abuse@example.test "
	if got := publicContactAbuseEmail(cfg); got != "abuse@example.test" {
		t.Fatalf("abuse public email = %q", got)
	}
}

func TestContactChooserCopyIsTranslatedInEverySupportedLocale(t *testing.T) {
	for _, language := range i18n.Codes() {
		lead := i18n.Translate(language, "page.contact_lead")
		if lead == "page.contact_lead" {
			t.Errorf("contact lead is untranslated for %s", language)
		}
		pointer := i18n.Translate(language, "contact.abuse_pointer_email")
		if pointer == "contact.abuse_pointer_email" || !strings.Contains(pointer, "{abuse_email}") {
			t.Errorf("abuse pointer email copy is incomplete for %s: %q", language, pointer)
		}
	}
}

func TestContactEmailSubjectNamesApplicationAndContact(t *testing.T) {
	if got := contactEmailSubject("WordList", "Abuse report"); got != "[WordList contact] Abuse report" {
		t.Fatalf("contactEmailSubject() = %q", got)
	}
	if got := contactEmailSubject("", " Report "); got != "[wordList contact] Report" {
		t.Fatalf("contactEmailSubject() empty app = %q", got)
	}
}

func TestContactEmailTemplateNamesArePerContactType(t *testing.T) {
	for _, contactType := range []string{"abuse", "dmca", "privacy"} {
		got, ok := contactEmailTemplateName(contactType)
		if !ok || got != "contact_"+contactType {
			t.Errorf("contactEmailTemplateName(%q) = %q, %t", contactType, got, ok)
		}
	}
	for _, contactType := range []string{"security", "unknown", "../security"} {
		if got, ok := contactEmailTemplateName(contactType); ok || got != "" {
			t.Errorf("contactEmailTemplateName(%q) = %q, %t", contactType, got, ok)
		}
	}
}

func TestContactOperatorEmailLanguageUsesServerDefault(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.I18N.DefaultLanguage = "fr"
	cfg.Server.I18N.AvailableLanguages = []string{"en", "fr"}
	if got := contactOperatorEmailLanguage(cfg); got != "fr" {
		t.Fatalf("contact operator language = %q, want fr", got)
	}
	cfg.Server.I18N.DefaultLanguage = "ar"
	if got := contactOperatorEmailLanguage(cfg); got != "en" {
		t.Fatalf("unavailable contact operator language = %q, want en", got)
	}
}
