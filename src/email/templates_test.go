package email

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedEmailTemplatesValidateAndRender(t *testing.T) {
	names := TemplateNames()
	if len(names) != 26 {
		t.Fatalf("TemplateNames() returned %d templates: %v", len(names), names)
	}
	for _, name := range names {
		template, err := LoadTemplate("", name)
		if err != nil {
			t.Errorf("LoadTemplate(%q): %v", name, err)
			continue
		}
		subject, body := template.Render(map[string]string{"app_name": "WordList", "fqdn": "example.test", "app_url": "https://example.test", "health_url": "https://example.test/health", "attempts": "5", "elapsed": "5m", "subject": "Localized subject", "translated_body": "Localized message", "since": "now", "replayed": "2", "conflicts": "0", "duration": "1m"})
		if subject == "" || strings.TrimSpace(body) == "" {
			t.Errorf("%q rendered empty content", name)
		}
	}
}

func TestEmbeddedEmailTemplatesUseLocalizedContentPlaceholders(t *testing.T) {
	for _, name := range TemplateNames() {
		template, err := LoadTemplate("", name)
		if err != nil {
			t.Fatalf("LoadTemplate(%q): %v", name, err)
		}
		if template.IsCustom() || template.Subject != "{subject}" || template.Body != "{translated_body}" {
			t.Errorf("embedded template %q = %#v, want translation placeholders", name, template)
		}
	}
}

func TestParseTemplateRejectsInvalidAndUnknownVariable(t *testing.T) {
	for _, source := range []string{
		"Subject: \n---\nbody",
		"Subject: test\n---\n  ",
		"Subject: test\n---\n{unknown_value}",
		"bad header\n---\nbody",
	} {
		if _, err := ParseTemplate(source); err == nil {
			t.Errorf("ParseTemplate(%q) succeeded", source)
		}
	}
	if _, err := ParseTemplate("Subject: {app_nam}\n---\nbody"); err == nil || !strings.Contains(err.Error(), "Did you mean {app_name}?") {
		t.Fatalf("unknown variable suggestion = %v", err)
	}
}

func TestValidateTemplateOverridesReportsAllErrors(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "test.txt"), []byte("Subject: {unknown}\n---\nbody\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "other.txt"), []byte("Subject: x\n---\ny\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "backup.txt")
	if err := os.WriteFile(target, []byte("Subject: x\n---\ny\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "backup_complete.txt")); err != nil {
		t.Fatal(err)
	}
	errors := ValidateTemplateOverrides(directory)
	if len(errors) != 3 {
		t.Fatalf("ValidateTemplateOverrides() returned %d errors: %v", len(errors), errors)
	}
}

func TestLoadTemplateCustomAndInvalidOverrideFallback(t *testing.T) {
	directory := t.TempDir()
	custom := filepath.Join(directory, "test.txt")
	if err := os.WriteFile(custom, []byte("Subject: Custom {app_name}\n---\nBody for {fqdn}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	template, err := LoadTemplate(directory, "test")
	if err != nil || template.Subject != "Custom {app_name}" {
		t.Fatalf("custom LoadTemplate() = %#v, %v", template, err)
	}
	if err := os.WriteFile(custom, []byte("Subject: {unknown}\n---\nbody\n"), 0600); err != nil {
		t.Fatal(err)
	}
	template, err = LoadTemplate(directory, "test")
	if err != nil || template.Subject != "{subject}" {
		t.Fatalf("invalid override fallback = %#v, %v", template, err)
	}
}
