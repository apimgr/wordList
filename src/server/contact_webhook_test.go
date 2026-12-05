package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestWebhookEventPayloadUsesCanonicalKeys(t *testing.T) {
	payload, err := json.Marshal(WebhookEvent{Role: "security", Event: "security.report_received", Subject: "Report received", Body: "Summary only", Severity: "warning", Timestamp: "2026-01-15T10:30:00Z", TrackingID: "track-id"})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"role", "event", "subject", "body", "severity", "timestamp", "tracking_id"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("missing canonical webhook payload key %q", key)
		}
	}
}

func TestContactWebhookRoleFallbacks(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Contact.Admin.Webhooks = map[string]string{"generic": "https://hooks.example.test/admin"}
	cfg.Server.Contact.General.Webhooks = map[string]string{"slack": "https://hooks.example.test/general"}
	if got := resolvedWebhookRole(cfg, "privacy"); got != "general" {
		t.Fatalf("privacy webhook role = %q, want general", got)
	}
	if got := resolvedWebhookRole(cfg, "security"); got != "admin" {
		t.Fatalf("security webhook role = %q, want admin", got)
	}
	cfg.Server.Contact.Abuse.Webhooks = map[string]string{"discord": "https://hooks.example.test/abuse"}
	if got := resolvedWebhookRole(cfg, "abuse"); got != "abuse" {
		t.Fatalf("abuse webhook role = %q, want abuse", got)
	}
}

func TestWebhookIDIsVersionSeven(t *testing.T) {
	id, err := newWebhookID(time.Date(2026, 1, 15, 10, 30, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 36 || id[14] != '7' || !strings.Contains(id, "-") {
		t.Fatalf("invalid UUID v7: %q", id)
	}
}
