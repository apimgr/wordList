package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/paths"
)

func TestSecretRotationAuditRecordsCorrectGracePeriod(t *testing.T) {
	previousConfig, previousData := paths.ConfigDir(), paths.DataDir()
	root := t.TempDir()
	paths.Init(root, root)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	cfg := &config.ServerConfig{}
	cfg.Server.Logs.Audit = config.AuditLogConfig{Enabled: true, Filename: "audit.log", Format: "json", Rotate: "daily", Keep: "none"}
	tests := []struct {
		event  string
		reason string
		days   float64
	}{
		{event: "security.encryption_key_rotated", reason: "operator-requested encryption key rotation", days: 30},
		{event: "security.installation_secret_rotated", reason: "operator-requested installation secret rotation", days: 7},
	}
	for _, test := range tests {
		if err := appendSecretRotationAudit(cfg, test.event); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Join(paths.LogDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		Event string `json:"event"`
		Actor struct {
			IP string `json:"ip"`
		} `json:"actor"`
		Source  string         `json:"source"`
		Details map[string]any `json:"details"`
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var entry struct {
			Event string `json:"event"`
			Actor struct {
				IP string `json:"ip"`
			} `json:"actor"`
			Source  string         `json:"source"`
			Details map[string]any `json:"details"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode audit entry: %v", err)
		}
		entries = append(entries, entry)
	}
	if len(entries) != len(tests) {
		t.Fatalf("audit entries = %d; want %d", len(entries), len(tests))
	}
	for index, test := range tests {
		if entries[index].Event != test.event || entries[index].Actor.IP != "local" || entries[index].Source != "cli" || entries[index].Details["reason"] != test.reason || entries[index].Details["grace_days"] != test.days {
			t.Errorf("audit entry %d = %#v; want event %q, reason %q, grace_days %v", index, entries[index], test.event, test.reason, test.days)
		}
	}
}
