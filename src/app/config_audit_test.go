package app

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/server"
)

func TestConfigurationReloadAuditContainsKeysButNoValues(t *testing.T) {
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatalf("open audit logger: %v", err)
	}
	defer func() {
		server.SetAuditLogger(nil)
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	}()
	server.SetAuditLogger(logger)
	server.SetAuditCategories(true, true, true, true)
	server.SetSecurityLogConfig(config.LogFileConfig{Filename: filepath.Join(directory, "security.log"), Format: "json"})

	defer server.SetSecurityLogConfig(config.LogFileConfig{})
	recordConfigurationReload(
		[]string{"server.port", "server.security.allowlist", "server.token"},
		[]config.IPListEntry{{CIDR: "192.0.2.0/24", Description: "retired"}},
		[]config.IPListEntry{{CIDR: "198.51.100.0/24", Description: "office"}},
	)
	recordConfigurationReloadRejected()

	file, err := os.Open(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Errorf("close audit log: %v", err)
		}
	}()
	var events []audit.Entry
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var entry audit.Entry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatalf("decode audit entry: %v", err)
		}
		events = append(events, entry)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan audit log: %v", err)
	}
	if len(events) != 4 {
		t.Fatalf("audit events = %d, want 4", len(events))
	}
	changed := events[0]
	if changed.Event != "config.file_changed" || changed.Source != "config_file" || changed.Actor.Type != "system" || !reflect.DeepEqual(changed.Details["changed_keys"], []any{"server.port", "server.security.allowlist", "server.token"}) {
		t.Fatalf("configuration change event = %#v", changed)
	}
	added := events[1]
	if added.Event != "security.ip_allowlisted" || added.Source != "config_file" || added.Actor.Type != "system" || added.Details["cidr"] != "198.51.100.0/24" || added.Details["description"] != "office" {
		t.Fatalf("allowlist addition event = %#v", added)
	}
	removed := events[2]
	if removed.Event != "security.ip_allowlist_removed" || removed.Source != "config_file" || removed.Actor.Type != "system" || removed.Details["cidr"] != "192.0.2.0/24" {
		t.Fatalf("allowlist removal event = %#v", removed)
	}
	rejected := events[3]
	if rejected.Event != "config.reload_rejected" || rejected.Source != "config_file" || rejected.Actor.Type != "system" || !reflect.DeepEqual(rejected.Details["rejected_keys"], []any{}) {
		t.Fatalf("configuration rejection event = %#v", rejected)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if string(data) == "" || containsAny(string(data), "old-secret-value", "new-secret-value", "8080", "9090") {
		t.Fatal("audit log contains a configuration value")
	}
}

func containsAny(value string, values ...string) bool {
	for _, candidate := range values {
		if candidate != "" && strings.Contains(value, candidate) {
			return true
		}
	}
	return false
}

func TestComplianceStandardChangesAreAuditedWithoutValues(t *testing.T) {
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	server.SetAuditLogger(logger)
	server.SetAuditCategories(true, true, true, true)
	t.Cleanup(func() {
		server.SetAuditLogger(nil)
		server.SetSecurityLogConfig(config.LogFileConfig{})
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})
	server.SetSecurityLogConfig(config.LogFileConfig{})
	recordComplianceStandardChanges(map[string]bool{"gdpr": false, "soc2": true}, map[string]bool{"gdpr": true, "soc2": false})
	recordComplianceStandardChanges(map[string]bool{"gdpr": true, "soc2": false}, map[string]bool{"gdpr": true, "soc2": false})
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var events []audit.Entry
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var entry audit.Entry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		events = append(events, entry)
	}
	if len(events) != 2 || events[0].Event != "compliance.standard_enabled" || events[0].Details["standard"] != "gdpr" || events[0].Details["enabled_by"] != "configuration" || events[1].Event != "compliance.standard_disabled" || events[1].Details["standard"] != "soc2" || events[1].Details["disabled_by"] != "configuration" {
		t.Fatalf("compliance standard audit events = %#v", events)
	}
}
