package app

import (
	"sort"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/server"
)

func recordConfigurationReload(changedKeys []string, previousAllowlist, nextAllowlist []config.IPListEntry) {
	server.RecordAudit(audit.Event{
		Event: "config.file_changed", Category: "configuration", Severity: "info",
		Actor: audit.Actor{Type: "system"}, Result: "success", Source: "config_file",
		Details: map[string]any{"changed_keys": append([]string(nil), changedKeys...)},
	})
	previousEntries := make(map[config.IPListEntry]int, len(previousAllowlist))
	for _, entry := range previousAllowlist {
		previousEntries[entry]++
	}
	for _, entry := range nextAllowlist {
		if previousEntries[entry] > 0 {
			previousEntries[entry]--
			continue
		}
		server.RecordAudit(audit.Event{
			Event: "security.ip_allowlisted", Category: "security", Severity: "info",
			Actor: audit.Actor{Type: "system"}, Result: "success", Source: "config_file",
			Details: map[string]any{"cidr": entry.CIDR, "description": entry.Description},
		})
	}
	nextEntries := make(map[config.IPListEntry]int, len(nextAllowlist))
	for _, entry := range nextAllowlist {
		nextEntries[entry]++
	}
	for _, entry := range previousAllowlist {
		if nextEntries[entry] > 0 {
			nextEntries[entry]--
			continue
		}
		server.RecordAudit(audit.Event{
			Event: "security.ip_allowlist_removed", Category: "security", Severity: "info",
			Actor: audit.Actor{Type: "system"}, Result: "success", Source: "config_file",
			Details: map[string]any{"cidr": entry.CIDR},
		})
	}
}

func recordComplianceStandardChanges(previous, current map[string]bool) {
	standards := make(map[string]struct{}, len(previous)+len(current))
	for standard := range previous {
		standards[standard] = struct{}{}
	}
	for standard := range current {
		standards[standard] = struct{}{}
	}
	ordered := make([]string, 0, len(standards))
	for standard := range standards {
		ordered = append(ordered, standard)
	}
	sort.Strings(ordered)
	for _, standard := range ordered {
		wasEnabled, isEnabled := previous[standard], current[standard]
		if wasEnabled == isEnabled {
			continue
		}
		event := "compliance.standard_disabled"
		if isEnabled {
			event = "compliance.standard_enabled"
		}
		changeKey := "disabled_by"
		if isEnabled {
			changeKey = "enabled_by"
		}
		server.RecordAudit(audit.Event{
			Event: event, Category: "security", Severity: "info",
			Actor: audit.Actor{Type: "system"}, Result: "success", Source: "config_file",
			Details: map[string]any{"standard": standard, changeKey: "configuration"},
		})
	}
}

func effectiveComplianceStandards(cfg *config.ServerConfig) map[string]bool {
	if cfg == nil {
		return nil
	}
	cfg.ReadLock()
	defer cfg.ReadUnlock()
	return cfg.ComplianceStandards()
}

func recordConfigurationReloadRejected() {
	server.RecordAudit(audit.Event{
		Event: "config.reload_rejected", Category: "configuration", Severity: "warn",
		Actor: audit.Actor{Type: "system"}, Result: "failure", Source: "config_file",
		Details: map[string]any{"rejected_keys": []string{}},
		Reason:  "configuration parsing or schema validation failed",
	})
}
