package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/paths"
)

func TestOwnerExportContainsMetadataOnlyAndDeletionRemovesOwner(t *testing.T) {
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ownerID, primary, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	linked, _, err := store.CreateLinkedToken(ctx, key, ownerID, "MCP client", nil, 25, "read")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := store.ListOperatorOwnerTokens(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	var ownerEntry database.OperatorOwnerToken
	for _, entry := range entries {
		if entry.OwnerID == ownerID && entry.ID == linked.ID {
			ownerEntry = entry
		}
		serialized, marshalErr := json.Marshal(entry)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if strings.Contains(string(serialized), primary) {
			t.Fatal("operator token metadata exposed the raw primary token")
		}
	}
	if ownerEntry.ID == "" {
		t.Fatal("linked token metadata was not listed")
	}
	output := filepath.Join(t.TempDir(), "owner-export.json")
	cfg := &config.ServerConfig{Secrets: config.SecretsConfig{EncryptionKey: key}}
	if err := exportOwnerData(store, cfg, ownerEntry, output, "en"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("owner export mode = %v, %v; want 0600", info, err)
	}
	body, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var exported ownerDataExport
	if err := json.Unmarshal(body, &exported); err != nil {
		t.Fatal(err)
	}
	if exported.Format != 1 || exported.Owner.ID != ownerID || len(exported.Tokens) != 2 || len(exported.Resources) != 0 {
		t.Fatalf("owner export metadata = %#v", exported)
	}
	primaryHash := sha256.Sum256([]byte(primary))
	if strings.Contains(string(body), primary) || strings.Contains(string(body), hex.EncodeToString(primaryHash[:])) {
		t.Fatal("owner export included a raw token or token hash")
	}
	stdoutExport := captureStdout(t, func() {
		if err := exportOwnerData(store, cfg, ownerEntry, "-", "en"); err != nil {
			t.Fatal(err)
		}
	})
	if !json.Valid([]byte(stdoutExport)) {
		t.Fatalf("stdout export is not a standalone JSON document: %q", stdoutExport)
	}
	if err := deleteOwnerData(store, ownerEntry, true, "en"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Owner(ctx, ownerID); err == nil {
		t.Fatal("owner remained after data deletion")
	}
}

func TestOperatorTokenAuditIncludesSourceAndDeletionCounts(t *testing.T) {
	token := database.OperatorOwnerToken{OwnerToken: database.OwnerToken{OwnerID: "owner-id", ID: "token-id"}, DisplayPrefix: "own_abcd"}
	ownerEvent := operatorTokenAudit("token.revoked", token, "owner", 3, "cli")
	if ownerEvent.Source != "cli" || ownerEvent.Details["source"] != "cli" || ownerEvent.Details["scope"] != "owner" || ownerEvent.Details["tokens_deleted"] != int64(3) || ownerEvent.Details["resources_deleted"] != 0 {
		t.Fatalf("owner revocation audit event = %#v", ownerEvent)
	}
	linkedEvent := operatorTokenAudit("token.revoked", token, "linked", 1, "cli")
	if linkedEvent.Details["source"] != "cli" || linkedEvent.Details["scope"] != "linked" || linkedEvent.Details["token_id"] != "token-id" || linkedEvent.Details["token_prefix_sha256"] == "own_abcd" {
		t.Fatalf("linked-token revocation audit event = %#v", linkedEvent)
	}
}

func TestComplianceReportIncludesCountsAndAuditIntegrity(t *testing.T) {
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"compliance.data_export_completed", "compliance.data_deletion_completed"} {
		if _, err := logger.Append(audit.Event{Event: name, Category: "security", Severity: "info", Actor: audit.Actor{Type: "system"}, Result: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	events, err := recentComplianceEvents(directory, time.Now().UTC().Add(-30*24*time.Hour))
	if err != nil || events["compliance.data_export_completed"] != 1 || events["compliance.data_deletion_completed"] != 1 {
		t.Fatalf("recent compliance events = %#v, %v", events, err)
	}
	cfg := &config.ServerConfig{}
	cfg.Server.Privacy.Retention.Period = "365 days"
	output := captureStdout(t, func() {
		if err := printComplianceReport(cfg, 2, 3, 4, 2, nil, "none", events, "en"); err != nil {
			t.Fatal(err)
		}
	})
	for _, expected := range []string{"Compliance report", "gdpr: disabled", "2 owners", "0 resources", "3 active tokens", "4 open security reports", "intact (2 entries)", "compliance.data_export_completed: 1"} {
		if !strings.Contains(output, expected) {
			t.Errorf("compliance report %q missing %q", output, expected)
		}
	}
}

func TestMaintenanceDataCommandUsage(t *testing.T) {
	if err := handleTokenMaintenance(nil, "en"); err == nil {
		t.Fatal("empty token command succeeded")
	}
	if err := handleDataMaintenance(nil, "en"); err == nil {
		t.Fatal("empty data command succeeded")
	}
	if err := handleComplianceMaintenance(nil, "en"); err == nil {
		t.Fatal("empty compliance command succeeded")
	}
}

func TestOperatorMaintenanceCommandsUseConfiguredPaths(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("operator maintenance command integration requires root")
	}
	previousConfig, previousData := paths.ConfigDir(), paths.DataDir()
	root := t.TempDir()
	configDir, dataDir := filepath.Join(root, "config"), filepath.Join(root, "data")
	paths.Init(configDir, dataDir)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("DATA_DIR", dataDir)
	t.Setenv("DATABASE_DIR", filepath.Join(dataDir, "db"))
	t.Setenv("LOG_DIR", filepath.Join(root, "log"))
	t.Setenv("BACKUP_DIR", filepath.Join(root, "backups"))
	cfg, err := config.LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(paths.DatabaseDir(), "server.db")
	store, err := database.OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	ownerID, token, err := store.CreateOwnerToken(context.Background(), cfg.Secrets.EncryptionKey)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	linked, linkedValue, err := store.CreateLinkedToken(context.Background(), cfg.Secrets.EncryptionKey, ownerID, "operator test", nil, 25, "read")
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	prefix := token[:8]
	listing := captureStdout(t, func() {
		if err := handleTokenMaintenance([]string{"list"}, "en"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(listing, prefix) || !strings.Contains(listing, ownerID) || strings.Contains(listing, token) {
		t.Fatalf("operator token list exposed incorrect data: %q", listing)
	}
	output := filepath.Join(root, "owner-export.json")
	if err := handleDataMaintenance([]string{"export", "--owner", prefix, "--output", output}, "en"); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(output)
	if err != nil || strings.Contains(string(body), token) {
		t.Fatalf("operator data export read error=%v or contains a raw token", err)
	}
	complianceReport := captureStdout(t, func() {
		if err := handleComplianceMaintenance([]string{"report"}, "en"); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(complianceReport, "1 owners") || !strings.Contains(complianceReport, "2 active tokens") || !strings.Contains(complianceReport, "Compliance report") {
		t.Fatalf("operator compliance report omitted expected database state: %q", complianceReport)
	}
	if err := handleTokenMaintenance([]string{"revoke", linkedValue[:8], "--yes"}, "en"); err != nil {
		t.Fatal(err)
	}
	store, err = database.OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := store.ListOwnerTokens(context.Background(), ownerID)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 2 || tokens[1].ID != linked.ID || tokens[1].Status != "revoked" {
		t.Fatalf("linked-token revocation state = %#v", tokens)
	}
	if err := handleTokenMaintenance([]string{"revoke", prefix, "--yes"}, "en"); err != nil {
		t.Fatal(err)
	}
	store, err = database.OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Owner(context.Background(), ownerID); err == nil {
		_ = store.Close()
		t.Fatal("primary-token revocation left the owner present")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLatestBackupTimeIncludesEncryptedIncrementals(t *testing.T) {
	directory := t.TempDir()
	older := filepath.Join(directory, "wordList_backup_2026-01-01.tar.gz")
	newer := filepath.Join(directory, "wordList-daily.tar.gz.enc")
	unrelated := filepath.Join(directory, "other-daily.tar.gz")
	for _, path := range []string{older, newer, unrelated} {
		if err := os.WriteFile(path, []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	olderTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newerTime := olderTime.Add(24 * time.Hour)
	if err := os.Chtimes(older, olderTime, olderTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newer, newerTime, newerTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(unrelated, newerTime.Add(24*time.Hour), newerTime.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, found, err := latestBackupTime(directory)
	if err != nil || !found || !got.Equal(newerTime) {
		t.Fatalf("latestBackupTime() = %s, %t, %v; want %s", got, found, err, newerTime)
	}
}
