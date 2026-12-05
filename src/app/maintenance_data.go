package app

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/apimgr/wordList/src/audit"
	commonformat "github.com/apimgr/wordList/src/common/format"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/server"
)

type ownerDataExport struct {
	Format    int                 `json:"format"`
	Owner     ownerExportMetadata `json:"owner"`
	Tokens    []tokenExport       `json:"tokens"`
	Resources []any               `json:"resources"`
}

type ownerExportMetadata struct {
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

type tokenExport struct {
	Prefix    string     `json:"prefix"`
	Kind      string     `json:"kind"`
	Name      string     `json:"name,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	LastUsed  *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Status    string     `json:"status"`
}

func handleTokenMaintenance(args []string, language string) (returnErr error) {
	if len(args) == 1 && args[0] == "list" {
		if err := authorizeSecurityMaintenance(language); err != nil {
			return err
		}
		store, cfg, err := openMaintenanceDataStore()
		if err != nil {
			return err
		}
		defer func() {
			if err := store.Close(); returnErr == nil {
				returnErr = err
			}
		}()
		if err := store.FlushOwnerActivity(context.Background()); err != nil {
			return err
		}
		entries, err := store.ListOperatorOwnerTokens(context.Background(), cfg.Secrets.EncryptionKey)
		if err != nil {
			return err
		}
		writer := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		if _, err := fmt.Fprintln(writer, i18n.Translate(language, "cli.server_token_list_header")); err != nil {
			return err
		}
		for _, entry := range entries {
			lastUsed := i18n.Translate(language, "cli.server_token_never")
			if entry.LastUsed != nil {
				lastUsed = commonformat.FormatTimeInZone(*entry.LastUsed, language, commonformat.ConfiguredTimeZone())
			}
			if _, err := fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", entry.DisplayPrefix, translateTokenKind(language, entry.Kind), entry.OwnerID, emptyDash(entry.Name), commonformat.FormatTimeInZone(entry.CreatedAt, language, commonformat.ConfiguredTimeZone()), lastUsed, translateTokenStatus(language, entry.Status)); err != nil {
				return err
			}
		}
		return writer.Flush()
	}
	if len(args) < 2 || len(args) > 3 || args[0] != "revoke" {
		return errors.New(i18n.Translate(language, "cli.server_token_usage"))
	}
	prefix, skipPrompt := args[1], false
	if len(args) == 3 {
		if args[2] != "--yes" {
			return errors.New(i18n.Translate(language, "cli.server_token_usage"))
		}
		skipPrompt = true
	}
	if err := authorizeSecurityMaintenance(language); err != nil {
		return err
	}
	store, cfg, err := openMaintenanceDataStore()
	if err != nil {
		return err
	}
	defer func() {
		if err := store.Close(); returnErr == nil {
			returnErr = err
		}
	}()
	entry, err := store.ResolveOwnerTokenPrefix(context.Background(), cfg.Secrets.EncryptionKey, prefix)
	if err != nil {
		return errors.New(i18n.Translate(language, "cli.server_token_prefix_invalid"))
	}
	if !skipPrompt {
		expected, promptKey := prefix, "cli.server_token_revoke_linked_confirm"
		if entry.Kind == "primary" {
			expected, promptKey = entry.OwnerID, "cli.server_token_revoke_owner_confirm"
		}
		if _, err := fmt.Fprint(os.Stderr, i18n.Translate(language, promptKey)); err != nil {
			return err
		}
		var answer string
		if _, err := fmt.Fscan(os.Stdin, &answer); err != nil {
			return fmt.Errorf("read revocation confirmation: %w", err)
		}
		if answer != expected {
			return errors.New(i18n.Translate(language, "cli.server_token_revoke_cancelled"))
		}
	}
	if entry.Kind == "primary" {
		tokenCount, err := store.DeleteOwner(context.Background(), entry.OwnerID)
		if err != nil {
			return err
		}
		server.RecordAudit(operatorTokenAudit("token.revoked", entry, "owner", int64(tokenCount), "cli"))
		fmt.Println(i18n.TranslateFormat(language, "cli.server_token_owner_revoked", map[string]string{"count": fmt.Sprint(tokenCount)}))
		return nil
	}
	if err := store.RevokeLinkedToken(context.Background(), entry.OwnerID, entry.ID); err != nil {
		return err
	}
	server.RecordAudit(operatorTokenAudit("token.revoked", entry, "linked", 1, "cli"))
	fmt.Println(i18n.Translate(language, "cli.server_token_linked_revoked"))
	return nil
}

func handleDataMaintenance(args []string, language string) (returnErr error) {
	if len(args) == 0 || args[0] != "export" && args[0] != "delete" {
		return errors.New(i18n.Translate(language, "cli.server_data_usage"))
	}
	command := args[0]
	prefix, outputPath, skipPrompt := "", "", false
	for index := 1; index < len(args); index++ {
		switch args[index] {
		case "--owner":
			if prefix != "" || index+1 >= len(args) {
				return errors.New(i18n.Translate(language, "cli.server_data_usage"))
			}
			index++
			prefix = args[index]
		case "--output":
			if command != "export" || outputPath != "" || index+1 >= len(args) {
				return errors.New(i18n.Translate(language, "cli.server_data_usage"))
			}
			index++
			outputPath = args[index]
		case "--yes":
			if command != "delete" || skipPrompt {
				return errors.New(i18n.Translate(language, "cli.server_data_usage"))
			}
			skipPrompt = true
		default:
			return errors.New(i18n.Translate(language, "cli.server_data_usage"))
		}
	}
	if prefix == "" || command == "export" && skipPrompt {
		return errors.New(i18n.Translate(language, "cli.server_data_usage"))
	}
	if err := authorizeSecurityMaintenance(language); err != nil {
		return err
	}
	store, cfg, err := openMaintenanceDataStore()
	if err != nil {
		return err
	}
	defer func() {
		if err := store.Close(); returnErr == nil {
			returnErr = err
		}
	}()
	if err := store.FlushOwnerActivity(context.Background()); err != nil {
		return err
	}
	entry, err := store.ResolveOwnerTokenPrefix(context.Background(), cfg.Secrets.EncryptionKey, prefix)
	if err != nil {
		return errors.New(i18n.Translate(language, "cli.server_token_prefix_invalid"))
	}
	if command == "export" {
		return exportOwnerData(store, cfg, entry, outputPath, language)
	}
	return deleteOwnerData(store, entry, skipPrompt, language)
}

func exportOwnerData(store *database.Store, cfg *config.ServerConfig, entry database.OperatorOwnerToken, outputPath, language string) error {
	ctx := context.Background()
	owner, err := store.Owner(ctx, entry.OwnerID)
	if err != nil {
		return err
	}
	tokens, err := store.ListOwnerTokens(ctx, entry.OwnerID)
	if err != nil {
		return err
	}
	operatorTokens, err := store.ListOperatorOwnerTokens(ctx, cfg.Secrets.EncryptionKey)
	if err != nil {
		return err
	}
	prefixes := make(map[string]string, len(operatorTokens))
	for _, token := range operatorTokens {
		if token.OwnerID == entry.OwnerID {
			prefixes[token.ID] = token.DisplayPrefix
		}
	}
	export := ownerDataExport{Format: 1, Owner: ownerExportMetadata{ID: owner.ID, CreatedAt: owner.CreatedAt, LastSeenAt: owner.LastSeenAt}, Resources: []any{}}
	for _, token := range tokens {
		prefix, ok := prefixes[token.ID]
		if !ok {
			return errors.New("token metadata changed during owner export")
		}
		export.Tokens = append(export.Tokens, tokenExport{Prefix: prefix, Kind: token.Kind, Name: token.Name, CreatedAt: token.CreatedAt, LastUsed: token.LastUsed, ExpiresAt: token.ExpiresAt, Status: token.Status})
	}
	body, err := json.MarshalIndent(export, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	requestID, err := operatorRequestID()
	if err != nil {
		return err
	}
	recordComplianceAudit("compliance.data_export_requested", entry.OwnerID, map[string]any{"request_id": requestID})
	if outputPath == "" {
		outputPath = fmt.Sprintf("wordList-export-%s-%s.json", owner.ID, time.Now().UTC().Format("20060102"))
	}
	if outputPath == "-" {
		if _, err := os.Stdout.Write(body); err != nil {
			return err
		}
	} else {
		file, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return fmt.Errorf("create owner export file: %w", err)
		}
		if _, err := file.Write(body); err != nil {
			_ = file.Close()
			_ = os.Remove(outputPath)
			return fmt.Errorf("write owner export file: %w", err)
		}
		if err := file.Sync(); err != nil {
			_ = file.Close()
			_ = os.Remove(outputPath)
			return fmt.Errorf("sync owner export file: %w", err)
		}
		if err := file.Close(); err != nil {
			_ = os.Remove(outputPath)
			return fmt.Errorf("close owner export file: %w", err)
		}
	}
	recordComplianceAudit("compliance.data_export_completed", entry.OwnerID, map[string]any{"request_id": requestID, "file_size": len(body)})
	message := i18n.TranslateFormat(language, "cli.server_data_exported", map[string]string{"path": outputPath, "size": fmt.Sprint(len(body))})
	if outputPath == "-" {
		fmt.Fprintln(os.Stderr, message)
	} else {
		fmt.Println(message)
	}
	return nil
}

func deleteOwnerData(store *database.Store, entry database.OperatorOwnerToken, skipPrompt bool, language string) error {
	ctx := context.Background()
	tokens, err := store.ListOwnerTokens(ctx, entry.OwnerID)
	if err != nil {
		return err
	}
	tokenCount := len(tokens)
	if !skipPrompt {
		if _, err := fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.server_data_delete_confirm", map[string]string{"owner": entry.OwnerID, "tokens": fmt.Sprint(tokenCount)})); err != nil {
			return err
		}
		var answer string
		if _, err := fmt.Fscan(os.Stdin, &answer); err != nil {
			return fmt.Errorf("read owner deletion confirmation: %w", err)
		}
		if answer != entry.OwnerID {
			return errors.New(i18n.Translate(language, "cli.server_data_delete_cancelled"))
		}
	}
	requestID, err := operatorRequestID()
	if err != nil {
		return err
	}
	recordComplianceAudit("compliance.data_deletion_requested", entry.OwnerID, map[string]any{"request_id": requestID})
	tokensDeleted, err := store.DeleteOwner(ctx, entry.OwnerID)
	if err != nil {
		return err
	}
	recordComplianceAudit("compliance.data_deletion_completed", entry.OwnerID, map[string]any{"request_id": requestID, "deleted_count": 0, "anonymized_count": 0, "tokens_deleted": tokensDeleted})
	server.RecordAudit(operatorTokenAudit("token.revoked", entry, "owner", int64(tokensDeleted), "cli"))
	fmt.Println(i18n.TranslateFormat(language, "cli.server_data_deleted", map[string]string{"owner": entry.OwnerID, "tokens": fmt.Sprint(tokensDeleted)}))
	return nil
}

func handleComplianceMaintenance(args []string, language string) (returnErr error) {
	if len(args) != 1 || args[0] != "report" {
		return errors.New(i18n.Translate(language, "cli.server_compliance_usage"))
	}
	if err := authorizeSecurityMaintenance(language); err != nil {
		return err
	}
	store, cfg, err := openMaintenanceDataStore()
	if err != nil {
		return err
	}
	defer func() {
		if err := store.Close(); returnErr == nil {
			returnErr = err
		}
	}()
	if err := store.FlushOwnerActivity(context.Background()); err != nil {
		return err
	}
	owners, activeTokens, err := store.OwnerTokenCounts(context.Background(), time.Now().UTC())
	if err != nil {
		return err
	}
	reports, err := store.ListSecurityReports(context.Background(), "")
	if err != nil {
		return err
	}
	openReports := 0
	for _, report := range reports {
		if report.Status != "disclosed" && report.Status != "wont_fix" {
			openReports++
		}
	}
	entryCount, issues, err := audit.VerifyActiveLog(paths.LogDir(), cfg.Server.Logs.Audit.Filename)
	if err != nil {
		return err
	}
	events, err := recentComplianceEvents(paths.LogDir(), time.Now().UTC().Add(-30*24*time.Hour))
	if err != nil {
		return err
	}
	lastBackup := i18n.Translate(language, "cli.server_compliance_no_backup")
	if backupTime, found, err := latestBackupTime(paths.BackupDir()); err != nil {
		return err
	} else if found {
		lastBackup = backupTime.UTC().Format(time.RFC3339)
	}
	if err := printComplianceReport(cfg, owners, activeTokens, int64(openReports), entryCount, issues, lastBackup, events, language); err != nil {
		return err
	}
	server.RecordAudit(complianceAuditEvent("compliance.report_generated", map[string]any{"report_type": "operator", "generated_by": currentOperatorName()}))
	return nil
}

func printComplianceReport(cfg *config.ServerConfig, owners, activeTokens, openReports int64, auditEntries int, issues []audit.IntegrityIssue, lastBackup string, events map[string]int, language string) error {
	lines := []string{i18n.Translate(language, "cli.server_compliance_title"), i18n.Translate(language, "cli.server_compliance_standards")}
	standards := cfg.ComplianceStandards()
	names := make([]string, 0, len(standards))
	for name := range standards {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		stateKey := "cli.server_compliance_disabled"
		if standards[name] {
			stateKey = "cli.server_compliance_enabled"
		}
		lines = append(lines, "  "+name+": "+i18n.Translate(language, stateKey))
	}
	lines = append(lines,
		i18n.TranslateFormat(language, "cli.server_compliance_retention", map[string]string{"period": emptyFallback(cfg.Server.Privacy.Retention.Period, i18n.Translate(language, "cli.server_compliance_unspecified")), "export": translateBool(language, cfg.Server.Privacy.Retention.ExportAvailable), "deletion": translateBool(language, cfg.Server.Privacy.Retention.DeletionAvailable)}),
		i18n.TranslateFormat(language, "cli.server_compliance_counts", map[string]string{"owners": fmt.Sprint(owners), "resources": "0", "tokens": fmt.Sprint(activeTokens), "reports": fmt.Sprint(openReports)}),
		i18n.Translate(language, "cli.server_compliance_events"),
	)
	if len(events) == 0 {
		lines = append(lines, "  "+i18n.Translate(language, "cli.server_compliance_no_events"))
	} else {
		eventNames := make([]string, 0, len(events))
		for event := range events {
			eventNames = append(eventNames, event)
		}
		sort.Strings(eventNames)
		for _, event := range eventNames {
			lines = append(lines, fmt.Sprintf("  %s: %d", event, events[event]))
		}
	}
	lines = append(lines, i18n.TranslateFormat(language, "cli.server_compliance_last_backup", map[string]string{"time": lastBackup}))
	if len(issues) == 0 {
		lines = append(lines, i18n.TranslateFormat(language, "cli.server_compliance_audit_intact", map[string]string{"count": fmt.Sprint(auditEntries)}))
	} else {
		issue := issues[0]
		location := issue.File
		if issue.Line > 0 {
			location += fmt.Sprintf(":%d", issue.Line)
		} else {
			location += ":0"
		}
		lines = append(lines, i18n.TranslateFormat(language, "cli.server_compliance_audit_broken", map[string]string{"location": location}))
	}
	_, err := fmt.Fprintln(os.Stdout, strings.Join(lines, "\n"))
	return err
}

func openMaintenanceDataStore() (*database.Store, *config.ServerConfig, error) {
	_, cfg, err := prepareBackupContext()
	if err != nil {
		return nil, nil, err
	}
	defaultPath := filepath.Join(paths.DatabaseDir(), "server.db")
	databasePath, err := configuredSQLiteDatabasePath(cfg.Server.Database, defaultPath)
	if err != nil {
		return nil, nil, err
	}
	store, err := openConfiguredDatabase(cfg, databasePath, 2)
	if err != nil {
		return nil, nil, err
	}
	return store, cfg, nil
}

func operatorRequestID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate compliance request id: %w", err)
	}
	return hex.EncodeToString(value), nil
}

func recordComplianceAudit(event, ownerID string, details map[string]any) {
	if ownerID != "" {
		details["owner_id"] = ownerID
	}
	server.RecordAudit(complianceAuditEvent(event, details))
}

func complianceAuditEvent(event string, details map[string]any) audit.Event {
	return audit.Event{Event: event, Category: "security", Severity: "info", Actor: audit.Actor{Type: "operator", ID: currentOperatorName()}, Result: "success", Details: details, Source: "cli"}
}

func operatorTokenAudit(event string, token database.OperatorOwnerToken, scope string, tokenCount int64, source string) audit.Event {
	details := map[string]any{"scope": scope, "source": source}
	target := &audit.Target{Type: "owner", ID: token.OwnerID}
	if scope == "owner" {
		details["tokens_deleted"] = tokenCount
		details["resources_deleted"] = 0
	} else {
		prefixHash := sha256.Sum256([]byte(token.DisplayPrefix))
		details["token_id"] = token.ID
		details["token_prefix_sha256"] = hex.EncodeToString(prefixHash[:4])
		target = &audit.Target{Type: "token", ID: token.ID}
	}
	return audit.Event{Event: event, Category: "security", Severity: "info", Actor: audit.Actor{Type: "operator", ID: currentOperatorName()}, Result: "success", Target: target, Source: source, Details: details}
}

func recentComplianceEvents(directory string, since time.Time) (map[string]int, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]int{}, nil
	}
	if err != nil {
		return nil, err
	}
	events := make(map[string]int)
	for _, item := range entries {
		name := item.Name()
		if name != "audit.log" && !strings.HasPrefix(name, "audit.log.") || !item.Type().IsRegular() {
			continue
		}
		path := filepath.Join(directory, name)
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		var reader io.Reader = file
		var compressed *gzip.Reader
		if strings.HasSuffix(name, ".gz") {
			compressed, err = gzip.NewReader(file)
			if err != nil {
				_ = file.Close()
				return nil, err
			}
			reader = compressed
		}
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for scanner.Scan() {
			var entry audit.Entry
			if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
				continue
			}
			if !strings.HasPrefix(entry.Event, "compliance.") {
				continue
			}
			occurred, err := time.Parse(time.RFC3339Nano, entry.Time)
			if err == nil && !occurred.Before(since) {
				events[entry.Event]++
			}
		}
		scanErr := scanner.Err()
		if compressed != nil {
			scanErr = errors.Join(scanErr, compressed.Close())
		}
		if err := errors.Join(scanErr, file.Close()); err != nil {
			return nil, err
		}
	}
	return events, nil
}

func latestBackupTime(directory string) (time.Time, bool, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	var latest time.Time
	for _, entry := range entries {
		name := entry.Name()
		isFull := strings.HasPrefix(name, "wordList_backup_") && (strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tar.gz.enc"))
		isIncremental := name == "wordList-daily.tar.gz" || name == "wordList-daily.tar.gz.enc" || name == "wordList-hourly.tar.gz" || name == "wordList-hourly.tar.gz.enc"
		if !isFull && !isIncremental {
			continue
		}
		info, err := os.Lstat(filepath.Join(directory, name))
		if err != nil {
			return time.Time{}, false, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		modified := info.ModTime().UTC()
		if modified.After(latest) {
			latest = modified
		}
	}
	return latest, !latest.IsZero(), nil
}

func emptyDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}
	return value
}

func emptyFallback(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func translateTokenKind(language, kind string) string {
	return i18n.Translate(language, "cli.server_token_kind_"+kind)
}

func translateTokenStatus(language, status string) string {
	return i18n.Translate(language, "cli.server_token_status_"+status)
}

func translateBool(language string, value bool) string {
	key := "cli.server_compliance_no"
	if value {
		key = "cli.server_compliance_yes"
	}
	return i18n.Translate(language, key)
}
