package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/server"
)

func TestBackupAuditPersistsSubsystemEvents(t *testing.T) {
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatalf("open audit logger: %v", err)
	}
	server.SetAuditLogger(logger)
	server.SetAuditCategories(true, true, true, true)
	t.Cleanup(func() {
		server.SetAuditLogger(nil)
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})

	backupAudit("backup.created", map[string]any{"filename": "wordList_backup_2026-12-02.tar.gz", "verified": true})
	backupAudit("backup.failed", map[string]any{"error": "disk unavailable"})
	backupAudit("backup.password_unreadable", map[string]any{"task_name": "backup_daily"})

	file, err := os.Open(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Errorf("close audit log file: %v", err)
		}
	}()
	var entries []audit.Entry
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var entry audit.Entry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatalf("decode audit entry: %v", err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan audit log: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("audit entries = %d, want 3", len(entries))
	}
	if entries[0].Event != "backup.created" || entries[0].Category != "backup" || entries[0].Actor.Type != "system" || entries[0].Result != "success" || entries[0].Source != "scheduler" || entries[0].Details["verified"] != true {
		t.Fatalf("created backup audit entry = %#v", entries[0])
	}
	if entries[1].Event != "backup.failed" || entries[1].Category != "backup" || entries[1].Severity != "error" || entries[1].Result != "failure" || entries[1].Source != "scheduler" {
		t.Fatalf("failed backup audit entry = %#v", entries[1])
	}
	if entries[2].Event != "backup.password_unreadable" || entries[2].Category != "backup" || entries[2].Severity != "error" || entries[2].Result != "failure" || entries[2].Source != "scheduler" {
		t.Fatalf("unreadable backup password audit entry = %#v", entries[2])
	}
}

func TestParseBackupSize(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int64
	}{{"1G", 1 << 30}, {"512MiB", 512 << 20}, {"2048", 2048}, {"0", 0}, {"invalid", 0}} {
		if got := parseBackupSize(test.value); got != test.want {
			t.Errorf("parseBackupSize(%q) = %d, want %d", test.value, got, test.want)
		}
	}
}

func TestConfirmRestore(t *testing.T) {
	originalStdin := os.Stdin
	originalStderr := os.Stderr
	t.Cleanup(func() {
		os.Stdin = originalStdin
		os.Stderr = originalStderr
	})
	for _, test := range []struct {
		name       string
		input      string
		language   string
		want       bool
		wantPrompt string
	}{
		{name: "confirmed", input: "RESTORE\n", want: true, wantPrompt: "OVERWRITE all data"},
		{name: "declined", input: "no\n", wantPrompt: "OVERWRITE all data"},
		{name: "Spanish prompt", input: "RESTORE\n", language: "es", want: true, wantPrompt: "Se sobrescribirán todos los datos"},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, input, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := input.WriteString(test.input); err != nil {
				t.Fatal(err)
			}
			_ = input.Close()
			os.Stdin = reader
			stderr, output, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			os.Stderr = output
			confirmed, err := confirmRestore(test.language)
			_ = reader.Close()
			_ = output.Close()
			prompt, _ := io.ReadAll(stderr)
			_ = stderr.Close()
			if err != nil || confirmed != test.want {
				t.Fatalf("confirmRestore() = %t, %v; want %t", confirmed, err, test.want)
			}
			if !strings.Contains(string(prompt), test.wantPrompt) {
				t.Fatalf("restore confirmation prompt = %q", prompt)
			}
		})
	}
}

func TestMaintenanceCommandValidation(t *testing.T) {
	for _, command := range []struct {
		name string
		call func() error
	}{
		{name: "restore arguments", call: func() error { return handleMaintenanceCommand("restore", nil) }},
		{name: "mode arguments", call: func() error { return handleMaintenanceCommand("mode", nil) }},
		{name: "email arguments", call: func() error { return handleMaintenanceCommand("email", nil) }},
		{name: "pgp arguments", call: func() error { return handleMaintenanceCommand("pgp", nil) }},
		{name: "secret arguments", call: func() error { return handleSecretMaintenance(nil, config.RuntimeCLIConfig{Lang: "es"}) }},
		{name: "unknown maintenance command", call: func() error { return handleMaintenanceCommand("unknown", nil) }},
		{name: "invalid mode", call: func() error { return handleMaintenanceMode("invalid") }},
	} {
		t.Run(command.name, func(t *testing.T) {
			if err := command.call(); err == nil {
				t.Fatal("maintenance command succeeded; want validation error")
			}
		})
	}
	if err := handleSecretMaintenance(nil, config.RuntimeCLIConfig{Lang: "es"}); err == nil || err.Error() != "Uso: --maintenance secret rotate {installation_secret|encryption_key}" {
		t.Fatalf("Spanish secret usage = %v", err)
	}
	if got := (maintenanceExitError{code: 7, message: "failed"}).Error(); got != "failed" {
		t.Fatalf("maintenance exit message = %q", got)
	}
	if got := (maintenanceExitError{code: 7}).ExitCode(); got != 7 {
		t.Fatalf("maintenance exit code = %d", got)
	}
	if err := handleSecurityReports(nil); err == nil {
		t.Fatal("empty security report command succeeded")
	}
	if err := handlePGPMaintenance(nil); err == nil {
		t.Fatal("empty PGP command succeeded")
	}
	if err := runSecurityReportAction(nil, "unknown", "", "", "", io.Discard); err == nil {
		t.Fatal("unknown security report action succeeded")
	}
	sendSecurityReportStatusNotice(nil, nil, "", "", database.SecurityReportUpdate{})
}

func TestSecretMaintenanceFailureIsLocalized(t *testing.T) {
	previousLogOutput := log.Writer()
	var logOutput bytes.Buffer
	log.SetOutput(&logOutput)
	t.Cleanup(func() { log.SetOutput(previousLogOutput) })

	tests := []struct {
		language string
		want     string
	}{
		{language: "en", want: "Secret rotation failed; see the server log for details."},
		{language: "es", want: "Falló la rotación del secreto; consulte el registro del servidor para ver más detalles."},
	}
	for _, test := range tests {
		t.Run(test.language, func(t *testing.T) {
			logOutput.Reset()
			got := secretMaintenanceFailure(test.language, errors.New("database failure: raw internal detail access_token=adm_12345678901234567890"))
			if got == nil || got.Error() != test.want {
				t.Fatalf("secretMaintenanceFailure(%q) = %v, want %q", test.language, got, test.want)
			}
			if strings.Contains(got.Error(), "raw internal detail") {
				t.Fatalf("secret maintenance error leaked internal detail: %q", got)
			}
			if !strings.Contains(logOutput.String(), "secret.rotation_failed") || !strings.Contains(logOutput.String(), "raw internal detail") {
				t.Fatalf("secret rotation detail missing from logs: %q", logOutput.String())
			}
			if strings.Contains(logOutput.String(), "adm_12345678901234567890") {
				t.Fatalf("secret rotation log contains a raw token: %q", logOutput.String())
			}
		})
	}
}

func TestRestoreLimitsUseConfiguration(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Restore: config.RestoreConfig{
		MaxArchiveSize: "2G", MaxExpandedSize: "8G", MaxFiles: 500, MaxFileSize: "1G", MaxRatio: 40,
	}}}
	got := restoreLimits(cfg)
	if got.MaxArchiveSize != 2<<30 || got.MaxExpandedSize != 8<<30 || got.MaxFiles != 500 || got.MaxFileSize != 1<<30 || got.MaxRatio != 40 {
		t.Fatalf("restoreLimits() = %#v", got)
	}
}

func TestBackupPasswordForRestore(t *testing.T) {
	if password, missing := backupPasswordForRestore(false, ""); password != "" || missing {
		t.Fatalf("unencrypted restore password = %q, missing=%t", password, missing)
	}
	if password, missing := backupPasswordForRestore(true, ""); password != "" || !missing {
		t.Fatalf("encrypted restore without a new password = %q, missing=%t", password, missing)
	}
	if password, missing := backupPasswordForRestore(true, "scheduled secret"); password != "scheduled secret" || missing {
		t.Fatalf("encrypted restore password = %q, missing=%t", password, missing)
	}
}

func TestLatestFullBackupUsesSnapshotNameOrder(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"wordList_backup_2026-01-01.tar.gz", "wordList_backup_2026-02-01.tar.gz", "wordList-daily.tar.gz"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	path, err := latestFullBackup(directory)
	if err != nil {
		t.Fatal(err)
	}
	if path != "wordList_backup_2026-02-01.tar.gz" {
		t.Fatalf("latestFullBackup() = %q", path)
	}
}

func TestBackupConfigurationAndSelectionHelpers(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.URL = "file:///tmp/custom.db"
	cfg.Server.Database.Cache.Path = "/tmp/cache.db"
	cfg.Server.Backup.Retention.MaxBackups = 4
	cfg.Server.Backup.Retention.KeepWeekly = 2
	cfg.Server.Backup.DiskThreshold = 85
	cfg.Server.Restore.MaxFiles = 12
	if storeRemote(nil) || storeRemote(cfg) {
		t.Fatal("SQLite configuration was treated as a remote store")
	}
	if got, err := configuredStorePath(cfg, "/tmp/default.db"); err != nil || got != "/tmp/custom.db" {
		t.Fatalf("configured SQLite path = %q, %v", got, err)
	}
	options := backupOptions(cfg, true, true, "chosen.tar.gz")
	if options.ProjectName != "wordList" || options.Filename != "chosen.tar.gz" || !options.IncludeSSL || !options.IncludeData || options.Retention.MaxBackups != 4 || options.Retention.KeepWeekly != 2 || options.DiskThreshold != 85 {
		t.Fatalf("backup options = %+v", options)
	}
	if limits := restoreLimits(cfg); limits.MaxFiles != 12 {
		t.Fatalf("restore limits = %+v", limits)
	}
	if got := backupOptions(&config.ServerConfig{Server: config.ServerSectionConfig{Database: config.DatabaseConfig{Driver: "libsql", Cache: config.DatabaseCacheConfig{Path: "/tmp/remote-cache.db"}}}}, false, false, ""); got.CachePath != "/tmp/remote-cache.db" {
		t.Fatalf("remote backup cache path = %q", got.CachePath)
	}
	if got, err := configuredStorePath(&config.ServerConfig{Server: config.ServerSectionConfig{Database: config.DatabaseConfig{Driver: "libsql"}}}, "/tmp/default.db"); err != nil || got != "/tmp/default.db" {
		t.Fatalf("remote database path = %q, %v", got, err)
	}
	for _, driver := range []string{"libsql", "pgx", "mysql", "sqlserver"} {
		if !storeRemote(&config.ServerConfig{Server: config.ServerSectionConfig{Database: config.DatabaseConfig{Driver: driver}}}) {
			t.Errorf("storeRemote(%q) = false, want true", driver)
		}
	}
}

func TestNewestBackupRequiresAFullBackup(t *testing.T) {
	if _, err := newestBackup(t.TempDir()); err == nil {
		t.Fatal("newestBackup accepted a directory without full backups")
	}
	if _, err := newestBackup(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("newestBackup accepted a missing directory")
	}
}

func TestBackupTestArchivesIncludeCurrentIncrementals(t *testing.T) {
	directory := t.TempDir()
	fullPath := filepath.Join(directory, "wordList_backup_2026-12-03.tar.gz")
	for _, name := range []string{"wordList-daily.tar.gz.enc", "wordList-hourly.tar.gz", "wordList-hourly.tar.gz.enc", "unrelated.tar.gz"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got := backupTestArchives(directory, fullPath)
	want := []string{fullPath, filepath.Join(directory, "wordList-daily.tar.gz.enc"), filepath.Join(directory, "wordList-hourly.tar.gz"), filepath.Join(directory, "wordList-hourly.tar.gz.enc")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("backupTestArchives() = %#v, want %#v", got, want)
	}
}

func TestBackupUsageAndNoBackupMessagesUseSelectedLanguage(t *testing.T) {
	tests := []struct {
		name string
		call func() error
		want string
	}{
		{
			name: "backup usage",
			call: func() error { return handleBackupCommand([]string{"one.tar.gz", "two.tar.gz"}, "es") },
			want: i18n.Translate("es", "cli.server_backup_usage"),
		},
		{
			name: "backup test usage",
			call: func() error { return handleBackupTest([]string{"one.tar.gz", "two.tar.gz"}, "es") },
			want: i18n.Translate("es", "cli.server_backup_test_usage"),
		},
		{
			name: "no full backup",
			call: func() error { _, err := newestBackup(t.TempDir(), "es"); return err },
			want: i18n.Translate("es", "cli.server_backup_no_full_backup"),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call(); err == nil || err.Error() != test.want {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestBackupResultMessagesUseSelectedLanguage(t *testing.T) {
	if got, want := backupVerifiedMessage("es", "backup.tar.gz", "2026-12-03T12:00:00Z", "3"), "Copia de seguridad verificada: backup.tar.gz (2026-12-03T12:00:00Z, 3 archivos)"; got != want {
		t.Fatalf("Spanish backup verification message = %q, want %q", got, want)
	}
	if got, want := backupRestoredMessage("es", "backup.tar.gz", "2026-12-03T12:00:00Z"), "Copia de seguridad restaurada: backup.tar.gz (2026-12-03T12:00:00Z)"; got != want {
		t.Fatalf("Spanish backup restore message = %q, want %q", got, want)
	}
}

func TestHandleSecurityReportsRejectsMalformedCommands(t *testing.T) {
	cases := [][]string{
		{},
		{"other"},
		{"list", "extra"},
		{"list", "--status"},
		{"show"},
		{"show", "id", "extra"},
		{"export"},
		{"export", "id", "--destination", "file"},
		{"update", "id"},
	}
	for _, args := range cases {
		if _, _, _, _, err := parseSecurityMaintenanceArgs(args); err == nil {
			t.Errorf("parseSecurityMaintenanceArgs(%q) succeeded; want usage error", args)
		}
	}
}

func TestParseSecurityMaintenanceArgs(t *testing.T) {
	cases := []struct {
		args                       []string
		action, status, output, id string
	}{
		{args: []string{"list"}, action: "list"},
		{args: []string{"list", "--status", "triaged"}, action: "list", status: "triaged"},
		{args: []string{"show", "sec_0123456789abcdef"}, action: "show", id: "sec_0123456789abcdef"},
		{args: []string{"export", "sec_0123456789abcdef"}, action: "export", id: "sec_0123456789abcdef"},
		{args: []string{"export", "sec_0123456789abcdef", "--output", "-"}, action: "export", output: "-", id: "sec_0123456789abcdef"},
		{args: []string{"update", "sec_0123456789abcdef", "--status", "triaged"}, action: "update", id: "sec_0123456789abcdef"},
	}
	for _, test := range cases {
		action, status, output, id, err := parseSecurityMaintenanceArgs(test.args)
		if err != nil || action != test.action || status != test.status || output != test.output || id != test.id {
			t.Errorf("parseSecurityMaintenanceArgs(%q) = %q, %q, %q, %q, %v", test.args, action, status, output, id, err)
		}
	}
}

func TestParseSecurityReportUpdate(t *testing.T) {
	update, err := parseSecurityReportUpdate([]string{"--status", "triaged", "--comment", "Reviewed", "--disclosure-date", "2026-12-01", "--severity", "high"})
	if err != nil || update.Status == nil || *update.Status != "triaged" || update.ResearcherNote == nil || *update.ResearcherNote != "Reviewed" || update.DisclosureDate == nil || *update.DisclosureDate != "2026-12-01" || update.Severity == nil || *update.Severity != "high" {
		t.Fatalf("parsed update = %#v, error = %v", update, err)
	}
	for _, args := range [][]string{{}, {"--unknown", "x"}, {"--status"}, {"--status", "one", "--status", "two"}} {
		if _, err := parseSecurityReportUpdate(args); err == nil {
			t.Errorf("accepted malformed security update arguments %q", args)
		}
	}
}

func TestRunSecurityReportActionsExposeOnlyMetadataOrCiphertext(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	id, err := store.CreateSecurityReport(context.Background(), []byte("0123456789abcdef0123456789abcdef"), database.SecurityReportSubmission{
		Severity: "medium", Component: "API", Body: map[string]any{"summary": "secret body must not print"},
		Contact: map[string]any{"email": "private@example.com"}, CreditPref: "no", StatusToken: "private-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runSecurityReportAction(store, "list", "", "", "", &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), id) || strings.Contains(output.String(), "secret body") || strings.Contains(output.String(), "private@example.com") {
		t.Fatalf("list output exposes incorrect data: %q", output.String())
	}
	output.Reset()
	if err := runSecurityReportAction(store, "show", "", "", id, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Severity: medium") || strings.Contains(output.String(), "secret body") || strings.Contains(output.String(), "private@example.com") {
		t.Fatalf("show output exposes incorrect data: %q", output.String())
	}
	output.Reset()
	if err := runSecurityReportAction(store, "export", "", "-", id, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "aes-256-gcm") || strings.Contains(output.String(), "secret body") {
		t.Fatalf("export output is not encrypted: %q", output.String())
	}
	if err := runSecurityReportAction(store, "show", "", "", "sec_ffffffffffffffff", &output); err == nil {
		t.Fatal("show succeeded for an unknown report")
	}
	if err := runSecurityReportAction(store, "unsupported", "", "", "", &output); err == nil {
		t.Fatal("unsupported action succeeded")
	}
}

func TestAppSecretsExportAndReplace(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	initial := map[string]string{"installation_secret": "installation-value", "cookie_signing_key_previous_until": "2030-01-01T00:00:00Z"}
	if err := replaceAppSecrets(store, initial); err != nil {
		t.Fatal(err)
	}
	exported, err := readAppSecrets(store)
	if err != nil || len(exported) != len(initial) {
		t.Fatalf("readAppSecrets() = %#v, %v", exported, err)
	}
	for key, value := range initial {
		if exported[key] != value {
			t.Errorf("exported application secret %q = %q, want %q", key, exported[key], value)
		}
	}
	restored := map[string]string{"installation_secret": "restored-value"}
	if err := replaceAppSecrets(store, restored); err != nil {
		t.Fatal(err)
	}
	exported, err = readAppSecrets(store)
	if err != nil || len(exported) != len(restored) || exported["installation_secret"] != "restored-value" {
		t.Fatalf("replaceAppSecrets() did not replace all rows: %#v, %v", exported, err)
	}
}

func TestResearcherEmailLanguageRespectsAvailableLocales(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.I18N.AvailableLanguages = []string{"en", "es"}
	if got := researcherEmailLanguage(cfg, "es"); got != "es" {
		t.Fatalf("available researcher language = %q, want es", got)
	}
	if got := researcherEmailLanguage(cfg, "fr"); got != "en" {
		t.Fatalf("unavailable researcher language = %q, want en", got)
	}
	if got := researcherEmailLanguage(cfg, "invalid"); got != "en" {
		t.Fatalf("invalid researcher language = %q, want en", got)
	}
}

func TestSecurityReportStatusEmailContentUsesResearcherLanguage(t *testing.T) {
	subject, body := securityReportStatusEmailContent("es", "WordList", "sec_0123456789abcdef", "triage", "received", "2027-01-02")
	if !strings.Contains(subject, "seguridad") || !strings.Contains(body, "Se actualizó el estado") || !strings.Contains(body, "Estado: triage") {
		t.Fatalf("Spanish security status email = %q / %q", subject, body)
	}
}
