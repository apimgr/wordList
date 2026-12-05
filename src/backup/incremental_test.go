package backup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/database"
)

func TestCorruptEncryptedBaseHeaderIsARecoverableDailySkip(t *testing.T) {
	backupDir := t.TempDir()
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	baseName := "wordList_backup_2026-01-01.tar.gz.enc"
	if err := os.WriteFile(filepath.Join(backupDir, baseName), []byte("BKUP1"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := CreateIncremental(Options{ProjectName: "wordList", BackupDir: backupDir, ConfigDir: configDir, Password: "password"}, baseName)
	if !errors.Is(err, ErrCorruptBaseHeader) {
		t.Fatalf("corrupt encrypted base header error = %v, want ErrCorruptBaseHeader", err)
	}
}

func TestCreateIncrementalAndDailyRun(t *testing.T) {
	backupDir := t.TempDir()
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\nport: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	baseOptions := Options{
		ProjectName: "wordList", BackupDir: backupDir, ConfigDir: configDir, Filename: "wordList_backup_2026-01-01.tar.gz",
		DiskThreshold: 100,
		snapshotAt:    baseTime,
		snapshotFiles: []sourceFile{{name: "server.yml", data: []byte("server:\nport: 8080\n"), mode: 0600, mod: baseTime}},
	}
	base, err := Create(baseOptions)
	if err != nil {
		t.Fatal(err)
	}
	changedAt := baseTime.Add(time.Hour)
	incrementalOptions := baseOptions
	incrementalOptions.Filename = ""
	incrementalOptions.snapshotAt = changedAt
	incrementalOptions.snapshotFiles = []sourceFile{{name: "server.yml", data: []byte("server:\nport: 8081\n"), mode: 0600, mod: changedAt}}
	var incrementalEvent string
	var incrementalEventFields map[string]any
	incrementalOptions.Audit = func(event string, fields map[string]any) {
		incrementalEvent = event
		incrementalEventFields = fields
	}
	incremental, err := CreateIncremental(incrementalOptions, filepath.Base(base.Path))
	if err != nil {
		t.Fatal(err)
	}
	if incremental.Manifest.Type != "incremental" || incremental.Manifest.BaseBackup != filepath.Base(base.Path) {
		t.Fatalf("incremental manifest = %#v", incremental.Manifest)
	}
	if incrementalEvent != "backup.daily_updated" || incrementalEventFields["changes_since_last"] != 2 {
		t.Fatalf("incremental audit event = %q %#v", incrementalEvent, incrementalEventFields)
	}
	if got := incrementalBase(incremental.Path); got != filepath.Base(base.Path) {
		t.Fatalf("incremental base = %q", got)
	}
	if got := countBackups(backupDir, "wordList"); got != 2 {
		t.Fatalf("backup count = %d", got)
	}
	if _, err := Verify(incremental.Path, "", DefaultLimits()); err != nil {
		t.Fatalf("verify incremental: %v", err)
	}
	if err := checkDiskSpace(backupDir, "wordList", 100); err != nil {
		t.Fatalf("disk space check: %v", err)
	}

	full, daily, err := CreateDailyRun(Options{ProjectName: "wordList", BackupDir: backupDir, ConfigDir: configDir, DiskThreshold: 100}, filepath.Base(base.Path))
	if err != nil {
		t.Fatal(err)
	}
	if full.Manifest.Type != "full" || full.Manifest.SnapshotAt.IsZero() || daily.Manifest.Type != "incremental" {
		t.Fatalf("daily run results = full %#v, incremental %#v", full.Manifest, daily.Manifest)
	}
}

func TestDiskSpaceAuditFieldsIncludeCapacityAndThreshold(t *testing.T) {
	fields := diskSpaceAuditFieldsWithStats("/backup", 85, errors.New("disk threshold exceeded"), func(string) (int64, int64, error) {
		return 1000, 100, nil
	})
	if fields["path"] != "/backup" || fields["free_bytes"] != int64(100) || fields["used_percent"] != float64(90) || fields["threshold_percent"] != float64(85) || fields["error"] != "disk threshold exceeded" {
		t.Fatalf("disk-space audit fields = %#v", fields)
	}
}

func TestSkippedBackupDiskSpaceCheckEmitsRequiredAuditFields(t *testing.T) {
	var event string
	var fields map[string]any
	err := checkBackupDiskSpace(Options{BackupDir: "/backup", ProjectName: "wordList", DiskThreshold: 85, Audit: func(name string, values map[string]any) {
		event = name
		fields = values
	}}, func(string, string, float64) error {
		return errBackupDiskFull
	}, func(string) (int64, int64, error) {
		return 1000, 100, nil
	})
	if err == nil {
		t.Fatal("disk-space check unexpectedly passed")
	}
	if event != "backup.skipped_disk_full" || fields["free_bytes"] != int64(100) || fields["used_percent"] != float64(90) || fields["threshold_percent"] != float64(85) {
		t.Fatalf("backup skipped audit event = %q %#v", event, fields)
	}
}

func TestDiskSpaceCheckFailureDoesNotEmitDiskFullEvent(t *testing.T) {
	events := 0
	err := checkBackupDiskSpace(Options{BackupDir: "/backup", ProjectName: "wordList", Audit: func(string, map[string]any) { events++ }}, func(string, string, float64) error {
		return errors.New("filesystem statistics unavailable")
	}, func(string) (int64, int64, error) {
		return 0, 0, errors.New("filesystem statistics unavailable")
	})
	if err == nil || events != 0 {
		t.Fatalf("disk check error=%v, audit events=%d; expected a non-pressure failure without backup.skipped_disk_full", err, events)
	}
}

func TestSQLiteSnapshotVerificationAndBackupHelpers(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "server.db")
	store, err := database.OpenSQLite(databasePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := snapshotSQLite(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Dir(snapshot)) })
	info, err := os.Stat(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("snapshot mode = %04o", info.Mode().Perm())
	}
	data, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySQLiteData(data); err != nil {
		t.Fatal(err)
	}
	if err := verifySQLiteData([]byte("not sqlite")); err == nil {
		t.Fatal("invalid SQLite bytes were accepted")
	}

	config := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(config, []byte("server:\n  ssl:\n    enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := tlsConfigSource([]string{config}, "ssl", "enabled"); got != "server.yml" {
		t.Fatalf("TLS source = %q", got)
	}
	overlay := filepath.Join(filepath.Dir(config), "server.d", "custom.yml")
	if err := os.MkdirAll(filepath.Dir(overlay), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overlay, []byte("server:\n  ssl:\n    enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := tlsConfigSource([]string{config, overlay}, "ssl", "enabled"); got != "server.d/custom.yml" {
		t.Fatalf("overlay TLS source = %q", got)
	}
	items := []sourceFile{}
	if err := appendFile(&items, "ssl-external/cert.pem", config); err != nil {
		t.Fatal(err)
	}
	if err := appendFile(&items, "ssl-external/cert.pem", config); err != nil || len(items) != 1 {
		t.Fatalf("duplicate TLS file append = %d, %v", len(items), err)
	}
	if !within(filepath.Dir(config), config) || within(filepath.Dir(config), filepath.Join(filepath.Dir(filepath.Dir(config)), "escape")) {
		t.Fatal("path containment check is incorrect")
	}
	if matches, valid := archivePasswordMatches([]byte("BKUP1"), "password"); valid || matches {
		t.Fatal("truncated archive header was considered valid")
	}
	encrypted, err := encryptArchive([]byte("payload"), "password", filepath.Base(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	if got := encryptedHeaderBase(encrypted); got != filepath.Base(snapshot) {
		t.Fatalf("encrypted header base = %q", got)
	}
	if _, _, err := loadArchive([]byte("BKUP1"), "", DefaultLimits()); err == nil {
		t.Fatal("encrypted archive without a password was accepted")
	}
}
