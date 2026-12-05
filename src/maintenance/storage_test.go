package maintenance

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/backup"
)

func TestProbeCriticalFilesystemCreatesRequiredDirectoriesAndCleansProbeFiles(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	paths := StoragePaths{
		Config: configDir, Data: filepath.Join(root, "data"), Database: filepath.Join(root, "db"),
		Logs: filepath.Join(root, "logs"), Temp: filepath.Join(root, "tmp"),
	}
	if err := ProbeCriticalFilesystem(context.Background(), paths); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{paths.Data, paths.Database, paths.Logs} {
		if info, err := os.Stat(directory); err != nil || !info.IsDir() {
			t.Errorf("required directory %s unavailable: info=%v err=%v", directory, info, err)
		}
	}
	entries, err := os.ReadDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "server.yml" {
		t.Fatalf("configuration directory retained probe files: %v", entries)
	}
}

func TestFailureReasonDistinguishesReadAndWriteErrors(t *testing.T) {
	if got := FailureReason(os.ErrPermission); got != "filesystem_write" {
		t.Fatalf("write failure reason = %q", got)
	}
	if got := FailureReason(os.ErrNotExist); got != "filesystem_write" {
		t.Fatalf("unclassified failure reason = %q", got)
	}
	if got := FailureReason(&probeReadError{}); got != "filesystem_read" {
		t.Fatalf("read failure reason = %q", got)
	}
}

type probeReadError struct{}

func (*probeReadError) Error() string { return "required configuration file cannot be read" }

func TestCleanupStorageRejectsInvalidThresholds(t *testing.T) {
	err := CleanupStorage(context.Background(), StoragePaths{}, CleanupOptions{DiskThreshold: 100, LogRetentionDays: 7})
	if err == nil {
		t.Fatal("invalid disk threshold was accepted")
	}
}

func TestCleanupStorageRemovesOnlyEligibleProjectArtifacts(t *testing.T) {
	originalVolumeStats := volumeStats
	volumeStats = func(string) (int64, int64, error) { return 100, 0, nil }
	t.Cleanup(func() { volumeStats = originalVolumeStats })
	root := t.TempDir()
	paths := StoragePaths{Data: filepath.Join(root, "data"), Logs: filepath.Join(root, "logs"), Backup: filepath.Join(root, "backup"), Temp: filepath.Join(root, "tmp")}
	for _, directory := range []string{paths.Data, paths.Logs, paths.Backup, paths.Temp} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	staleLog := filepath.Join(paths.Logs, "server.log.1")
	auditLog := filepath.Join(paths.Logs, "audit.log.1")
	recentLog := filepath.Join(paths.Logs, "server.log.2")
	for _, path := range []string{staleLog, auditLog, recentLog} {
		if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	for _, path := range []string{staleLog, auditLog} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	projectTemp := filepath.Join(paths.Temp, "wordList-stale")
	if err := os.Mkdir(projectTemp, 0700); err != nil {
		t.Fatal(err)
	}
	staleArtifact := filepath.Join(projectTemp, "artifact.bin")
	if err := os.WriteFile(staleArtifact, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(staleArtifact, old, old); err != nil {
		t.Fatal(err)
	}
	recentArtifact := filepath.Join(projectTemp, "recent.bin")
	if err := os.WriteFile(recentArtifact, []byte("recent"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CleanupStorage(context.Background(), paths, CleanupOptions{DiskThreshold: 1, LogRetentionDays: 7}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staleLog); !os.IsNotExist(err) {
		t.Fatalf("stale regular log was retained: %v", err)
	}
	if _, err := os.Stat(staleArtifact); !os.IsNotExist(err) {
		t.Fatalf("stale project temp artifact was retained: %v", err)
	}
	for _, path := range []string{auditLog, recentLog, recentArtifact} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("protected or ineligible artifact %s was removed: %v", path, err)
		}
	}
}

func TestCleanupStorageAuditsRetentionDeletes(t *testing.T) {
	originalVolumeStats := volumeStats
	volumeStats = func(string) (int64, int64, error) { return 100, 0, nil }
	t.Cleanup(func() { volumeStats = originalVolumeStats })
	root := t.TempDir()
	paths := StoragePaths{Data: filepath.Join(root, "data"), Logs: filepath.Join(root, "logs"), Backup: filepath.Join(root, "backup"), Temp: filepath.Join(root, "tmp")}
	for _, directory := range []string{paths.Data, paths.Logs, paths.Backup, paths.Temp} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"wordList_backup_2026-01-01.tar.gz", "wordList_backup_2026-02-01.tar.gz"} {
		if err := os.WriteFile(filepath.Join(paths.Backup, name), []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var eventNames []string
	err := CleanupStorage(context.Background(), paths, CleanupOptions{
		DiskThreshold: 1, LogRetentionDays: 7, BackupRetention: backup.Retention{MaxBackups: 1},
		Audit: func(event string, _ map[string]any) { eventNames = append(eventNames, event) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(eventNames) != 2 || eventNames[0] != "backup.deleted" || eventNames[1] != "backup.retention_cleanup" {
		t.Fatalf("retention events = %#v", eventNames)
	}
}

func TestCleanupOldTempFilesRejectsSymlinkParentsAndHonorsCancellation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := cleanupOldTempFiles(context.Background(), file, time.Now()); err == nil {
		t.Fatal("temporary cleanup accepted a non-directory parent")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	parent := t.TempDir()
	projectTemp := filepath.Join(parent, "wordList-cancelled")
	if err := os.Mkdir(projectTemp, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectTemp, "file"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := cleanupOldTempFiles(cancelled, parent, time.Now()); err == nil {
		t.Fatal("temporary cleanup ignored cancellation")
	}
}

func TestCleanupOldTempFilesRemovesOnlyStaleProjectFiles(t *testing.T) {
	parent := t.TempDir()
	projectTemp := filepath.Join(parent, "wordList-run")
	if err := os.Mkdir(projectTemp, 0700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(projectTemp, "stale.bin")
	if err := os.WriteFile(stale, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	recent := filepath.Join(projectTemp, "recent.bin")
	if err := os.WriteFile(recent, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	freed, err := cleanupOldTempFiles(context.Background(), parent, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if freed != 3 {
		t.Fatalf("reclaimed bytes = %d, want 3", freed)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale file remains or could not be inspected: %v", err)
	}
	if _, err := os.Stat(recent); err != nil {
		t.Fatalf("recent file was removed: %v", err)
	}
}

func TestProbeAlternateLocationUsesAndRemovesPrivateProjectTempDir(t *testing.T) {
	parent := t.TempDir()
	if err := probeAlternateLocation(context.Background(), parent); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("alternate probe left temporary entries: %v", entries)
	}
}
