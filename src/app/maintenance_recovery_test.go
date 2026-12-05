package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMaintenanceRecoveryNoticeRoundTripAndSymlinkRejection(t *testing.T) {
	dataDir := t.TempDir()
	since := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	if err := writeMaintenanceRecoveryNotice(dataDir, since); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dataDir, maintenanceRecoveryNoticeFile)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("notice mode = %04o; want 0600", info.Mode().Perm())
	}
	notice, err := readMaintenanceRecoveryNotice(dataDir)
	if err != nil || notice == nil || notice.Reason != "operator restart" || !notice.Since.Equal(since) {
		t.Fatalf("read recovery notice = %#v, %v", notice, err)
	}
	if err := removeMaintenanceRecoveryNotice(dataDir); err != nil {
		t.Fatal(err)
	}
	if notice, err := readMaintenanceRecoveryNotice(dataDir); err != nil || notice != nil {
		t.Fatalf("removed recovery notice = %#v, %v", notice, err)
	}

	target := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(target, []byte(`{"reason":"operator restart"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if _, err := readMaintenanceRecoveryNotice(dataDir); err == nil {
		t.Fatal("symlinked recovery notice was accepted")
	}
	if err := removeMaintenanceRecoveryNotice(dataDir); err == nil {
		t.Fatal("symlinked recovery notice was removed")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("outside target was modified: %v", err)
	}
}
