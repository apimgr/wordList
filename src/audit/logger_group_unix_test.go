//go:build !windows

package audit

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestConfiguredGroupOwnsAuditFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to verify audit file group ownership")
	}
	directory := t.TempDir()
	logger, err := Open(directory, WithFileMode(0640), WithGroupID(os.Getgid()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	info, err := os.Stat(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Gid) != os.Getgid() || info.Mode().Perm() != 0640 {
		t.Fatalf("audit file metadata = %#v, mode %04o", info.Sys(), info.Mode().Perm())
	}
}
