//go:build !windows

package update

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestValidateUserInstallPathChecksOwnerAndWritableDirectory(t *testing.T) {
	installDir := t.TempDir()
	if err := os.Chmod(installDir, 0700); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(installDir, "wordList")
	if err := os.WriteFile(executable, []byte("current binary"), 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(executable)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("file metadata does not expose Unix ownership")
	}
	if err := validateUserInstallPath(executable, stat.Uid); err != nil {
		t.Fatalf("owned writable install rejected: %v", err)
	}
	if err := validateUserInstallPath(executable, stat.Uid+1); err == nil {
		t.Fatal("executable owned by another user was accepted")
	}
	if err := os.Chmod(installDir, 0500); err != nil {
		t.Fatal(err)
	}
	if err := validateUserInstallPath(executable, stat.Uid); err == nil {
		t.Fatal("non-writable install directory was accepted")
	}
}
