//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSecureClientPathRepairsBroadACLAndDisablesInheritance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(path, 0755); err != nil {
		t.Fatal(err)
	}
	if err := secureClientDirectory(path); err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("DACL control=%#x err=%v", control, err)
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount != 3 {
		t.Fatalf("DACL ACE count=%v err=%v", acl, err)
	}
}

func TestSecureClientFileRejectsUnsafeOverrideAndFailure(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "override")
	if err := os.Symlink(filepath.Join(dir, "missing"), link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := secureExistingClientFile(link); err == nil {
		t.Fatal("accepted symlink override")
	}
	if err := secureExistingClientFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("accepted missing override")
	}
}
