//go:build windows

package privilege

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWritablePathErrorIncludesWindowsDiagnostics(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	err := writablePathError(path, os.ErrPermission)
	for _, detail := range []string{path, "owner ", "mode ", "running user "} {
		if !strings.Contains(err.Error(), detail) {
			t.Errorf("writablePathError() = %q, missing %q", err, detail)
		}
	}
}

func TestPrepareAuditLogGroupAllowsExistingWindowsGroup(t *testing.T) {
	groupSID, err := windows.StringToSid("S-1-5-32-545")
	if err != nil {
		t.Fatal(err)
	}
	name, domain, accountType, err := groupSID.LookupAccount("")
	if err != nil {
		t.Fatal(err)
	}
	if accountType != windows.SidTypeAlias && accountType != windows.SidTypeWellKnownGroup {
		t.Fatalf("built-in Users account type = %d", accountType)
	}
	groupName := domain + `\` + name
	logDirectory := t.TempDir()
	if _, warning := PrepareAuditLogGroup(logDirectory, groupName, &Identity{}); warning != "" {
		t.Fatalf("PrepareAuditLogGroup() warning = %q", warning)
	}
	info, err := os.Lstat(logDirectory)
	if err != nil || !info.IsDir() {
		t.Fatalf("log directory after ACL setup: info=%v err=%v", info, err)
	}
}

func TestApplyServiceACLProtectsPrivateDirectory(t *testing.T) {
	if _, _, _, err := windows.LookupSID("", `NT SERVICE\wordList`); err != nil {
		t.Skipf("service SID is unavailable on this Windows host: %v", err)
	}
	path := t.TempDir()
	if err := applyServiceACL(path, true); err != nil {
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
