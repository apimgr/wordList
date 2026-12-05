//go:build windows

package audit

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsAuditGroupCanReadActiveAndRotatedLogs(t *testing.T) {
	builtinUsers, err := windows.StringToSid("S-1-5-32-545")
	if err != nil {
		t.Fatal(err)
	}
	name, domain, accountType, err := builtinUsers.LookupAccount("")
	if err != nil {
		t.Fatal(err)
	}
	if accountType != windows.SidTypeAlias && accountType != windows.SidTypeWellKnownGroup {
		t.Fatalf("built-in Users account type = %d", accountType)
	}
	groupName := domain + `\` + name
	directory := t.TempDir()
	logger, err := Open(directory, WithGroupName(groupName), WithRotation("daily", "none", false))
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(directory, "audit-archive.jsonl")
	if err := logger.Rotate(archive); err != nil {
		_ = logger.Close()
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(directory, "audit.log"), archive} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("audit file %q is not regular: %v", path, err)
		}
		if err := setAuditFileGroup(path, groupName); err != nil {
			t.Fatalf("audit file %q has no usable group access list: %v", path, err)
		}
	}
}
