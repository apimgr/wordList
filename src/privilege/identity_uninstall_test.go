//go:build !windows

package privilege

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"
)

func TestRemoveCreatedIdentityRequiresValidMarker(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "identity")
	called := false
	remove := func() error {
		called = true
		return nil
	}
	if err := removeCreatedIdentity(marker, remove); err != nil || called {
		t.Fatalf("missing marker: error=%v remove_called=%v", err, called)
	}
	if err := os.WriteFile(marker, []byte("untrusted"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeCreatedIdentity(marker, remove); err == nil || called {
		t.Fatalf("invalid marker: error=%v remove_called=%v", err, called)
	}
	if err := os.WriteFile(marker, []byte("created by wordList\n"), 0600); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("identity removal failed")
	if err := removeCreatedIdentity(marker, func() error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("failed identity removal error = %v, want %v", err, wantErr)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("marker removed after failed identity cleanup: %v", err)
	}
	if err := removeCreatedIdentity(marker, remove); err != nil || !called {
		t.Fatalf("valid marker: error=%v remove_called=%v", err, called)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("marker still exists after successful identity cleanup: %v", err)
	}
}

func TestFindAvailableSystemIDUsesSafeUnusedRange(t *testing.T) {
	id, err := findAvailableSystemID()
	if err != nil {
		t.Fatalf("findAvailableSystemID() error = %v", err)
	}
	if id < 200 || id > 899 || reservedIDs[id] {
		t.Fatalf("findAvailableSystemID() = %d, outside the safe range or reserved", id)
	}
	if _, err := user.LookupId(strconv.Itoa(id)); err == nil {
		t.Fatalf("selected UID %d is already in use", id)
	}
	if _, err := user.LookupGroupId(strconv.Itoa(id)); err == nil {
		t.Fatalf("selected GID %d is already in use", id)
	}
}

func TestValidateSystemAccountAllowsSystemIdentityAndRejectsConflicts(t *testing.T) {
	tests := []struct {
		name    string
		uid     int
		gid     int
		shell   string
		wantErr bool
	}{
		{name: "existing system account with distinct IDs", uid: 201, gid: 202, shell: "/usr/sbin/nologin"},
		{name: "root identity", uid: 0, gid: 0, shell: "/usr/sbin/nologin", wantErr: true},
		{name: "human account", uid: 1000, gid: 1000, shell: "/bin/sh", wantErr: true},
		{name: "login shell", uid: 500, gid: 500, shell: "/bin/bash", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateSystemAccount(test.uid, test.gid, test.shell)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateSystemAccount() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestParsePasswdShell(t *testing.T) {
	data := "root:x:0:0:root:/root:/bin/sh\nwordlist:x:800:800:wordList service account:/var/lib/apimgr/wordList:/sbin/nologin\n"
	shell, ok := parsePasswdShell(data, "wordlist")
	if !ok || shell != "/sbin/nologin" {
		t.Fatalf("parsePasswdShell() = %q, %v", shell, ok)
	}
	if _, ok := parsePasswdShell(data, "missing"); ok {
		t.Fatal("parsePasswdShell() found a missing account")
	}
}
