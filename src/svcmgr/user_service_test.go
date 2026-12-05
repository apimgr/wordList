//go:build !windows

package svcmgr

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRenderUserSystemdUnitEscapesExecutablePath(t *testing.T) {
	unit := renderUserSystemdUnit(`/home/user/Word List/word"List`)
	for _, want := range []string{
		"[Service]", `ExecStart="/home/user/Word List/word\"List"`,
		"WantedBy=default.target", "Restart=on-failure",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("user systemd unit does not contain %q: %s", want, unit)
		}
	}
}

func TestRenderUserLaunchAgentProducesEscapedPlist(t *testing.T) {
	data, err := renderUserLaunchAgent(`/Users/operator/Word & List/wordList`, `/Users/operator/Library/Logs/wordList`)
	if err != nil {
		t.Fatalf("renderUserLaunchAgent() error = %v", err)
	}
	content := string(data)
	for _, want := range []string{
		"<!DOCTYPE plist", "<key>Label</key><string>com.apimgr.wordList</string>",
		"<key>ProgramArguments</key><array><string>/Users/operator/Word &amp; List/wordList</string></array>",
		"<key>RunAtLoad</key><true/>", "<key>KeepAlive</key><true/>",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("launch agent does not contain %q: %s", want, content)
		}
	}
}

func TestWriteUserServiceFileUsesPrivateModeAndReplacesAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "systemd", "user", "wordList.service")
	if err := writeUserServiceFile(path, []byte("first")); err != nil {
		t.Fatalf("writeUserServiceFile() error = %v", err)
	}
	if err := writeUserServiceFile(path, []byte("second")); err != nil {
		t.Fatalf("replace user service file: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("user service permissions = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "second" {
		t.Errorf("user service contents = %q, want second", data)
	}
}

func TestDisableUserServiceStopsAndDisablesWithoutRemovingUnit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd user service lifecycle is Linux-specific")
	}
	configDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configDir)
	logPath := installFakeSystemctl(t)
	unitPath, err := userSystemdPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeUserServiceFile(unitPath, []byte("unit")); err != nil {
		t.Fatal(err)
	}
	if err := disableUserService(); err != nil {
		t.Fatalf("disableUserService() error = %v", err)
	}
	assertSystemctlCalls(t, logPath, "--user stop "+appName+".service", "--user disable "+appName+".service")
	if _, err := os.Stat(unitPath); err != nil {
		t.Fatalf("disable removed the user service unit: %v", err)
	}
}

func TestUninstallUserServiceRemovesUnitAndReloadsManager(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd user service lifecycle is Linux-specific")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	logPath := installFakeSystemctl(t)
	unitPath, err := userSystemdPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeUserServiceFile(unitPath, []byte("unit")); err != nil {
		t.Fatal(err)
	}
	if err := uninstallUserService(); err != nil {
		t.Fatalf("uninstallUserService() error = %v", err)
	}
	assertSystemctlCalls(t, logPath, "--user disable --now "+appName+".service", "--user daemon-reload")
	if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
		t.Fatalf("user service unit still exists after uninstall: stat error = %v", err)
	}
}

func installFakeSystemctl(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	logPath := filepath.Join(directory, "systemctl.log")
	scriptPath := filepath.Join(directory, "systemctl")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$WORDLIST_TEST_SYSTEMCTL_LOG\"\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WORDLIST_TEST_SYSTEMCTL_LOG", logPath)
	t.Setenv("PATH", directory+string(filepath.ListSeparator)+os.Getenv("PATH"))
	return logPath
}

func assertSystemctlCalls(t *testing.T, path string, want ...string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read systemctl call log: %v", err)
	}
	got := strings.Split(strings.TrimSpace(string(data)), "\n")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("systemctl calls = %q, want %q", got, want)
	}
}
