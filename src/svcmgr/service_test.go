package svcmgr

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDetectServiceManager(t *testing.T) {
	got := DetectServiceManager()
	switch runtime.GOOS {
	case "linux":
		if got != ServiceSystemd && got != ServiceOpenRC && got != ServiceRunit && got != ServiceS6 && got != ServiceSysV && got != ServiceUnknown {
			t.Errorf("unexpected service type on linux: %v", got)
		}
	case "darwin":
		if got != ServiceLaunchd {
			t.Errorf("expected ServiceLaunchd on darwin, got %v", got)
		}
	case "windows":
		if got != ServiceWindows {
			t.Errorf("expected ServiceWindows on windows, got %v", got)
		}
	}
}

func TestRestartsOnFailure(t *testing.T) {
	for _, manager := range []ServiceType{ServiceSystemd, ServiceRunit, ServiceS6, ServiceLaunchd, ServiceBSDRC} {
		if !RestartsOnFailure(manager) {
			t.Errorf("RestartsOnFailure(%v) = false", manager)
		}
	}
	for _, manager := range []ServiceType{ServiceUnknown, ServiceOpenRC, ServiceSysV, ServiceWindows} {
		if RestartsOnFailure(manager) {
			t.Errorf("RestartsOnFailure(%v) = true", manager)
		}
	}
}

func TestDetectServiceManagerLinuxOrder(t *testing.T) {
	tests := []struct {
		name      string
		paths     map[string]bool
		commands  map[string]bool
		s6Running bool
		want      ServiceType
	}{
		{name: "systemd precedes OpenRC", paths: map[string]bool{"/run/systemd/system": true, "/sbin/openrc-run": true, "/run/openrc": true}, want: ServiceSystemd},
		{name: "OpenRC precedes runit", paths: map[string]bool{"/sbin/openrc-run": true, "/run/openrc": true, "/etc/runit": true}, want: ServiceOpenRC},
		{name: "runit marker", paths: map[string]bool{"/etc/runit": true}, want: ServiceRunit},
		{name: "runit command", commands: map[string]bool{"sv": true}, want: ServiceRunit},
		{name: "s6 needs supervisor", commands: map[string]bool{"s6-svc": true}, s6Running: true, want: ServiceS6},
		{name: "SysV requires init directory and tool", paths: map[string]bool{"/etc/init.d/": true}, commands: map[string]bool{"update-rc.d": true}, want: ServiceSysV},
		{name: "unrecognized init", paths: map[string]bool{"/etc/systemd": true}, want: ServiceUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := detectServiceManager("linux", func(path string) bool { return test.paths[path] }, func(command string) (string, error) {
				if test.commands[command] {
					return "/bin/" + command, nil
				}
				return "", errors.New("command not found")
			}, func() bool { return test.s6Running })
			if got != test.want {
				t.Fatalf("detectServiceManager() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestDetectServiceManagerOtherPlatforms(t *testing.T) {
	for goos, want := range map[string]ServiceType{
		"darwin": ServiceLaunchd, "macos": ServiceLaunchd, "windows": ServiceWindows,
		"freebsd": ServiceBSDRC, "openbsd": ServiceBSDRC, "netbsd": ServiceBSDRC, "plan9": ServiceUnknown,
	} {
		got := detectServiceManager(goos, func(string) bool { return false }, func(string) (string, error) { return "", errors.New("missing") }, func() bool { return false })
		if got != want {
			t.Errorf("detectServiceManager(%q) = %v, want %v", goos, got, want)
		}
	}
}

func TestManagedProcessEnvironmentMarkers(t *testing.T) {
	if IsManagedProcess() {
		t.Skip("parent process is already recognized as managed")
	}
	t.Setenv("INVOCATION_ID", "systemd-invocation")
	if !IsManagedProcess() {
		t.Fatal("systemd invocation marker was not recognized")
	}
}

func TestGetBinaryPath(t *testing.T) {
	path := GetBinaryPath()
	if path == "" {
		t.Fatal("GetBinaryPath() returned empty string")
	}
	if runtime.GOOS != "windows" && path != "/usr/local/bin/wordList" {
		t.Errorf("GetBinaryPath() = %q", path)
	}
}

func TestCopyBinary(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src-bin")
	dst := filepath.Join(dir, "nested", "dst-bin")

	if err := os.WriteFile(src, []byte("binary-content"), 0755); err != nil {
		t.Fatal(err)
	}

	if err := copyBinary(src, dst); err != nil {
		t.Fatalf("copyBinary() error = %v", err)
	}

	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("failed to read copied binary: %v", err)
	}
	if string(data) != "binary-content" {
		t.Errorf("copied content = %q", data)
	}

	if err := copyBinary(filepath.Join(dir, "does-not-exist"), dst); err == nil {
		t.Error("expected error copying missing source file")
	}
}

func TestStaleOpenRCPIDFile(t *testing.T) {
	dir := t.TempDir()
	procRoot := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(procRoot, "12345"), 0700); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(dir, "wordList.pid")
	if err := os.WriteFile(pidFile, []byte("12345\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stale, err := staleOpenRCPIDFile(pidFile, procRoot)
	if err != nil || stale {
		t.Fatalf("live PID file stale=%v err=%v", stale, err)
	}
	if err := os.WriteFile(pidFile, []byte("23456\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stale, err = staleOpenRCPIDFile(pidFile, procRoot)
	if err != nil || !stale {
		t.Fatalf("stale PID file stale=%v err=%v", stale, err)
	}
	if err := os.WriteFile(pidFile, []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := staleOpenRCPIDFile(pidFile, procRoot); err == nil {
		t.Fatal("invalid PID file was accepted")
	}
}

func TestStaleOpenRCPIDFileRejectsNonPositivePIDs(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "wordList.pid")
	for _, content := range []string{"", "0", "-1", " 0\n"} {
		t.Run(content, func(t *testing.T) {
			if err := os.WriteFile(pidFile, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			if stale, err := staleOpenRCPIDFile(pidFile, filepath.Join(dir, "proc")); err == nil {
				t.Fatalf("staleOpenRCPIDFile() = (%v, nil), want invalid PID error", stale)
			}
		})
	}
}

func TestStaleOpenRCPIDFilePropagatesProcLookupErrors(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "wordList.pid")
	if err := os.WriteFile(pidFile, []byte("12345"), 0600); err != nil {
		t.Fatal(err)
	}
	procRoot := filepath.Join(dir, "proc")
	if err := os.WriteFile(procRoot, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if stale, err := staleOpenRCPIDFile(pidFile, procRoot); err == nil || stale {
		t.Fatalf("staleOpenRCPIDFile() = (%v, %v), want lookup error", stale, err)
	}
}

func TestCopyBinaryOverwritesDestinationIdempotently(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source")
	dst := filepath.Join(dir, "installed", "binary")
	if err := os.WriteFile(src, []byte("new contents"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old contents"), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := copyBinary(src, dst); err != nil {
			t.Fatalf("copyBinary() attempt %d: %v", i+1, err)
		}
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new contents" {
		t.Fatalf("destination contents = %q, want overwritten source contents", data)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0755 {
		t.Errorf("destination permissions = %04o, want 0755", info.Mode().Perm())
	}
}

func TestPathAndCommandExists(t *testing.T) {
	file := filepath.Join(t.TempDir(), "present")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if !pathExists(file) || pathExists(file+"-missing") {
		t.Fatal("pathExists() did not distinguish existing and missing paths")
	}
	if !commandExists(func(name string) (string, error) {
		if name == "available" {
			return "/bin/available", nil
		}
		return "", errors.New("not found")
	}, "available") {
		t.Error("commandExists() rejected a successful lookup")
	}
	if commandExists(func(string) (string, error) { return "", errors.New("not found") }, "missing") {
		t.Error("commandExists() accepted a failed lookup")
	}
}
