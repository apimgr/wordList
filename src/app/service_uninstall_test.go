package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrintServiceHelpIncludesCurrentStatusFields(t *testing.T) {
	output := captureStdout(t, func() { printServiceHelp("en") })
	for _, label := range []string{"Service:", "State:", "Auto-start:", "PID:"} {
		if !strings.Contains(output, label) {
			t.Errorf("service help is missing current status field %q: %s", label, output)
		}
	}
}

func TestRemoveServiceDataRemovesConfiguredDirectoriesAndPID(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	pidFile := filepath.Join(root, "run", "wordList.pid")
	for _, path := range []string{configDir, dataDir, filepath.Dir(pidFile)} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{filepath.Join(configDir, "server.yml"), filepath.Join(dataDir, "wordList.db"), pidFile} {
		if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeServiceData([]string{configDir, dataDir}, pidFile); err != nil {
		t.Fatalf("removeServiceData() error = %v", err)
	}
	for _, path := range []string{configDir, dataDir, pidFile} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("path %s still exists or cannot be checked: %v", path, err)
		}
	}
}

func TestRemoveServiceDataDoesNotFollowSymlinkRoots(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(target, "keep")
	if err := os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "config")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := removeServiceData([]string{link}, ""); err != nil {
		t.Fatalf("removeServiceData() error = %v", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("symlink target was changed: %v", err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("symlink root still exists or cannot be checked: %v", err)
	}
}

func TestRemoveServiceDataValidatesAllTargetsBeforeRemoval(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := removeServiceData([]string{configDir, string(filepath.Separator)}, ""); err == nil {
		t.Fatal("removeServiceData() accepted a protected root")
	}
	if _, err := os.Stat(configDir); err != nil {
		t.Fatalf("valid target was removed before later target validation failed: %v", err)
	}
}

func TestValidateUninstallRootProtectsBroadDirectories(t *testing.T) {
	home := filepath.Join(string(filepath.Separator), "home", "operator")
	for _, path := range []string{string(filepath.Separator), filepath.Dir(home), home} {
		if err := validateUninstallRoot(path, home); err == nil {
			t.Errorf("validateUninstallRoot(%q) unexpectedly succeeded", path)
		}
	}
	if err := validateUninstallRoot(filepath.Join(home, ".config", "wordList"), home); err != nil {
		t.Errorf("application directory under home was rejected: %v", err)
	}
}
