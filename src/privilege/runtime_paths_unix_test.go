//go:build !windows

package privilege

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRuntimePathValidationDeduplicationAndPrivateOwnership(t *testing.T) {
	root := t.TempDir()
	if err := requireDirectory(root); err != nil {
		t.Fatalf("requireDirectory(%q): %v", root, err)
	}
	missing := filepath.Join(root, "missing")
	if err := requireDirectory(missing); err == nil {
		t.Fatal("requireDirectory accepted a missing path")
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("content"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := requireDirectory(file); err == nil {
		t.Fatal("requireDirectory accepted a regular file")
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(root, link); err == nil {
		if err := requireDirectory(link); err == nil {
			t.Fatal("requireDirectory accepted a symlink")
		}
	}
	if got, want := uniquePaths([]string{"", root, filepath.Join(root, "child", ".."), "./relative", "relative"}), []string{root, "relative"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("uniquePaths() = %#v, want %#v", got, want)
	}

	managed := filepath.Join(root, "managed")
	excluded := filepath.Join(managed, "external")
	if err := os.MkdirAll(excluded, 0755); err != nil {
		t.Fatal(err)
	}
	managedFile := filepath.Join(managed, "server.yml")
	excludedFile := filepath.Join(excluded, "archive")
	for _, path := range []string{managedFile, excludedFile} {
		if err := os.WriteFile(path, []byte("private"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := chownTreeExcept(managed, os.Getuid(), os.Getgid(), true, excluded); err != nil {
		t.Fatalf("chownTreeExcept(): %v", err)
	}
	for path, want := range map[string]os.FileMode{managed: 0700, managedFile: 0600, excluded: 0755, excludedFile: 0644} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("mode %s = %#o, want %#o", path, info.Mode().Perm(), want)
		}
	}
}

func TestProcessIsRunningChecksCurrentAndMissingProcesses(t *testing.T) {
	if !processIsRunning(os.Getpid()) {
		t.Fatal("current test process was not detected")
	}
	if processIsRunning(1 << 30) {
		t.Fatal("nonexistent process was detected as running")
	}
}
