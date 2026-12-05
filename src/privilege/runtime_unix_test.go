//go:build !windows

package privilege

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestPIDFileLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wordList.pid")
	if err := CreatePIDFile(path); err != nil {
		t.Fatalf("CreatePIDFile() error = %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if strings.TrimSpace(string(contents)) == "" {
		t.Fatal("PID file is empty")
	}
	if err := RemovePIDFile(path); err != nil {
		t.Fatalf("RemovePIDFile() error = %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("PID file still exists after removal, stat error = %v", err)
	}
}

func TestPIDFileReplacesMalformedStaleFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wordList.pid")
	if err := os.WriteFile(path, []byte("not a pid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CreatePIDFile(path); err != nil {
		t.Fatalf("CreatePIDFile() error = %v", err)
	}
	if err := RemovePIDFile(path); err != nil {
		t.Fatalf("RemovePIDFile() error = %v", err)
	}
}

func TestPIDFileRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	path := filepath.Join(dir, "wordList.pid")
	if err := os.WriteFile(target, []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := CreatePIDFile(path); err == nil {
		t.Fatal("CreatePIDFile() accepted a symlink")
	}
}

func TestPIDFileActiveHandlesMissingCorruptAndCurrentPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wordList.pid")
	active, err := PIDFileActive(path)
	if err != nil || active {
		t.Fatalf("missing PID file active=%v err=%v", active, err)
	}
	if err := os.WriteFile(path, []byte("invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	active, err = PIDFileActive(path)
	if err != nil || active {
		t.Fatalf("corrupt PID file active=%v err=%v", active, err)
	}
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	active, err = PIDFileActive(path)
	if err != nil || active {
		t.Fatalf("current process PID file active=%v err=%v", active, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := PIDFileActive(path); err == nil {
		t.Fatal("directory was accepted as a PID file")
	}
}

func TestVerifyWritableAndChownConfigTree(t *testing.T) {
	root := t.TempDir()
	if err := VerifyWritable(root); err != nil {
		t.Fatalf("VerifyWritable() error = %v", err)
	}
	missing := filepath.Join(root, "missing")
	if err := VerifyWritable(missing); err == nil {
		t.Fatal("VerifyWritable() accepted a missing directory")
	} else {
		for _, detail := range []string{missing, "owner ", "mode ", "running user "} {
			if !strings.Contains(err.Error(), detail) {
				t.Errorf("VerifyWritable() error %q does not contain %q", err, detail)
			}
		}
	}

	configDir := filepath.Join(root, "config")
	privateDir := filepath.Join(configDir, "ssl")
	publicDir := filepath.Join(configDir, "docs")
	for _, path := range []string{privateDir, publicDir} {
		if err := os.MkdirAll(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{filepath.Join(configDir, "server.yml"), filepath.Join(privateDir, "key.pem"), filepath.Join(publicDir, "readme.txt")} {
		if err := os.WriteFile(path, []byte("config"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	identity := &Identity{UID: os.Getuid(), GID: os.Getgid()}
	if err := ChownConfigTree(configDir, identity); err != nil {
		t.Fatalf("ChownConfigTree() error = %v", err)
	}
	for path, want := range map[string]os.FileMode{
		configDir: 0755, privateDir: 0700, publicDir: 0755,
		filepath.Join(configDir, "server.yml"): 0600,
		filepath.Join(privateDir, "key.pem"):   0600,
		filepath.Join(publicDir, "readme.txt"): 0644,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode for %s = %04o, want %04o", path, got, want)
		}
	}

	link := filepath.Join(configDir, "linked.yml")
	if err := os.Symlink(filepath.Join(publicDir, "readme.txt"), link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := ChownConfigTree(configDir, identity); err == nil {
		t.Fatal("ChownConfigTree() accepted a symlink")
	}
}
