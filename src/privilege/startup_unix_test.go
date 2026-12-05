//go:build !windows

package privilege

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestReadStartupSettingsMergesOrderedDropIns(t *testing.T) {
	root := t.TempDir()
	area := filepath.Join(root, "server.d")
	if err := os.Mkdir(area, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server:\n  port: '8080'\n  address: '127.0.0.1'\n  i18n:\n    default_language: fr\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(area, "10-first.yml"), []byte("server:\n  port: 8081\n  pidfile: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(area, "20-last.yaml"), []byte("server:\n  daemonize: true\n  i18n:\n    default_language: de\n  logs:\n    audit:\n      group: readers\n"), 0600); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(area, "nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "startup.yml"), []byte("server:\n  port: 8082\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(area, ".hidden.yml"), []byte("server:\n  port: 8083\n"), 0600); err != nil {
		t.Fatal(err)
	}
	external := t.TempDir()
	if err := os.WriteFile(filepath.Join(external, "startup.yml"), []byte("server:\n  port: 8084\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(external, "startup.yml"), filepath.Join(area, "25-external.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(area, "30-invalid.yml"), []byte("server: ["), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("nested", "startup.yml"), filepath.Join(area, "15-link.yml")); err != nil {
		t.Fatal(err)
	}
	got := ReadStartupSettings(root, true)
	if got.Port != "8082" || !got.PortConfigured || got.Address != "127.0.0.1" || got.DefaultLanguage != "de" || got.PIDFileEnabled || !got.Daemonize || got.AuditGroup != "readers" {
		t.Fatalf("startup settings = %#v", got)
	}
	userSettings := ReadStartupSettings(root, false)
	if userSettings.AuditGroup != "" {
		t.Fatalf("user-mode early read inspected audit group: %#v", userSettings)
	}
}

func TestReadStartupSettingsInvalidLanguageDefaultsToEnglish(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("server:\n  i18n:\n    default_language: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := ReadStartupSettings(root, false).DefaultLanguage; got != "en" {
		t.Fatalf("invalid startup default language = %q, want en", got)
	}
}

func TestPrepareAuditLogGroupSetsDirectoryOwnershipAndMode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to verify directory group ownership")
	}
	group, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skipf("current group lookup unavailable: %v", err)
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	identity := &Identity{UID: os.Getuid(), GID: os.Getgid()}
	groupID, warning := PrepareAuditLogGroup(directory, group.Name, identity)
	if warning != "" || groupID != os.Getgid() {
		t.Fatalf("PrepareAuditLogGroup() = %d, %q", groupID, warning)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Gid) != groupID || info.Mode().Perm() != 0750 {
		t.Fatalf("audit directory metadata = gid %v mode %04o", stat, info.Mode().Perm())
	}
}

func TestChoosePortAndFirstRunConfig(t *testing.T) {
	for _, test := range []struct {
		cli, env, cfg string
		container     bool
		want          string
	}{
		{"8080", "8081", "8082", false, "8080"}, {"", "8081", "8082", false, "8081"}, {"", "", "8082", false, "8082"}, {"", "", "", true, "80"},
	} {
		got, err := ChoosePort(test.cli, test.env, test.cfg, test.container)
		if err != nil || got != test.want {
			t.Errorf("ChoosePort(%q,%q,%q) = %q, %v", test.cli, test.env, test.cfg, got, err)
		}
	}
	if _, err := ChoosePort("0", "", "", false); err == nil {
		t.Fatal("invalid port was accepted")
	}
	root := t.TempDir()
	created, err := SeedFirstRunConfig(root, StartupSettings{Port: "8080", Address: "127.0.0.1"})
	if err != nil || !created {
		t.Fatalf("SeedFirstRunConfig() = %v, %v", created, err)
	}
	created, err = SeedFirstRunConfig(root, StartupSettings{Port: "8081"})
	if err != nil || created {
		t.Fatalf("second SeedFirstRunConfig() = %v, %v", created, err)
	}
	info, err := os.Stat(filepath.Join(root, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("initial config mode = %04o", info.Mode().Perm())
	}
}

func TestPrepareUserCreatesPrivateDirectories(t *testing.T) {
	root := t.TempDir()
	dirs := Directories{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), Cache: filepath.Join(root, "cache"),
		Log: filepath.Join(root, "log"), Backup: filepath.Join(root, "backup"), PID: filepath.Join(root, "run", "wordList.pid"), DB: filepath.Join(root, "db")}
	if err := PrepareUser(dirs); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Log, dirs.Backup, filepath.Dir(dirs.PID), dirs.DB, filepath.Join(dirs.Data, "security")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0700 {
			t.Errorf("directory %s mode = %04o", path, info.Mode().Perm())
		}
	}
}

func TestBindPrivilegedOnlyBindsLowPorts(t *testing.T) {
	listener, err := BindPrivileged("127.0.0.1", "8080")
	if err != nil || listener != nil {
		t.Fatalf("high port binding = %v, %v", listener, err)
	}
	if _, err := BindPrivileged("127.0.0.1", "0"); err == nil || !strings.Contains(err.Error(), "invalid listen port") {
		t.Fatalf("invalid port error = %v", err)
	}
}
