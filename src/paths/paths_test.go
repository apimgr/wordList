package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resetOverrides() {
	configOverride = ""
	dataOverride = ""
	cacheOverride = ""
	logOverride = ""
	backupOverride = ""
	pidOverride = ""
}

func TestInitOverrides(t *testing.T) {
	defer resetOverrides()

	Init("/tmp/cfg", "/tmp/data")
	if ConfigDir() != "/tmp/cfg" {
		t.Errorf("ConfigDir() = %q, want /tmp/cfg", ConfigDir())
	}
	if DataDir() != "/tmp/data" {
		t.Errorf("DataDir() = %q, want /tmp/data", DataDir())
	}

	// Empty strings should not overwrite existing overrides
	Init("", "")
	if ConfigDir() != "/tmp/cfg" {
		t.Errorf("ConfigDir() after empty Init = %q, want /tmp/cfg", ConfigDir())
	}
	if DataDir() != "/tmp/data" {
		t.Errorf("DataDir() after empty Init = %q, want /tmp/data", DataDir())
	}
}

func TestNewTempDirUsesPrivateProjectScopedPath(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	directory, err := NewTempDir()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(filepath.Dir(directory)) != os.TempDir() || filepath.Base(filepath.Dir(directory)) != internalOrg || !strings.HasPrefix(filepath.Base(directory), internalName+"-") {
		t.Fatalf("temporary directory is not project scoped: %q", directory)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("temporary directory mode = %04o, want 0700", info.Mode().Perm())
	}
}

func TestConfigDirDefault(t *testing.T) {
	defer resetOverrides()
	resetOverrides()

	dir := ConfigDir()
	if dir == "" {
		t.Fatal("ConfigDir() returned empty string")
	}

	if isApplicationContainer() {
		if dir != "/config/wordList" {
			t.Errorf("ConfigDir() in application container = %q", dir)
		}
	} else if initialElevation() {
		if dir != "/etc/apimgr/wordList" {
			t.Errorf("ConfigDir() as root = %q", dir)
		}
	} else {
		if dir == "/etc/apimgr/wordList" {
			t.Errorf("ConfigDir() as non-root should not be /etc path")
		}
	}
}

func TestWindowsSystemConfigDirMatchesPlatformLayout(t *testing.T) {
	got := windowsSystemConfigDir(filepath.Join("ProgramData"))
	want := filepath.Join("ProgramData", "apimgr", "wordList", "config")
	if got != want {
		t.Fatalf("windowsSystemConfigDir() = %q, want %q", got, want)
	}
}

func TestDataDirDefault(t *testing.T) {
	defer resetOverrides()
	resetOverrides()

	dir := DataDir()
	if dir == "" {
		t.Fatal("DataDir() returned empty string")
	}

	if isApplicationContainer() {
		if dir != "/data/wordList" {
			t.Errorf("DataDir() in application container = %q", dir)
		}
	} else if initialElevation() {
		if dir != "/var/lib/apimgr/wordList" {
			t.Errorf("DataDir() as root = %q", dir)
		}
	}
}

func TestApplicationContainerRuntimeDetection(t *testing.T) {
	tests := []struct {
		name    string
		runtime string
		want    bool
	}{
		{name: "Docker", runtime: "docker", want: true},
		{name: "Podman", runtime: "podman", want: true},
		{name: "Kubernetes", runtime: "kubernetes", want: true},
		{name: "Incus system container", runtime: "lxc", want: false},
		{name: "systemd nspawn", runtime: "systemd-nspawn", want: false},
		{name: "unknown runtime", runtime: "other", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isApplicationContainerRuntime(test.runtime); got != test.want {
				t.Errorf("isApplicationContainerRuntime(%q) = %t, want %t", test.runtime, got, test.want)
			}
		})
	}
}

func TestLogDir(t *testing.T) {
	defer resetOverrides()
	resetOverrides()

	dir := LogDir()
	if dir == "" {
		t.Fatal("LogDir() returned empty string")
	}

	if isApplicationContainer() {
		if dir != "/data/log/wordList" {
			t.Errorf("LogDir() in application container = %q", dir)
		}
	} else if initialElevation() {
		if dir != "/var/log/apimgr/wordList" {
			t.Errorf("LogDir() as root = %q", dir)
		}
	}
}

func TestDirectoryEnvironmentOverrides(t *testing.T) {
	defer resetOverrides()
	resetOverrides()
	t.Setenv("CONFIG_DIR", "/env/config")
	t.Setenv("DATA_DIR", "/env/data")
	t.Setenv("CACHE_DIR", "/env/cache")
	t.Setenv("LOG_DIR", "/env/log")
	t.Setenv("BACKUP_DIR", "/env/backup")
	t.Setenv("PID_FILE", "/env/wordList.pid")
	t.Setenv("DATABASE_DIR", "/env/database")
	InitAll(Overrides{Config: "/flag/config", Data: "/flag/data"})
	if got := ConfigDir(); got != "/flag/config" {
		t.Errorf("ConfigDir() = %q, want flag override", got)
	}
	if got := DataDir(); got != "/flag/data" {
		t.Errorf("DataDir() = %q, want flag override", got)
	}
	if got := CacheDir(); got != "/env/cache" {
		t.Errorf("CacheDir() = %q, want environment override", got)
	}
	if got := LogDir(); got != "/env/log" {
		t.Errorf("LogDir() = %q, want environment override", got)
	}
	if got := BackupDir(); got != "/env/backup" {
		t.Errorf("BackupDir() = %q, want environment override", got)
	}
	InitAll(Overrides{Backup: "/flag/backup", PID: "/flag/wordList.pid"})
	if got := BackupDir(); got != "/flag/backup" {
		t.Errorf("BackupDir() = %q, want flag override", got)
	}
	if got := PIDFile(); isApplicationContainer() && got != "" {
		t.Errorf("PIDFile() in application container = %q, want empty", got)
	} else if !isApplicationContainer() && got != "/flag/wordList.pid" {
		t.Errorf("PIDFile() = %q, want flag override", got)
	}
	resetOverrides()
	if got := BackupDir(); got != "/env/backup" {
		t.Errorf("BackupDir() after clearing flag = %q, want environment override", got)
	}
	if got := PIDFile(); isApplicationContainer() && got != "" {
		t.Errorf("PIDFile() in application container = %q, want empty", got)
	} else if !isApplicationContainer() && got != "/env/wordList.pid" {
		t.Errorf("PIDFile() = %q, want environment override", got)
	}
	if got := DatabaseDir(); got != "/env/database" {
		t.Errorf("DatabaseDir() = %q, want environment override", got)
	}
}

func TestPathPrecedenceHelpers(t *testing.T) {
	if got := resolve("/flag", "CONFIG_DIR", "/default"); got != "/flag" {
		t.Fatalf("resolve flag precedence = %q", got)
	}
	t.Setenv("CONFIG_DIR", "/environment")
	if got := resolve("", "CONFIG_DIR", "/default"); got != "/environment" {
		t.Fatalf("resolve environment precedence = %q", got)
	}
	if got := resolve("", "MISSING_PATH_FOR_TEST", "/default"); got != "/default" {
		t.Fatalf("resolve fallback = %q", got)
	}
	if got := firstValue("", "second", "third"); got != "second" {
		t.Fatalf("firstValue() = %q", got)
	}
}

func TestApplicationContainerPaths(t *testing.T) {
	if !IsApplicationContainer() {
		t.Skip("container defaults only apply in an application container")
	}
	defer resetOverrides()
	resetOverrides()
	t.Setenv("BACKUP_DIR", "")
	t.Setenv("DATABASE_DIR", "")
	if got := BackupDir(); got != "/data/backups/wordList" {
		t.Errorf("BackupDir() = %q, want container backup path", got)
	}
	if got := DatabaseDir(); got != "/data/db/sqlite" {
		t.Errorf("DatabaseDir() = %q, want container database path", got)
	}
}

func TestDefaultPathBranchesAndXDGHomes(t *testing.T) {
	defer resetOverrides()
	resetOverrides()
	previousElevated, previousContainer := startedElevated, appContainer
	startedElevated, appContainer = false, false
	t.Cleanup(func() { startedElevated, appContainer = previousElevated, previousContainer })
	t.Setenv("XDG_CONFIG_HOME", "/xdg/config")
	t.Setenv("XDG_DATA_HOME", "/xdg/data")
	t.Setenv("XDG_CACHE_HOME", "/xdg/cache")
	if got := defaultConfigDir(); got != filepath.Join("/xdg/config", "apimgr", "wordList") {
		t.Errorf("defaultConfigDir() = %q", got)
	}
	if got := defaultDataDir(); got == "" || filepath.Base(got) != "wordList" {
		t.Errorf("defaultDataDir() = %q", got)
	}
	if got := defaultCacheDir(); got != filepath.Join("/xdg/cache", "apimgr", "wordList") {
		t.Errorf("defaultCacheDir() = %q", got)
	}
	if got := defaultLogDir(); got == "" || filepath.Base(got) != "wordList" {
		t.Errorf("defaultLogDir() = %q", got)
	}
	if got := defaultUserBackupDir(); got == "" || filepath.Base(got) != "wordList" {
		t.Errorf("defaultUserBackupDir() = %q", got)
	}
	if got := DatabaseDir(); got != filepath.Join(DataDir(), "db") {
		t.Errorf("DatabaseDir() = %q", got)
	}
}

func TestSetSystemModeUpdatesPathSelection(t *testing.T) {
	defer resetOverrides()
	resetOverrides()
	previous := startedElevated
	t.Cleanup(func() { startedElevated = previous })
	SetSystemMode(false)
	if startedElevated {
		t.Fatal("SetSystemMode(false) left system paths enabled")
	}
	SetSystemMode(true)
	if !startedElevated {
		t.Fatal("SetSystemMode(true) left user paths enabled")
	}
}

func TestSystemPathBranchesAndWritableAncestor(t *testing.T) {
	defer resetOverrides()
	resetOverrides()
	t.Setenv("BACKUP_DIR", "")
	t.Setenv("DATABASE_DIR", "")
	previousElevated, previousContainer := startedElevated, appContainer
	startedElevated, appContainer = true, false
	t.Cleanup(func() { startedElevated, appContainer = previousElevated, previousContainer })
	for name, got := range map[string]string{
		"config": defaultConfigDir(), "data": defaultDataDir(), "cache": defaultCacheDir(),
		"log": defaultLogDir(), "backup": systemBackupDir(),
	} {
		if got == "" {
			t.Errorf("system %s path is empty", name)
		}
	}
	appContainer = true
	if ConfigDir() != "/config/wordList" || DataDir() != "/data/wordList" || CacheDir() != "/data/wordList/cache" || LogDir() != "/data/log/wordList" {
		t.Fatal("application-container path defaults are inconsistent")
	}
	if BackupDir() != "/data/backups/wordList" || PIDFile() != "" || DatabaseDir() != "/data/db/sqlite" {
		t.Fatal("application-container backup, PID, or database path defaults are inconsistent")
	}
	appContainer = false
	if BackupDir() == "" || PIDFile() == "" {
		t.Fatal("elevated backup and PID paths are empty")
	}
	if !isWritableAncestor(os.TempDir()) {
		t.Fatal("temporary directory was not detected as writable")
	}
	if isWritableAncestor(filepath.Join(os.TempDir(), "missing-wordList-parent", "backup")) {
		t.Fatal("missing backup hierarchy was reported writable")
	}
}

func TestContainerDetectionAndUserDirectoryFallbacks(t *testing.T) {
	t.Setenv("INVOCATION_ID", "service-manager")
	t.Setenv("RC_SVCNAME", "")
	t.Setenv("container", "")
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if detectApplicationContainer() {
		t.Fatal("service-managed startup was classified as a container")
	}
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("container", "podman")
	if !detectApplicationContainer() {
		t.Fatal("container environment marker was ignored")
	}
	t.Setenv("container", "")
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	if !detectApplicationContainer() {
		t.Fatal("Kubernetes environment marker was ignored")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	if filepath.Base(userHome()) == "" || filepath.Base(userConfigHome()) != ".config" || filepath.Base(userDataHome()) != "share" || filepath.Base(userCacheHome()) != ".cache" {
		t.Fatal("user directory fallback paths are inconsistent")
	}
}

func TestInitAllDirectoryOverrides(t *testing.T) {
	defer resetOverrides()
	resetOverrides()
	previousElevated, previousContainer := startedElevated, appContainer
	startedElevated, appContainer = false, false
	t.Cleanup(func() { startedElevated, appContainer = previousElevated, previousContainer })
	InitAll(Overrides{Config: "/flag/config", Data: "/flag/data", Cache: "/flag/cache", Log: "/flag/log", Backup: "/flag/backup", PID: "/flag/wordList.pid"})
	for name, value := range map[string]string{
		"config": ConfigDir(), "data": DataDir(), "cache": CacheDir(),
		"log": LogDir(), "backup": BackupDir(), "pid": PIDFile(),
	} {
		if value == "" || !strings.HasPrefix(value, "/flag/") {
			t.Errorf("%s override = %q", name, value)
		}
	}
	file := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if isWritableAncestor(filepath.Join(file, "nested", "backup")) {
		t.Fatal("regular file in the backup path was reported as a writable directory")
	}
}
