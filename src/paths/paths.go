package paths

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

const (
	internalOrg  = "apimgr"
	internalName = "wordList"
	projectName  = "wordList"
)

var (
	configOverride  string
	dataOverride    string
	cacheOverride   string
	logOverride     string
	backupOverride  string
	pidOverride     string
	startedElevated = initialElevation()
	containerOnce   sync.Once
	appContainer    bool
)

type Overrides struct {
	Config string
	Data   string
	Cache  string
	Log    string
	Backup string
	PID    string
}

func Init(config, data string) {
	InitAll(Overrides{Config: config, Data: data})
}

func InitAll(overrides Overrides) {
	if overrides.Config != "" {
		configOverride = overrides.Config
	}
	if overrides.Data != "" {
		dataOverride = overrides.Data
	}
	if overrides.Cache != "" {
		cacheOverride = overrides.Cache
	}
	if overrides.Log != "" {
		logOverride = overrides.Log
	}
	if overrides.Backup != "" {
		backupOverride = overrides.Backup
	}
	if overrides.PID != "" {
		pidOverride = overrides.PID
	}
}

// SetSystemMode selects platform system paths after privilege detection.
func SetSystemMode(enabled bool) {
	startedElevated = enabled
}

func ConfigDir() string {
	return resolve(configOverride, "CONFIG_DIR", defaultConfigDir())
}

func DataDir() string {
	return resolve(dataOverride, "DATA_DIR", defaultDataDir())
}

func CacheDir() string {
	if isApplicationContainer() {
		return resolve(cacheOverride, "CACHE_DIR", filepath.Join("/data", projectName, "cache"))
	}
	return resolve(cacheOverride, "CACHE_DIR", defaultCacheDir())
}

func LogDir() string {
	if isApplicationContainer() {
		return resolve(logOverride, "LOG_DIR", filepath.Join("/data", "log", projectName))
	}
	return resolve(logOverride, "LOG_DIR", defaultLogDir())
}

func BackupDir() string {
	if isApplicationContainer() {
		return resolve(backupOverride, "BACKUP_DIR", filepath.Join("/data", "backups", projectName))
	}
	if override := firstValue(backupOverride, os.Getenv("BACKUP_DIR")); override != "" {
		return override
	}
	if isWritableAncestor(systemBackupDir()) {
		return systemBackupDir()
	}
	if startedElevated {
		return filepath.Join(DataDir(), "backup")
	}
	return defaultUserBackupDir()
}

// NewTempDir creates a private, project-scoped directory beneath the OS temp
// directory for runtime artifacts that must be removed after use.
func NewTempDir() (string, error) {
	parent := filepath.Join(os.TempDir(), internalOrg)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return "", err
	}
	return os.MkdirTemp(parent, internalName+"-")
}

func PIDFile() string {
	if runtime.GOOS == "windows" || isApplicationContainer() {
		return ""
	}
	if override := firstValue(pidOverride, os.Getenv("PID_FILE")); override != "" {
		return override
	}
	if startedElevated {
		return filepath.Join("/var/run", internalOrg, internalName, internalName+".pid")
	}
	return filepath.Join(DataDir(), internalName+".pid")
}

func DatabaseDir() string {
	if value := os.Getenv("DATABASE_DIR"); value != "" {
		return value
	}
	if isApplicationContainer() {
		return "/data/db/sqlite"
	}
	return filepath.Join(DataDir(), "db")
}

func resolve(override, environment, fallback string) string {
	return firstValue(override, os.Getenv(environment), fallback)
}

func firstValue(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func defaultConfigDir() string {
	if isApplicationContainer() {
		return filepath.Join("/config", projectName)
	}
	if startedElevated {
		switch runtime.GOOS {
		case "darwin":
			return filepath.Join("/Library/Application Support", internalOrg, internalName)
		case "windows":
			return windowsSystemConfigDir(os.Getenv("ProgramData"))
		case "freebsd", "openbsd", "netbsd":
			return filepath.Join("/usr/local/etc", internalOrg, internalName)
		default:
			return filepath.Join("/etc", internalOrg, internalName)
		}
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(userHome(), "Library/Application Support", internalOrg, internalName)
	}
	return filepath.Join(userConfigHome(), internalOrg, internalName)
}

func windowsSystemConfigDir(programData string) string {
	return filepath.Join(programData, internalOrg, internalName, "config")
}

func defaultDataDir() string {
	if isApplicationContainer() {
		return filepath.Join("/data", projectName)
	}
	if startedElevated {
		switch runtime.GOOS {
		case "darwin":
			return filepath.Join("/Library/Application Support", internalOrg, internalName, "data")
		case "windows":
			return filepath.Join(os.Getenv("ProgramData"), internalOrg, internalName, "data")
		case "freebsd", "openbsd", "netbsd":
			return filepath.Join("/var/db", internalOrg, internalName)
		default:
			return filepath.Join("/var/lib", internalOrg, internalName)
		}
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(userHome(), "Library/Application Support", internalOrg, internalName)
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("LOCALAPPDATA"), internalOrg, internalName)
	}
	return filepath.Join(userDataHome(), internalOrg, internalName)
}

func defaultCacheDir() string {
	if startedElevated {
		if runtime.GOOS == "darwin" {
			return filepath.Join("/Library/Caches", internalOrg, internalName)
		}
		if runtime.GOOS == "windows" {
			return filepath.Join(os.Getenv("ProgramData"), internalOrg, internalName, "cache")
		}
		return filepath.Join("/var/cache", internalOrg, internalName)
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(userHome(), "Library/Caches", internalOrg, internalName)
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("LOCALAPPDATA"), internalOrg, internalName, "cache")
	}
	return filepath.Join(userCacheHome(), internalOrg, internalName)
}

func defaultLogDir() string {
	if isApplicationContainer() {
		return filepath.Join("/data", "log", projectName)
	}
	if startedElevated {
		if runtime.GOOS == "darwin" {
			return filepath.Join("/Library/Logs", internalOrg, internalName)
		}
		if runtime.GOOS == "windows" {
			return filepath.Join(os.Getenv("ProgramData"), internalOrg, internalName, "logs")
		}
		return filepath.Join("/var/log", internalOrg, internalName)
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(userHome(), "Library/Logs", internalOrg, internalName)
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("LOCALAPPDATA"), internalOrg, internalName, "logs")
	}
	return filepath.Join(userDataHome(), "../log", internalOrg, internalName)
}

func systemBackupDir() string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join("/Library/Backups", internalOrg, internalName)
	case "windows":
		return filepath.Join(os.Getenv("ProgramData"), "Backups", internalOrg, internalName)
	case "freebsd", "openbsd", "netbsd":
		return filepath.Join("/var/backups", internalOrg, internalName)
	default:
		return filepath.Join("/mnt/Backups", internalOrg, internalName)
	}
}

func defaultUserBackupDir() string {
	if runtime.GOOS == "darwin" {
		return filepath.Join(userHome(), "Library/Backups", internalOrg, internalName)
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("LOCALAPPDATA"), "Backups", internalOrg, internalName)
	}
	return filepath.Join(userDataHome(), "Backups", internalOrg, internalName)
}

func isWritableAncestor(path string) bool {
	root := filepath.Dir(filepath.Dir(path))
	for current := path; current != root && current != filepath.Dir(current); current = filepath.Dir(current) {
		if info, err := os.Stat(current); err == nil && !info.IsDir() {
			return false
		}
		if _, err := os.Stat(current); err == nil {
			file, err := os.CreateTemp(current, ".write-test-*")
			if err != nil {
				return false
			}
			name := file.Name()
			if err := file.Close(); err != nil {
				_ = os.Remove(name)
				return false
			}
			_ = os.Remove(name)
			return true
		}
	}
	return false
}

func isApplicationContainer() bool {
	containerOnce.Do(func() {
		appContainer = detectApplicationContainer()
	})
	return appContainer
}

func detectApplicationContainer() bool {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" {
		return false
	}
	if os.Getppid() == 1 {
		if _, err := os.Stat("/run/openrc"); err == nil {
			return false
		}
	}
	for _, path := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" || isApplicationContainerRuntime(os.Getenv("container")) {
		return true
	}
	if parent, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(os.Getppid()), "comm")); err == nil {
		name := strings.TrimSpace(string(parent))
		switch name {
		case "tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit", internalName:
			return true
		}
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		content := string(data)
		if strings.Contains(content, "docker") || strings.Contains(content, "kubepods") {
			return true
		}
	}
	return false
}

func isApplicationContainerRuntime(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "docker", "podman", "kubernetes":
		return true
	default:
		return false
	}
}

func IsApplicationContainer() bool {
	return isApplicationContainer()
}

func userHome() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "."
	}
	return home
}

func userConfigHome() string {
	if value := os.Getenv("XDG_CONFIG_HOME"); value != "" {
		return value
	}
	return filepath.Join(userHome(), ".config")
}

func userDataHome() string {
	if value := os.Getenv("XDG_DATA_HOME"); value != "" {
		return value
	}
	return filepath.Join(userHome(), ".local", "share")
}

func userCacheHome() string {
	if value := os.Getenv("XDG_CACHE_HOME"); value != "" {
		return value
	}
	return filepath.Join(userHome(), ".cache")
}
