//go:build !windows

package privilege

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

const (
	serviceAccount     = "wordlist"
	serviceDisplayName = "wordList"
)

// SystemAccountName returns the canonical system account used by service templates.
func SystemAccountName() string { return serviceAccount }

var reservedIDs = map[int]bool{
	65534: true, 999: true, 998: true, 997: true, 996: true, 995: true,
	994: true, 993: true, 992: true, 991: true, 990: true, 989: true,
	988: true, 987: true, 986: true, 985: true, 984: true, 983: true,
	982: true, 981: true, 980: true, 101: true, 102: true, 103: true,
	104: true, 105: true, 106: true, 107: true, 108: true, 109: true,
	110: true, 170: true, 171: true, 172: true, 173: true, 174: true,
	175: true, 176: true, 177: true, 178: true, 179: true,
}

// Directories contains the paths that must exist before configuration or data files are opened.
type Directories struct {
	Config string
	Data   string
	Cache  string
	Log    string
	Backup string
	PID    string
	DB     string
}

// Identity is the service account used after a privileged start.
type Identity struct {
	UID  int
	GID  int
	Home string
}

// IsElevated reports whether the process has the privileges needed for system setup.
func IsElevated() bool { return os.Geteuid() == 0 }

// PrepareSystem creates the service identity and its directories while the process is root.
func PrepareSystem(dirs Directories) (*Identity, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("system identity setup requires root")
	}
	_, lookupErr := user.Lookup(serviceAccount)
	var unknownUser user.UnknownUserError
	createdIdentity := errors.As(lookupErr, &unknownUser)
	if err := ensureServiceAccount(dirs.Data); err != nil {
		return nil, err
	}
	if createdIdentity {
		if err := writeCreatedIdentityMarker(systemIdentityMarkerPath()); err != nil {
			return nil, fmt.Errorf("record ownership of created service identity: %w", err)
		}
	}
	identity, err := lookupIdentity()
	if err != nil {
		return nil, err
	}
	general := []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Log, dirs.DB, filepath.Dir(dirs.PID)}
	private := []string{
		filepath.Join(dirs.Config, "ssl"), filepath.Join(dirs.Config, "tor"),
		filepath.Join(dirs.Config, "i2p"), filepath.Join(dirs.Data, "security"),
		filepath.Join(dirs.Data, "tor"), filepath.Join(dirs.Data, "tor", "site"),
		filepath.Join(dirs.Data, "i2p"),
	}
	for _, path := range uniquePaths(general) {
		if path == "" || path == "." {
			continue
		}
		if err := os.MkdirAll(path, 0755); err != nil {
			return nil, fmt.Errorf("create runtime directory %s: %w", path, err)
		}
	}
	for _, path := range uniquePaths(private) {
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, fmt.Errorf("create private runtime directory %s: %w", path, err)
		}
	}
	for _, path := range uniquePaths(general) {
		if path == "" || path == "." {
			continue
		}
		if err := requireDirectory(path); err != nil {
			return nil, err
		}
		if err := os.Chmod(path, 0755); err != nil {
			return nil, fmt.Errorf("set directory permissions %s: %w", path, err)
		}
		if err := chownTreeExcept(path, identity.UID, identity.GID, false, dirs.Backup); err != nil {
			return nil, err
		}
	}
	for _, path := range uniquePaths(private) {
		if err := requireDirectory(path); err != nil {
			return nil, err
		}
		if err := os.Chmod(path, 0700); err != nil {
			return nil, fmt.Errorf("set private directory permissions %s: %w", path, err)
		}
		if err := chownTree(path, identity.UID, identity.GID, true); err != nil {
			return nil, err
		}
	}
	if dirs.Backup != "" {
		if err := os.MkdirAll(dirs.Backup, 0755); err != nil {
			return nil, fmt.Errorf("create backup directory %s: %w", dirs.Backup, err)
		}
		if err := requireDirectory(dirs.Backup); err != nil {
			return nil, err
		}
		if err := os.Chown(dirs.Backup, identity.UID, identity.GID); err != nil {
			fmt.Fprintf(os.Stderr, "WARN: unable to change backup directory ownership for %s: %v\n", dirs.Backup, err)
		} else if err := os.Chmod(dirs.Backup, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "WARN: unable to set backup directory permissions for %s: %v\n", dirs.Backup, err)
		}
	}
	return identity, nil
}

func findAvailableSystemID() (int, error) {
	for id := 899; id >= 200; id-- {
		if reservedIDs[id] {
			continue
		}
		if _, err := user.LookupId(strconv.Itoa(id)); err == nil {
			continue
		}
		if _, err := user.LookupGroupId(strconv.Itoa(id)); err == nil {
			continue
		}
		return id, nil
	}
	return 0, errors.New("no available UID/GID in safe range 200-899")
}

// RemoveCreatedSystemIdentity removes the service identity only when this
// application recorded that it created the account.
func RemoveCreatedSystemIdentity() error {
	if os.Geteuid() != 0 {
		return errors.New("removing the system service identity requires root")
	}
	return removeCreatedIdentity(systemIdentityMarkerPath(), removeServiceIdentity)
}

func systemIdentityMarkerPath() string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join("/Library/Application Support", "apimgr", ".wordList-system-identity")
	case "freebsd", "openbsd", "netbsd":
		return filepath.Join("/var/db", "apimgr", ".wordList-system-identity")
	default:
		return filepath.Join("/var/lib", "apimgr", ".wordList-system-identity")
	}
}

func writeCreatedIdentityMarker(path string) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	info, err := os.Lstat(parent)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
		return errors.New("system identity marker directory is not a protected directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return errors.New("system identity marker directory is not owned by root")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		contents, readErr := os.ReadFile(path)
		if readErr != nil || string(contents) != "created by wordList\n" {
			return errors.New("existing service identity ownership marker is invalid")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := file.WriteString("created by wordList\n"); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func removeCreatedIdentity(markerPath string, remove func() error) error {
	contents, err := os.ReadFile(markerPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read service identity ownership marker: %w", err)
	}
	if string(contents) != "created by wordList\n" {
		return errors.New("service identity ownership marker is invalid")
	}
	if err := remove(); err != nil {
		return err
	}
	if err := os.Remove(markerPath); err != nil {
		return fmt.Errorf("remove service identity ownership marker: %w", err)
	}
	return nil
}

func removeServiceIdentity() error {
	account, accountErr := user.Lookup(serviceAccount)
	if accountErr == nil {
		uid, uidErr := strconv.Atoi(account.Uid)
		gid, gidErr := strconv.Atoi(account.Gid)
		group, groupErr := user.LookupGroup(serviceAccount)
		groupID, groupIDErr := strconv.Atoi(func() string {
			if groupErr != nil {
				return ""
			}
			return group.Gid
		}())
		if uidErr != nil || gidErr != nil || groupErr != nil || groupIDErr != nil || uid < 200 || uid > 899 || uid != gid || gid != groupID {
			return errors.New("service identity no longer matches its created system account")
		}
		if err := removeSystemUser(); err != nil {
			return err
		}
	} else if _, missing := accountErr.(user.UnknownUserError); !missing {
		return fmt.Errorf("inspect service account before removal: %w", accountErr)
	}
	if _, groupErr := user.LookupGroup(serviceAccount); groupErr == nil {
		if err := removeSystemGroup(); err != nil {
			return err
		}
	} else if _, missing := groupErr.(user.UnknownGroupError); !missing {
		return fmt.Errorf("inspect service group before removal: %w", groupErr)
	}
	return nil
}

func removeSystemUser() error {
	var command string
	var args []string
	switch runtime.GOOS {
	case "linux":
		if executableAvailable("userdel") {
			command, args = "userdel", []string{serviceAccount}
		} else {
			command, args = "deluser", []string{serviceAccount}
		}
	case "darwin":
		command, args = "dscl", []string{".", "-delete", "/Users/" + serviceAccount}
	case "freebsd":
		command, args = "pw", []string{"userdel", serviceAccount}
	default:
		command, args = "userdel", []string{serviceAccount}
	}
	if err := exec.Command(command, args...).Run(); err != nil {
		return fmt.Errorf("remove service account %s: %w", serviceAccount, err)
	}
	return nil
}

func removeSystemGroup() error {
	var command string
	var args []string
	switch runtime.GOOS {
	case "linux":
		if executableAvailable("groupdel") {
			command, args = "groupdel", []string{serviceAccount}
		} else {
			command, args = "delgroup", []string{serviceAccount}
		}
	case "darwin":
		command, args = "dscl", []string{".", "-delete", "/Groups/" + serviceAccount}
	case "freebsd":
		command, args = "pw", []string{"groupdel", serviceAccount}
	default:
		command, args = "groupdel", []string{serviceAccount}
	}
	if err := exec.Command(command, args...).Run(); err != nil {
		return fmt.Errorf("remove service group %s: %w", serviceAccount, err)
	}
	return nil
}

func executableAvailable(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// PrepareUser creates user-scoped runtime directories with owner-only permissions.
func PrepareUser(dirs Directories) error {
	for _, path := range []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Log, dirs.Backup, dirs.DB, filepath.Dir(dirs.PID)} {
		if path == "" || path == "." {
			continue
		}
		if err := os.MkdirAll(path, 0700); err != nil {
			return fmt.Errorf("create user directory %s: %w", path, err)
		}
		if err := requireDirectory(path); err != nil {
			return err
		}
		if err := os.Chmod(path, 0700); err != nil {
			return fmt.Errorf("secure user directory %s: %w", path, err)
		}
	}
	for _, path := range []string{
		filepath.Join(dirs.Config, "ssl"), filepath.Join(dirs.Config, "tor"), filepath.Join(dirs.Config, "i2p"),
		filepath.Join(dirs.Data, "security"), filepath.Join(dirs.Data, "tor"), filepath.Join(dirs.Data, "tor", "site"), filepath.Join(dirs.Data, "i2p"),
	} {
		if err := os.MkdirAll(path, 0700); err != nil {
			return fmt.Errorf("create private directory %s: %w", path, err)
		}
		if err := requireDirectory(path); err != nil {
			return err
		}
		if err := os.Chmod(path, 0700); err != nil {
			return fmt.Errorf("secure private directory %s: %w", path, err)
		}
	}
	return nil
}

// ChownConfigTree transfers newly created configuration files to the service account.
func ChownConfigTree(configDir string, identity *Identity) error {
	if identity == nil {
		return nil
	}
	rootInfo, err := os.Lstat(configDir)
	if err != nil {
		return fmt.Errorf("inspect configuration directory %s: %w", configDir, err)
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("configuration directory must be a real directory: %s", configDir)
	}
	if err := os.Chown(configDir, identity.UID, identity.GID); err != nil {
		return fmt.Errorf("set owner on configuration directory %s: %w", configDir, err)
	}
	if err := os.Chmod(configDir, 0755); err != nil {
		return fmt.Errorf("set permissions on configuration directory %s: %w", configDir, err)
	}
	entries, err := os.ReadDir(configDir)
	if err != nil {
		return fmt.Errorf("read configuration directory %s: %w", configDir, err)
	}
	for _, entry := range entries {
		path := filepath.Join(configDir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect configuration path %s: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("configuration path must not be a symlink: %s", path)
		}
		if entry.IsDir() {
			private := entry.Name() == "server.d" || entry.Name() == "assets" || entry.Name() == "ssl" || entry.Name() == "tor" || entry.Name() == "i2p"
			if private {
				if err := os.Chmod(path, 0700); err != nil {
					return fmt.Errorf("secure configuration directory %s: %w", path, err)
				}
			}
			if err := chownTree(path, identity.UID, identity.GID, private); err != nil {
				return err
			}
			continue
		}
		if err := os.Chown(path, identity.UID, identity.GID); err != nil {
			return fmt.Errorf("set owner on configuration file %s: %w", path, err)
		}
		if err := os.Chmod(path, 0600); err != nil {
			return fmt.Errorf("secure configuration file %s: %w", path, err)
		}
	}
	return nil
}

// Drop changes the process to the service account and verifies the effective identity.
func Drop(identity *Identity) error {
	return DropWithGroups(identity)
}

// DropWithGroups drops privileges while retaining explicitly configured read groups.
func DropWithGroups(identity *Identity, extraGroups ...int) error {
	if identity == nil {
		return errors.New("service identity is unavailable")
	}
	if os.Geteuid() != 0 {
		return errors.New("privilege drop requires root")
	}
	groups := []int{identity.GID}
	for _, groupID := range extraGroups {
		if groupID < 0 || groupID == identity.GID {
			continue
		}
		groups = append(groups, groupID)
	}
	if err := syscall.Setgroups(groups); err != nil {
		return fmt.Errorf("set service supplementary groups: %w", err)
	}
	if err := syscall.Setgid(identity.GID); err != nil {
		return fmt.Errorf("set service group: %w", err)
	}
	if err := syscall.Setuid(identity.UID); err != nil {
		return fmt.Errorf("set service user: %w", err)
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return errors.New("privilege drop verification failed")
	}
	if err := os.Setenv("HOME", identity.Home); err != nil {
		return fmt.Errorf("set service HOME: %w", err)
	}
	return nil
}

// WithServiceIdentity runs fn with the service account's effective identity,
// then restores the caller's effective identity and supplementary groups.
func WithServiceIdentity(identity *Identity, fn func() error) (returnErr error) {
	if fn == nil {
		return errors.New("service identity callback is required")
	}
	if identity == nil {
		return errors.New("service identity is unavailable")
	}
	if os.Geteuid() != 0 {
		return fn()
	}
	groups, err := syscall.Getgroups()
	if err != nil {
		return fmt.Errorf("read supplementary groups: %w", err)
	}
	oldGID := os.Getegid()
	oldUID := os.Geteuid()
	oldHome, hadHome := os.LookupEnv("HOME")
	if err := syscall.Setgroups([]int{identity.GID}); err != nil {
		return fmt.Errorf("set service supplementary groups: %w", err)
	}
	if err := syscall.Setegid(identity.GID); err != nil {
		_ = syscall.Setgroups(groups)
		return fmt.Errorf("set service group: %w", err)
	}
	if err := syscall.Seteuid(identity.UID); err != nil {
		_ = syscall.Setegid(oldGID)
		_ = syscall.Setgroups(groups)
		return fmt.Errorf("set service user: %w", err)
	}
	defer func() {
		var restoreErr error
		if err := syscall.Seteuid(oldUID); err != nil {
			restoreErr = err
		} else if err := syscall.Setegid(oldGID); err != nil {
			restoreErr = err
		} else if err := syscall.Setgroups(groups); err != nil {
			restoreErr = err
		}
		if hadHome {
			if err := os.Setenv("HOME", oldHome); err != nil {
				restoreErr = errors.Join(restoreErr, err)
			}
		} else if err := os.Unsetenv("HOME"); err != nil {
			restoreErr = errors.Join(restoreErr, err)
		}
		if restoreErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("restore caller identity: %w", restoreErr))
		}
	}()
	if err := os.Setenv("HOME", identity.Home); err != nil {
		return fmt.Errorf("set service HOME: %w", err)
	}
	returnErr = fn()
	return returnErr
}

// WithRootIdentity runs fn as root when the process retained its saved root UID.
func WithRootIdentity(fn func() error) (returnErr error) {
	if fn == nil {
		return errors.New("root identity callback is required")
	}
	if os.Geteuid() == 0 {
		return fn()
	}
	if os.Getuid() != 0 {
		return errors.New("root identity was not retained")
	}
	oldUID := os.Geteuid()
	if err := syscall.Seteuid(0); err != nil {
		return fmt.Errorf("restore root effective user: %w", err)
	}
	defer func() {
		if err := syscall.Seteuid(oldUID); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("restore service effective user: %w", err))
		}
	}()
	returnErr = fn()
	return returnErr
}

// PrepareAuditLogGroup prepares system-mode log directory traversal for an existing audit group.
// An unknown or unusable group is returned as a warning so startup can continue privately.
func PrepareAuditLogGroup(logDir, groupName string, identity *Identity) (int, string) {
	groupName = strings.TrimSpace(groupName)
	if identity == nil || groupName == "" {
		return -1, ""
	}
	group, err := user.LookupGroup(groupName)
	if err != nil {
		return -1, fmt.Sprintf("unknown audit log group %q; using private permissions", groupName)
	}
	groupID, err := strconv.Atoi(group.Gid)
	if err != nil || groupID < 0 {
		return -1, fmt.Sprintf("invalid audit log group %q; using private permissions", groupName)
	}
	pathInfo, err := os.Lstat(logDir)
	if err != nil || !pathInfo.IsDir() || pathInfo.Mode()&os.ModeSymlink != 0 {
		return -1, fmt.Sprintf("unable to inspect log directory for audit group %q; using private permissions", groupName)
	}
	directory, err := os.Open(logDir)
	if err != nil {
		return -1, fmt.Sprintf("unable to open log directory for audit group %q; using private permissions", groupName)
	}
	defer func() { _ = directory.Close() }()
	openedInfo, err := directory.Stat()
	if err != nil || !openedInfo.IsDir() || !os.SameFile(pathInfo, openedInfo) {
		return -1, fmt.Sprintf("log directory changed while preparing audit group %q; using private permissions", groupName)
	}
	if err := directory.Chown(identity.UID, groupID); err != nil {
		_ = directory.Chown(identity.UID, identity.GID)
		_ = directory.Chmod(0700)
		return -1, fmt.Sprintf("unable to prepare audit log group %q; using private permissions", groupName)
	}
	if err := directory.Chmod(0750); err != nil {
		_ = directory.Chown(identity.UID, identity.GID)
		_ = directory.Chmod(0700)
		return -1, fmt.Sprintf("unable to prepare audit log group %q; using private permissions", groupName)
	}
	return groupID, ""
}

func ensureServiceAccount(home string) error {
	if _, err := user.Lookup(serviceAccount); err == nil {
		return nil
	}
	id, err := findAvailableSystemID()
	if err != nil {
		return err
	}
	gecos := serviceDisplayName + " service account"
	switch runtime.GOOS {
	case "linux":
		if command, err := exec.LookPath("useradd"); err == nil {
			groupCommand, groupErr := exec.LookPath("groupadd")
			if groupErr != nil {
				return errors.New("cannot create the service account: groupadd is required")
			}
			if err := exec.Command(groupCommand, "--system", "--gid", strconv.Itoa(id), serviceAccount).Run(); err != nil {
				return fmt.Errorf("create service group %s: %w", serviceAccount, err)
			}
			if err := exec.Command(command, "--badname", "--system", "--uid", strconv.Itoa(id), "--gid", strconv.Itoa(id), "--no-create-home", "--home-dir", home, "--shell", "/sbin/nologin", "--comment", gecos, serviceAccount).Run(); err != nil {
				if _, lookupErr := user.Lookup(serviceAccount); lookupErr != nil {
					return fmt.Errorf("create service account %s: %w", serviceAccount, err)
				}
				return nil
			}
			return nil
		}
		addgroup, groupErr := exec.LookPath("addgroup")
		adduser, userErr := exec.LookPath("adduser")
		if groupErr == nil && userErr == nil {
			if err := exec.Command(addgroup, "-S", "-g", strconv.Itoa(id), serviceAccount).Run(); err != nil {
				return fmt.Errorf("create service group %s: %w", serviceAccount, err)
			}
			if err := exec.Command(adduser, "-S", "-D", "-H", "-u", strconv.Itoa(id), "-h", home, "-G", serviceAccount, "-s", "/sbin/nologin", "-g", gecos, serviceAccount).Run(); err != nil {
				if _, lookupErr := user.Lookup(serviceAccount); lookupErr != nil {
					return fmt.Errorf("create service account %s: %w", serviceAccount, err)
				}
			}
			return nil
		}
		return errors.New("cannot create the service account: useradd or adduser is required")
	case "freebsd":
		pw, err := exec.LookPath("pw")
		if err != nil {
			return errors.New("cannot create the service account: pw is unavailable")
		}
		if err := exec.Command(pw, "groupadd", "-g", strconv.Itoa(id), serviceAccount).Run(); err != nil {
			return fmt.Errorf("create service group %s: %w", serviceAccount, err)
		}
		if err := exec.Command(pw, "useradd", serviceAccount, "-u", strconv.Itoa(id), "-g", strconv.Itoa(id), "-d", home, "-s", "/usr/sbin/nologin", "-c", gecos, "-M").Run(); err != nil {
			return fmt.Errorf("create service account %s: %w", serviceAccount, err)
		}
		return nil
	case "openbsd", "netbsd":
		groupadd, groupErr := exec.LookPath("groupadd")
		useradd, userErr := exec.LookPath("useradd")
		if groupErr != nil || userErr != nil {
			return errors.New("cannot create the service account: groupadd and useradd are required")
		}
		if err := exec.Command(groupadd, "-g", strconv.Itoa(id), serviceAccount).Run(); err != nil {
			return fmt.Errorf("create service group %s: %w", serviceAccount, err)
		}
		if err := exec.Command(useradd, "-u", strconv.Itoa(id), "-g", strconv.Itoa(id), "-d", home, "-s", "/sbin/nologin", "-c", gecos, serviceAccount).Run(); err != nil {
			return fmt.Errorf("create service account %s: %w", serviceAccount, err)
		}
		return nil
	case "darwin":
		return createDarwinAccount(home, id, gecos)
	default:
		return fmt.Errorf("automatic service account creation is not supported on %s", runtime.GOOS)
	}
}

func lookupIdentity() (*Identity, error) {
	account, err := user.Lookup(serviceAccount)
	if err != nil {
		return nil, fmt.Errorf("lookup service account %s: %w", serviceAccount, err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return nil, fmt.Errorf("invalid UID for service account %s", serviceAccount)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return nil, fmt.Errorf("invalid GID for service account %s", serviceAccount)
	}
	group, err := user.LookupGroup(serviceAccount)
	if err != nil {
		return nil, fmt.Errorf("lookup service group %s: %w", serviceAccount, err)
	}
	groupID, err := strconv.Atoi(group.Gid)
	if err != nil || groupID != gid {
		return nil, fmt.Errorf("service account %s must use its dedicated %s group", serviceAccount, serviceAccount)
	}
	shell, err := lookupAccountShell()
	if err != nil {
		return nil, fmt.Errorf("inspect service account %s shell: %w", serviceAccount, err)
	}
	if err := validateSystemAccount(uid, gid, shell); err != nil {
		return nil, fmt.Errorf("service account %s conflicts with required system identity: %w", serviceAccount, err)
	}
	return &Identity{UID: uid, GID: gid, Home: account.HomeDir}, nil
}

func validateSystemAccount(uid, gid int, shell string) error {
	if uid < 1 || uid > 999 || gid < 1 || gid > 999 {
		return fmt.Errorf("UID %d and GID %d must be system IDs from 1 through 999", uid, gid)
	}
	shell = strings.TrimSpace(shell)
	if shell != "/sbin/nologin" && shell != "/usr/sbin/nologin" && filepath.Base(shell) != "false" {
		return fmt.Errorf("login shell %q is not allowed", shell)
	}
	return nil
}

func lookupAccountShell() (string, error) {
	if runtime.GOOS == "darwin" {
		output, err := exec.Command("dscl", ".", "-read", "/Users/"+serviceAccount, "UserShell").Output()
		if err != nil {
			return "", err
		}
		fields := strings.Fields(string(output))
		if len(fields) < 2 || fields[0] != "UserShell:" {
			return "", errors.New("directory service returned no account shell")
		}
		return fields[1], nil
	}
	if _, err := exec.LookPath("getent"); err == nil {
		output, lookupErr := exec.Command("getent", "passwd", serviceAccount).Output()
		if lookupErr == nil {
			if shell, ok := parsePasswdShell(string(output), serviceAccount); ok {
				return shell, nil
			}
		}
	}
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return "", err
	}
	if shell, ok := parsePasswdShell(string(data), serviceAccount); ok {
		return shell, nil
	}
	return "", errors.New("account shell was not found")
}

func parsePasswdShell(data, account string) (string, bool) {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) == 7 && fields[0] == account {
			return fields[6], true
		}
	}
	return "", false
}

func createDarwinAccount(home string, id int, gecos string) error {
	dscl, err := exec.LookPath("dscl")
	if err != nil {
		return errors.New("cannot create the service account: dscl is unavailable")
	}
	groupPath := "/Groups/" + serviceAccount
	userPath := "/Users/" + serviceAccount
	groupValues := [][]string{{"PrimaryGroupID", strconv.Itoa(id)}, {"RealName", gecos}}
	if err := exec.Command(dscl, ".", "-create", groupPath).Run(); err != nil {
		if _, lookupErr := user.LookupGroup(serviceAccount); lookupErr != nil {
			return fmt.Errorf("create service group %s: %w", serviceAccount, err)
		}
	}
	for _, value := range groupValues {
		if err := exec.Command(dscl, ".", "-create", groupPath, value[0], value[1]).Run(); err != nil {
			return fmt.Errorf("configure service group %s: %w", serviceAccount, err)
		}
	}
	if err := exec.Command(dscl, ".", "-create", userPath).Run(); err != nil {
		return fmt.Errorf("create service account %s: %w", serviceAccount, err)
	}
	userValues := [][]string{
		{"UniqueID", strconv.Itoa(id)}, {"PrimaryGroupID", strconv.Itoa(id)},
		{"NFSHomeDirectory", home}, {"UserShell", "/usr/sbin/nologin"}, {"RealName", gecos},
	}
	for _, value := range userValues {
		if err := exec.Command(dscl, ".", "-create", userPath, value[0], value[1]).Run(); err != nil {
			return fmt.Errorf("configure service account %s: %w", serviceAccount, err)
		}
	}
	return nil
}

func chownTree(root string, uid, gid int, private bool) error {
	if err := requireDirectory(root); err != nil {
		return err
	}
	return chownTreeExcept(root, uid, gid, private, "")
}

func requireDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect runtime directory %s: %w", path, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("runtime path must be a real directory: %s", path)
	}
	return nil
}

func chownTreeExcept(root string, uid, gid int, private bool, excluded string) error {
	if excluded != "" {
		excluded = filepath.Clean(excluded)
	}
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("inspect runtime path %s: %w", path, err)
		}
		if excluded != "" && filepath.Clean(path) == excluded {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect runtime path %s: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if err := os.Chown(path, uid, gid); err != nil {
			return fmt.Errorf("set owner on runtime path %s: %w", path, err)
		}
		if private {
			mode := os.FileMode(0600)
			if info.IsDir() {
				mode = 0700
			}
			if err := os.Chmod(path, mode); err != nil {
				return fmt.Errorf("set private permissions on %s: %w", path, err)
			}
		}
		return nil
	})
}

func uniquePaths(paths []string) []string {
	seen := make(map[string]struct{}, len(paths))
	result := make([]string, 0, len(paths))
	for _, path := range paths {
		if path == "" {
			continue
		}
		clean := filepath.Clean(path)
		if _, exists := seen[clean]; exists {
			continue
		}
		seen[clean] = struct{}{}
		result = append(result, clean)
	}
	return result
}

// VerifyWritable creates and removes a probe file without exposing its contents.
func VerifyWritable(path string) error {
	file, err := os.CreateTemp(path, ".write-probe-*")
	if err != nil {
		return writablePathError(path, err)
	}
	name := file.Name()
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return writablePathError(path, fmt.Errorf("close write probe: %w", err))
	}
	if err := os.Remove(name); err != nil {
		return writablePathError(path, fmt.Errorf("remove write probe: %w", err))
	}
	return nil
}

func writablePathError(path string, cause error) error {
	owner := "unavailable"
	mode := "unavailable"
	if info, err := os.Stat(path); err == nil {
		mode = fmt.Sprintf("%04o", info.Mode().Perm())
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			if account, lookupErr := user.LookupId(strconv.FormatUint(uint64(stat.Uid), 10)); lookupErr == nil {
				owner = account.Username
			}
		}
	}
	runningUser := "unavailable"
	if account, err := user.Current(); err == nil {
		runningUser = account.Username
	}
	return fmt.Errorf("directory %s is not writable (owner %s, mode %s, running user %s): %w", path, owner, mode, runningUser, cause)
}

// CreatePIDFile rejects a live instance and replaces only stale regular PID files.
func CreatePIDFile(path string) error {
	if path == "" {
		return nil
	}
	if err := requireDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	for attempt := 0; attempt < 2; attempt++ {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err == nil {
			mode := os.FileMode(0644)
			if os.Geteuid() != 0 {
				mode = 0600
			}
			if err := file.Chmod(mode); err != nil {
				_ = file.Close()
				_ = os.Remove(path)
				return fmt.Errorf("secure PID file %s: %w", path, err)
			}
			if _, err := fmt.Fprintf(file, "%d\n", os.Getpid()); err != nil {
				_ = file.Close()
				_ = os.Remove(path)
				return fmt.Errorf("write PID file %s: %w", path, err)
			}
			if err := file.Sync(); err != nil {
				_ = file.Close()
				_ = os.Remove(path)
				return fmt.Errorf("sync PID file %s: %w", path, err)
			}
			if err := file.Close(); err != nil {
				_ = os.Remove(path)
				return fmt.Errorf("close PID file %s: %w", path, err)
			}
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create PID file %s: %w", path, err)
		}
		info, statErr := os.Lstat(path)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("inspect PID file %s: %w", path, statErr)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("PID path must be a regular file: %s", path)
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return fmt.Errorf("read PID file %s: %w", path, readErr)
		}
		pid, parseErr := strconv.Atoi(strings.TrimSpace(string(data)))
		if parseErr == nil && pid > 1 && pid != os.Getpid() && processIsRunning(pid) {
			return fmt.Errorf("server is already running with PID %d", pid)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale PID file %s: %w", path, err)
		}
	}
	return fmt.Errorf("PID file changed repeatedly during startup: %s", path)
}

// RemovePIDFile removes the file only when it still names this process.
func RemovePIDFile(path string) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read PID file before removal %s: %w", path, err)
	}
	if strings.TrimSpace(string(data)) != strconv.Itoa(os.Getpid()) {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove PID file %s: %w", path, err)
	}
	return nil
}

// PIDFileActive reports whether a regular PID file names a live instance of this binary.
func PIDFileActive(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect PID file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("PID path must be a regular file: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read PID file: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 {
		return false, nil
	}
	return pid != os.Getpid() && processIsRunning(pid), nil
}

// ChownServiceFile assigns a root-created backup artifact to the service identity.
func ChownServiceFile(path string) error {
	identity, err := lookupIdentity()
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect service artifact %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("service artifact must be a regular file: %s", path)
	}
	if err := os.Chown(path, identity.UID, identity.GID); err != nil {
		return fmt.Errorf("set service artifact owner %s: %w", path, err)
	}
	return nil
}

func processIsRunning(pid int) bool {
	err := syscall.Kill(pid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return false
	}
	if err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	if runtime.GOOS == "linux" {
		target, readErr := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
		if readErr != nil {
			return true
		}
		return filepath.Base(strings.TrimSuffix(target, " (deleted)")) == filepath.Base(os.Args[0])
	}
	return true
}
