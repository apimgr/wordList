//go:build windows

package privilege

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

type Directories struct {
	Config string
	Data   string
	Cache  string
	Log    string
	Backup string
	PID    string
	DB     string
}

type Identity struct{}

// SystemAccountName returns the canonical system account used by service templates.
func SystemAccountName() string { return "wordlist" }

func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func PrepareSystem(dirs Directories) (*Identity, error) {
	return nil, prepareWindowsDirectories(dirs)
}

func RemoveCreatedSystemIdentity() error { return nil }

func PrepareUser(dirs Directories) error {
	return prepareWindowsDirectories(dirs)
}

func ChownConfigTree(string, *Identity) error { return nil }
func Drop(*Identity) error                    { return nil }
func DropWithGroups(*Identity, ...int) error  { return nil }

func WithServiceIdentity(_ *Identity, fn func() error) error { return fn() }
func WithRootIdentity(fn func() error) error                 { return fn() }

func PrepareAuditLogGroup(logDir, groupName string, _ *Identity) (int, string) {
	groupName = strings.TrimSpace(groupName)
	if groupName == "" {
		return -1, ""
	}
	info, err := os.Lstat(logDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return -1, "unable to inspect log directory; using private permissions"
	}
	groupSID, _, accountType, err := windows.LookupSID("", groupName)
	if err != nil || (accountType != windows.SidTypeGroup && accountType != windows.SidTypeAlias && accountType != windows.SidTypeWellKnownGroup) {
		return -1, fmt.Sprintf("unknown or invalid audit log group %q; using private permissions", groupName)
	}
	var pinner runtime.Pinner
	pinner.Pin(groupSID)
	defer pinner.Unpin()
	descriptor, err := windows.GetNamedSecurityInfo(logDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return -1, "unable to inspect log directory access rules; using private permissions"
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil {
		return -1, "log directory has no restrictive access list; using private permissions"
	}
	entry := windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.FILE_TRAVERSE,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(groupSID),
		},
	}
	updated, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry}, acl)
	if err != nil {
		return -1, "unable to prepare log directory access rules; using private permissions"
	}
	if err := windows.SetNamedSecurityInfo(logDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, updated, nil); err != nil {
		return -1, "unable to prepare log directory access rules; using private permissions"
	}
	return -1, ""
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
		mode = fmt.Sprintf("%04o (Windows ACL mode approximation)", info.Mode().Perm())
		if descriptor, descriptorErr := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION); descriptorErr == nil && descriptor != nil {
			if sid, _, ownerErr := descriptor.Owner(); ownerErr == nil && sid != nil {
				if account, domain, _, lookupErr := sid.LookupAccount(""); lookupErr == nil {
					owner = account
					if domain != "" {
						owner = domain + `\` + account
					}
				} else {
					owner = sid.String()
				}
			}
		}
	}
	runningUser := "unavailable"
	if account, err := user.Current(); err == nil {
		runningUser = account.Username
	}
	return fmt.Errorf("directory %s is not writable (owner %s, mode %s, running user %s): %w", path, owner, mode, runningUser, cause)
}

func prepareWindowsDirectories(dirs Directories) error {
	for _, path := range []string{dirs.Config, dirs.Data, dirs.Cache, dirs.Log, dirs.Backup, dirs.DB, filepath.Dir(dirs.PID)} {
		if path == "" || path == "." {
			continue
		}
		if err := os.MkdirAll(path, 0700); err != nil {
			return fmt.Errorf("create runtime directory %s: %w", path, err)
		}
	}
	if IsElevated() {
		for _, path := range []string{
			filepath.Join(dirs.Config, "server.d"), filepath.Join(dirs.Config, "assets"),
			filepath.Join(dirs.Config, "ssl"), filepath.Join(dirs.Config, "tor"),
			filepath.Join(dirs.Config, "i2p"), filepath.Join(dirs.Data, "security"),
			filepath.Join(dirs.Data, "tor"),
		} {
			if err := secureServiceTree(path); err != nil {
				return err
			}
		}
		for _, path := range []string{filepath.Join(dirs.Config, "server.yml"), filepath.Join(dirs.Config, "secrets.yml")} {
			if _, err := os.Lstat(path); err == nil {
				if err := applyServiceACL(path, false); err != nil {
					return err
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func secureServiceTree(root string) error {
	if err := os.MkdirAll(root, 0700); err != nil {
		return fmt.Errorf("create private path %s: %w", root, err)
	}
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("inspect private path %s: %w", path, err)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("private path contains reparse point: %s", path)
		}
		return applyServiceACL(path, entry.IsDir())
	})
}

func applyServiceACL(path string, directory bool) error {
	serviceSID, _, _, err := windows.LookupSID("", `NT SERVICE\wordList`)
	if err != nil {
		return fmt.Errorf("resolve service SID for private path %s: %w", path, err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("resolve SYSTEM SID: %w", err)
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("resolve Administrators SID: %w", err)
	}
	inheritance := uint32(windows.NO_INHERITANCE)
	if directory {
		inheritance = 0x1 | 0x2
	}
	sids := []*windows.SID{serviceSID, systemSID, adminSID}
	entries := make([]windows.EXPLICIT_ACCESS, 0, len(sids))
	var pinner runtime.Pinner
	defer pinner.Unpin()
	for _, sid := range sids {
		pinner.Pin(sid)
		entries = append(entries, windows.EXPLICIT_ACCESS{AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.SET_ACCESS, Inheritance: inheritance,
			Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_UNKNOWN, TrusteeValue: windows.TrusteeValueFromSID(sid)}})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("build private ACL for %s: %w", path, err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		return fmt.Errorf("secure private path %s: %w", path, err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("verify private ACL %s: %w", path, err)
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("private ACL remains inheritable: %s", path)
	}
	acl, _, err = descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount != 3 {
		return fmt.Errorf("private ACL has unexpected principals: %s", path)
	}
	return nil
}

func CreatePIDFile(path string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create PID directory: %w", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			if _, err := fmt.Fprintf(file, "%d\n", os.Getpid()); err != nil {
				_ = file.Close()
				_ = os.Remove(path)
				return fmt.Errorf("write PID file: %w", err)
			}
			return file.Close()
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create PID file: %w", err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("inspect PID file: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("PID path must be a regular file: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read PID file: %w", err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err == nil && pid > 1 && pid != os.Getpid() && windowsProcessIsRunning(uint32(pid)) {
			return fmt.Errorf("server is already running with PID %d", pid)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove stale PID file: %w", err)
		}
	}
	return fmt.Errorf("PID file changed repeatedly during startup: %s", path)
}

func RemovePIDFile(path string) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read PID file before removal: %w", err)
	}
	if strings.TrimSpace(string(data)) != strconv.Itoa(os.Getpid()) {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove PID file: %w", err)
	}
	return nil
}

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
	pid, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
	if err != nil || pid <= 1 {
		return false, nil
	}
	return pid != uint64(os.Getpid()) && windowsProcessIsRunning(uint32(pid)), nil
}

func windowsProcessIsRunning(pid uint32) bool {
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)
	var exitCode uint32
	if err := windows.GetExitCodeProcess(handle, &exitCode); err != nil {
		return false
	}
	return exitCode == 259
}

func ChownServiceFile(string) error { return nil }
