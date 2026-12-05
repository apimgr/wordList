//go:build windows

package main

import (
	"fmt"
	"os"
	"os/user"
	"runtime"

	"golang.org/x/sys/windows"
)

func secureClientPath(path string, directory bool) error {
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("resolve current Windows user: %w", err)
	}
	userSID, _, _, err := windows.LookupSID("", current.Username)
	if err != nil {
		return fmt.Errorf("resolve current Windows user SID: %w", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	inheritance := uint32(windows.NO_INHERITANCE)
	if directory {
		inheritance = 0x1 | 0x2
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	entries := make([]windows.EXPLICIT_ACCESS, 0, 3)
	for _, sid := range []*windows.SID{userSID, systemSID, adminSID} {
		pinner.Pin(sid)
		entries = append(entries, windows.EXPLICIT_ACCESS{AccessPermissions: windows.GENERIC_ALL, AccessMode: windows.SET_ACCESS, Inheritance: inheritance,
			Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_UNKNOWN, TrusteeValue: windows.TrusteeValueFromSID(sid)}})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("build private ACL for %s: %w", path, err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, userSID, nil, acl, nil); err != nil {
		return fmt.Errorf("secure private path %s: %w", path, err)
	}
	return verifyClientACL(path)
}

func secureClientDirectory(path string) error { return secureClientPath(path, true) }
func secureClientFile(path string) error      { return secureClientPath(path, false) }

func secureExistingClientFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("private path must be a regular file: %s", path)
	}
	return secureClientFile(path)
}

func openClientLogFile(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	current, err := os.Lstat(path)
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(opened, current) {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("client log path must be a regular file")
	}
	if err := secureExistingClientFile(path); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func verifyClientACL(path string) error {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return err
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("private path ACL still inherits: %s", path)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	current, err := user.Current()
	if err != nil {
		return err
	}
	userSID, _, _, err := windows.LookupSID("", current.Username)
	if err != nil || owner == nil || !owner.Equals(userSID) {
		return fmt.Errorf("private path is not owned by the invoking user: %s", path)
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	if acl == nil || acl.AceCount != 3 {
		return fmt.Errorf("private path ACL has unexpected principals: %s", path)
	}
	return nil
}
