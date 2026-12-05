//go:build windows

package audit

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/windows"
)

func setAuditFileGroup(path, groupName string) error {
	if groupName == "" {
		return nil
	}
	sid, _, accountType, err := windows.LookupSID("", groupName)
	if err != nil {
		return fmt.Errorf("resolve audit group: %w", err)
	}
	if accountType != windows.SidTypeGroup && accountType != windows.SidTypeAlias && accountType != windows.SidTypeWellKnownGroup {
		return fmt.Errorf("audit account %q is not a group", groupName)
	}
	var pinner runtime.Pinner
	pinner.Pin(sid)
	defer pinner.Unpin()
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read audit file access rules: %w", err)
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil {
		if err == nil {
			err = fmt.Errorf("audit file has no restrictive access list")
		}
		return fmt.Errorf("read audit file access list: %w", err)
	}
	entry := windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.FILE_GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
	updated, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry}, acl)
	if err != nil {
		return fmt.Errorf("prepare audit file access list: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, updated, nil); err != nil {
		return fmt.Errorf("set audit file access list: %w", err)
	}
	return nil
}
