//go:build windows

package update

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

func preserveFileSecurity(replacement, current string) error {
	if _, err := os.Lstat(current); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	descriptor, err := windows.GetNamedSecurityInfo(current, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if descriptor == nil {
		return errors.New("pending file security descriptor is unavailable")
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return err
	}
	flags := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		flags |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		flags |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(replacement, windows.SE_FILE_OBJECT, flags, owner, nil, acl, nil)
}
