//go:build windows

package update

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func fileOwner(path string) (string, error) {
	if _, err := os.Lstat(path); err != nil {
		return "", err
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", fmt.Errorf("read file owner: %w", err)
	}
	if descriptor == nil {
		return "", fmt.Errorf("file owner is unavailable: %s", path)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", fmt.Errorf("read file owner SID: %w", err)
	}
	return owner.String(), nil
}

func setFileOwner(path, owner string) error {
	sid, err := windows.StringToSid(owner)
	if err != nil {
		return fmt.Errorf("parse file owner SID: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, sid, nil, nil, nil); err != nil {
		return fmt.Errorf("set file owner: %w", err)
	}
	return nil
}
