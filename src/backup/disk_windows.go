//go:build windows

package backup

import (
	"fmt"
	"golang.org/x/sys/windows"
	"strings"
)

func volumeStats(path string) (int64, int64, error) {
	value, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	var available, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(value, &available, &total, &free); err != nil {
		return 0, 0, fmt.Errorf("read filesystem capacity: %w", err)
	}
	return int64(total), int64(available), nil
}

func filesystemID(path string) (string, error) {
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	var mountPoint, volumeName [windows.MAX_PATH]uint16
	if err := windows.GetVolumePathName(file, &mountPoint[0], uint32(len(mountPoint))); err != nil {
		return "", err
	}
	if err := windows.GetVolumeNameForVolumeMountPoint(&mountPoint[0], &volumeName[0], uint32(len(volumeName))); err != nil {
		return "", err
	}
	return strings.ToLower(windows.UTF16ToString(volumeName[:])), nil
}
