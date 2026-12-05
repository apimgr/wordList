//go:build windows

package update

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"

	svcmgr "github.com/apimgr/wordList/src/svcmgr"
)

func hasUpdatePrivileges() bool { return windows.GetCurrentProcessToken().IsElevated() }

func openStagedFile(path, expectedOwner string) (*os.File, error) {
	wide, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(wide, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("staged file must be a regular non-reparse file")
	}
	file := os.NewFile(uintptr(handle), path)
	owner, err := fileOwner(path)
	if err != nil || owner != expectedOwner {
		_ = file.Close()
		return nil, errors.New("staged file owner does not match the service data owner")
	}
	return file, nil
}

func validateInstallDirectory(path string, info os.FileInfo) error {
	if !info.IsDir() {
		return fmt.Errorf("current executable directory is invalid: %s", path)
	}
	return nil
}

func validateManualInstallPath(currentPath string) error {
	info, err := os.Lstat(currentPath)
	if err != nil {
		return fmt.Errorf("inspect current executable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("current executable must be a regular non-symlink file")
	}
	if !hasUpdatePrivileges() {
		currentUser, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return fmt.Errorf("inspect current Windows user: %w", err)
		}
		owner, err := fileOwner(currentPath)
		if err != nil || owner != currentUser.User.Sid.String() {
			return errors.New("current executable is not owned by the effective user")
		}
	}
	directory := filepath.Dir(currentPath)
	dirInfo, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect current executable directory: %w", err)
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("current executable directory must be a real directory")
	}
	if !hasUpdatePrivileges() {
		probe, err := os.CreateTemp(directory, ".wordList-update-permission-check-*")
		if err != nil {
			return fmt.Errorf("current executable directory is not writable by the effective user: %w", err)
		}
		probePath := probe.Name()
		if err := probe.Close(); err != nil {
			_ = os.Remove(probePath)
			return fmt.Errorf("close install permission check: %w", err)
		}
		if err := os.Remove(probePath); err != nil {
			return fmt.Errorf("remove install permission check: %w", err)
		}
		return nil
	}
	probe, err := os.CreateTemp(directory, ".wordList-update-permission-check-*")
	if err != nil {
		return fmt.Errorf("current executable directory is not writable by the elevated process: %w", err)
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return fmt.Errorf("close install permission check: %w", err)
	}
	if err := os.Remove(probePath); err != nil {
		return fmt.Errorf("remove install permission check: %w", err)
	}
	return nil
}

func replaceBinary(currentPath, newBinaryPath string) error {
	newBesideCurrent := currentPath + ".new"
	oldPath := currentPath + ".old"
	_ = os.Remove(newBesideCurrent)
	if err := copyFile(newBinaryPath, newBesideCurrent); err != nil {
		return fmt.Errorf("copy replacement beside current binary: %w", err)
	}
	_ = os.Remove(oldPath)
	if err := os.Rename(currentPath, oldPath); err != nil {
		_ = os.Remove(newBesideCurrent)
		return fmt.Errorf("rename current binary: %w", err)
	}
	if err := os.Rename(newBesideCurrent, currentPath); err != nil {
		rollbackErr := os.Rename(oldPath, currentPath)
		_ = os.Remove(newBesideCurrent)
		if rollbackErr != nil {
			return fmt.Errorf("install new binary: %v; restore old binary: %w", err, rollbackErr)
		}
		return fmt.Errorf("install new binary: %w", err)
	}
	if err := os.Remove(oldPath); err != nil {
		return fmt.Errorf("remove temporary old binary after replacement: %w", err)
	}
	return nil
}

func syncDirectory(string) error { return nil }

func restorePreviousBinary(previousPath, currentPath string) error {
	previousInfo, err := os.Lstat(previousPath)
	if err != nil {
		return err
	}
	if !previousInfo.Mode().IsRegular() || previousInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("previous update binary is not a regular file")
	}
	failedPath := currentPath + ".failed"
	if _, err := os.Lstat(failedPath); err == nil {
		return fmt.Errorf("failed update image already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(currentPath, failedPath); err != nil {
		return fmt.Errorf("stop and rename failed update image: %w", err)
	}
	if err := os.Rename(previousPath, currentPath); err != nil {
		rollbackErr := os.Rename(failedPath, currentPath)
		if rollbackErr != nil {
			return fmt.Errorf("restore previous update binary: %v; recover failed image: %w", err, rollbackErr)
		}
		return err
	}
	return nil
}

func copyFile(source, destination string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(destination)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(destination)
		return closeErr
	}
	return nil
}

// RestartSelf launches the updated executable and exits the current process.
func RestartSelf() error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find executable for restart: %w", err)
	}
	command := exec.Command(executable, restartArgs(os.Args[1:])...)
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	command.Stdin = os.Stdin
	command.Env = updateAttemptEnvironment(UpdateAttemptVersion(executable))
	if err := command.Start(); err != nil {
		return fmt.Errorf("start updated process: %w", err)
	}
	time.Sleep(100 * time.Millisecond)
	os.Exit(0)
	return nil
}

func restartService() error {
	if svcmgr.DetectServiceManager() == svcmgr.ServiceUnknown {
		return fmt.Errorf("service manager is unavailable")
	}
	return svcmgr.Restart()
}

func restartAfterUpdate() error {
	if svcmgr.IsManagedProcess() {
		if err := svcmgr.Restart(); err == nil {
			return nil
		}
	}
	return RestartSelf()
}
