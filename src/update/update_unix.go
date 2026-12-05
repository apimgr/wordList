//go:build !windows

package update

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	svcmgr "github.com/apimgr/wordList/src/svcmgr"
	"golang.org/x/sys/unix"
)

func hasUpdatePrivileges() bool { return os.Geteuid() == 0 }

func openStagedFile(path, expectedOwner string) (*os.File, error) {
	directoryPath := filepath.Dir(path)
	directoryFD, err := unix.Open(directoryPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(directoryFD) }()
	var directoryStat unix.Stat_t
	if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
		return nil, err
	}
	if directoryStat.Mode&unix.S_IFMT != unix.S_IFDIR || fmt.Sprint(directoryStat.Uid) != expectedOwner {
		return nil, errors.New("staged directory is not a real directory owned by the service user")
	}
	fd, err := unix.Openat(directoryFD, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || fmt.Sprint(stat.Uid) != expectedOwner {
		_ = unix.Close(fd)
		return nil, errors.New("staged file is not regular or is owned by another user")
	}
	return os.NewFile(uintptr(fd), path), nil
}

func validateInstallDirectory(path string, info os.FileInfo) error {
	if info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("current executable directory is writable by an untrusted group or user: %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return fmt.Errorf("current executable directory is not root-owned: %s", path)
	}
	return nil
}

func validateManualInstallPath(currentPath string) error {
	if os.Geteuid() == 0 {
		info, err := os.Lstat(currentPath)
		if err != nil {
			return fmt.Errorf("inspect current executable: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("current executable must be a regular non-symlink file")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return errors.New("current executable is not owned by the system administrator")
		}
		directory := filepath.Dir(currentPath)
		dirInfo, err := os.Lstat(directory)
		if err != nil {
			return fmt.Errorf("inspect current executable directory: %w", err)
		}
		if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
			return errors.New("current executable directory must be a real directory")
		}
		return validateInstallDirectory(directory, dirInfo)
	}
	return validateUserInstallPath(currentPath, uint32(os.Geteuid()))
}

func validateUserInstallPath(currentPath string, effectiveUID uint32) error {
	info, err := os.Lstat(currentPath)
	if err != nil {
		return fmt.Errorf("inspect current executable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("current executable must be a regular non-symlink file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != effectiveUID {
		return errors.New("current executable is not owned by the effective user")
	}
	directory := filepath.Dir(currentPath)
	dirInfo, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect current executable directory: %w", err)
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("current executable directory must be a real directory")
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || dirStat.Uid != effectiveUID || dirInfo.Mode().Perm()&0300 != 0300 {
		return errors.New("current executable directory is not owner-writable by the effective user")
	}
	return nil
}

func replaceBinary(currentPath, newBinaryPath string) error {
	info, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("inspect current binary: %w", err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(currentPath), ".wordList-update-*")
	if err != nil {
		return fmt.Errorf("create replacement beside current binary: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	source, err := os.Open(newBinaryPath)
	if err != nil {
		_ = temporary.Close()
		return fmt.Errorf("open replacement binary: %w", err)
	}
	_, copyErr := io.Copy(temporary, source)
	closeSourceErr := source.Close()
	if copyErr != nil {
		_ = temporary.Close()
		return fmt.Errorf("copy replacement binary: %w", copyErr)
	}
	if closeSourceErr != nil {
		_ = temporary.Close()
		return fmt.Errorf("close replacement binary: %w", closeSourceErr)
	}
	if err := temporary.Chmod(info.Mode().Perm()); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("restore binary permissions: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync replacement binary: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close replacement binary: %w", err)
	}
	if err := os.Rename(temporaryPath, currentPath); err != nil {
		return fmt.Errorf("replace current binary: %w", err)
	}
	return syncDirectory(filepath.Dir(currentPath))
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func restorePreviousBinary(previousPath, currentPath string) error {
	previousInfo, err := os.Lstat(previousPath)
	if err != nil {
		return err
	}
	if !previousInfo.Mode().IsRegular() || previousInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("previous update binary is not a regular file")
	}
	previousOwner, err := fileOwner(previousPath)
	if err != nil {
		return err
	}
	currentOwner, err := fileOwner(currentPath)
	if err != nil {
		return err
	}
	if previousOwner != currentOwner {
		return errors.New("previous update binary owner does not match the installed binary")
	}
	if err := os.Chmod(previousPath, previousInfo.Mode().Perm()); err != nil {
		return fmt.Errorf("restore previous binary permissions: %w", err)
	}
	if err := os.Rename(previousPath, currentPath); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(currentPath))
}

// RestartSelf re-executes the current process after an in-place update.
func RestartSelf() error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find executable for restart: %w", err)
	}
	args := append([]string{executable}, restartArgs(os.Args[1:])...)
	return syscall.Exec(executable, args, updateAttemptEnvironment(UpdateAttemptVersion(executable)))
}

func restartService() error {
	if svcmgr.DetectServiceManager() == svcmgr.ServiceUnknown {
		return exec.ErrNotFound
	}
	return svcmgr.Restart()
}

func restartAfterUpdate() error {
	if svcmgr.IsManagedProcess() && svcmgr.DetectServiceManager() != svcmgr.ServiceUnknown {
		if err := svcmgr.Restart(); err == nil {
			return nil
		}
	}
	return RestartSelf()
}
