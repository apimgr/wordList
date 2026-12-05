//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func validateClientUpdatePath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect CLI binary: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("CLI binary must be a regular non-symlink file")
	}
	directory := filepath.Dir(path)
	directoryInfo, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect CLI install directory: %w", err)
	}
	if !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("CLI install directory must be a real directory")
	}
	probe, err := os.CreateTemp(directory, ".wordList-cli-update-check-*")
	if err != nil {
		return fmt.Errorf("install directory is not writable: %w", err)
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return fmt.Errorf("close CLI install permission check: %w", err)
	}
	if err := os.Remove(probePath); err != nil {
		return fmt.Errorf("remove CLI install permission check: %w", err)
	}
	return nil
}

func restartClient(args []string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	argv := append([]string{executable}, args...)
	return syscall.Exec(executable, argv, os.Environ())
}
