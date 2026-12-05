package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var protectedUninstallRoots = map[string]struct{}{
	"/": {}, "/etc": {}, "/home": {}, "/opt": {}, "/root": {}, "/run": {},
	"/tmp": {}, "/usr": {}, "/var": {},
}

func removeServiceData(directories []string, pidFile string) error {
	validatedDirectories, validatedPID, err := validateServiceData(directories, pidFile)
	if err != nil {
		return err
	}
	for _, directory := range validatedDirectories {
		if err := os.RemoveAll(directory); err != nil {
			return fmt.Errorf("remove uninstall directory %s: %w", directory, err)
		}
	}
	if validatedPID != "" {
		if err := os.Remove(validatedPID); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove PID file %s: %w", validatedPID, err)
		}
	}
	return nil
}

func validateServiceData(directories []string, pidFile string) ([]string, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, "", fmt.Errorf("resolve home directory before uninstall: %w", err)
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return nil, "", fmt.Errorf("resolve home directory before uninstall: %w", err)
	}
	seen := make(map[string]struct{}, len(directories))
	validatedDirectories := make([]string, 0, len(directories))
	for _, directory := range directories {
		if strings.TrimSpace(directory) == "" {
			continue
		}
		absolute, err := filepath.Abs(directory)
		if err != nil {
			return nil, "", fmt.Errorf("resolve uninstall directory: %w", err)
		}
		absolute = filepath.Clean(absolute)
		if err := validateUninstallRoot(absolute, home); err != nil {
			return nil, "", err
		}
		if _, ok := seen[absolute]; ok {
			continue
		}
		seen[absolute] = struct{}{}
		validatedDirectories = append(validatedDirectories, absolute)
	}
	validatedPID := ""
	if strings.TrimSpace(pidFile) != "" {
		absolute, err := filepath.Abs(pidFile)
		if err != nil {
			return nil, "", fmt.Errorf("resolve PID file before uninstall: %w", err)
		}
		absolute = filepath.Clean(absolute)
		if err := validateUninstallRoot(filepath.Dir(absolute), home); err != nil {
			return nil, "", fmt.Errorf("refuse unsafe PID file removal: %w", err)
		}
		validatedPID = absolute
	}
	return validatedDirectories, validatedPID, nil
}

func validateUninstallRoot(path, home string) error {
	if runtime.GOOS == "windows" {
		volume := filepath.VolumeName(path)
		if path == volume+string(filepath.Separator) {
			return fmt.Errorf("refuse to remove filesystem root %s", path)
		}
	} else if _, protected := protectedUninstallRoots[path]; protected {
		return fmt.Errorf("refuse to remove protected system directory %s", path)
	}
	if path == home || isPathWithin(path, home) {
		return fmt.Errorf("refuse to remove home directory or its parent: %s", path)
	}
	return nil
}

func isPathWithin(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
