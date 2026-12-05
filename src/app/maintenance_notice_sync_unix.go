//go:build !windows

package app

import (
	"fmt"
	"os"
)

func syncMaintenanceNoticeDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open maintenance notice directory: %w", err)
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync maintenance notice directory: %w", err)
	}
	return nil
}
