//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package backup

import (
	"fmt"
	"path/filepath"
)

func volumeStats(string) (int64, int64, error) {
	return 0, 0, fmt.Errorf("filesystem capacity checks are unavailable on this platform")
}

func filesystemID(path string) (string, error) {
	return filepath.Abs(path)
}
