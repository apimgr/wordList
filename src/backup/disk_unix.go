//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package backup

import (
	"fmt"
	"syscall"
)

func volumeStats(path string) (int64, int64, error) {
	var stats syscall.Statfs_t
	if err := syscall.Statfs(path, &stats); err != nil {
		return 0, 0, err
	}
	total := int64(stats.Blocks) * int64(stats.Bsize)
	free := int64(stats.Bavail) * int64(stats.Bsize)
	if total <= 0 || free < 0 {
		return 0, 0, fmt.Errorf("invalid filesystem capacity")
	}
	return total, free, nil
}

func filesystemID(path string) (string, error) {
	var stats syscall.Stat_t
	if err := syscall.Stat(path, &stats); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d", stats.Dev), nil
}
