//go:build !windows

package update

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
)

func fileOwner(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("read owner for %s", path)
	}
	return strconv.FormatUint(uint64(stat.Uid), 10), nil
}

func setFileOwner(path, owner string) error {
	uid, err := strconv.ParseUint(owner, 10, 32)
	if err != nil {
		return fmt.Errorf("parse file owner: %w", err)
	}
	return os.Chown(path, int(uid), -1)
}
