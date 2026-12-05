//go:build !linux && !windows

package i2p

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func setParentDeathSignal(_ *exec.Cmd) {}

func terminateProcess(process *os.Process) error {
	return process.Signal(syscall.SIGTERM)
}

func isManagedProcess(pid int, binary string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	if err != nil {
		return false
	}
	actual := filepath.Base(strings.TrimSpace(string(output)))
	return strings.EqualFold(actual, filepath.Base(binary)) && strings.Contains(strings.ToLower(actual), "i2pd")
}

func processAlive(pid int) bool {
	if pid < 2 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "ps", "-p", strconv.Itoa(pid), "-o", "pid=").Run() == nil
}
