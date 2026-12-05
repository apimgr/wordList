//go:build windows

package i2p

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func setParentDeathSignal(_ *exec.Cmd) {}

func terminateProcess(process *os.Process) error {
	return process.Kill()
}

func isManagedProcess(pid int, binary string) bool {
	image, exists := windowsProcessImage(pid)
	return exists && strings.EqualFold(filepath.Base(image), filepath.Base(binary)) && strings.Contains(strings.ToLower(image), "i2pd")
}

func processAlive(pid int) bool {
	_, exists := windowsProcessImage(pid)
	return exists
}

func windowsProcessImage(pid int) (string, bool) {
	if pid < 2 {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/FO", "CSV", "/NH").Output()
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Split(strings.TrimSpace(line), "\",\"")
		if len(fields) < 2 || strings.Trim(fields[1], "\"") != strconv.Itoa(pid) {
			continue
		}
		return strings.Trim(fields[0], "\""), true
	}
	return "", false
}
