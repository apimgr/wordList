//go:build !windows

package privilege

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// Daemonize starts a detached copy unless this process is already the child.
func Daemonize(args []string) error {
	if os.Getenv("_DAEMON_CHILD") != "" {
		return nil
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate server executable: %w", err)
	}
	filtered := make([]string, 0, len(args))
	for _, arg := range args {
		if arg != "--daemon" && arg != "-d" {
			filtered = append(filtered, arg)
		}
	}
	command := exec.Command(executable, filtered...)
	command.Env = make([]string, 0, len(os.Environ())+1)
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "_DAEMON_CHILD=") {
			command.Env = append(command.Env, value)
		}
	}
	command.Env = append(command.Env, "_DAEMON_CHILD=1")
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start detached server: %w", err)
	}
	if _, err := fmt.Fprintf(os.Stdout, "Server started in background (PID %d)\n", command.Process.Pid); err != nil {
		_ = command.Process.Kill()
		_ = command.Process.Release()
		return fmt.Errorf("write daemon startup message: %w", err)
	}
	if err := command.Process.Release(); err != nil {
		return fmt.Errorf("release detached server process: %w", err)
	}
	os.Exit(0)
	return nil
}
