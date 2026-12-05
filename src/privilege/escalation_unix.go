//go:build !windows

package privilege

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
)

// CanEscalate reports whether a supported authorization method is available.
func CanEscalate() bool {
	if IsElevated() {
		return true
	}
	if commandSucceeds("sudo", "-n", "true") || (supportsSudoGroupDetection() && memberOfEscalationGroup()) {
		return true
	}
	if _, err := exec.LookPath("doas"); err == nil && (commandSucceeds("doas", "-n", "true") || commandSucceeds("doas", "-C", "/etc/doas.conf", "true")) {
		return true
	}
	if runtime.GOOS == "linux" && hasGUI() {
		_, err := exec.LookPath("pkexec")
		return err == nil
	}
	if runtime.GOOS == "darwin" && hasGUI() {
		_, err := exec.LookPath("osascript")
		return err == nil
	}
	return false
}

// IsInteractive reports whether standard input is connected to a terminal.
func IsInteractive() bool { return terminalAvailable() }

func HasInteractiveDesktop() bool { return false }

func ConfirmDesktopOperation(string) (bool, error) {
	return false, errors.New("desktop confirmation is not available on this platform")
}

func RunAsFallbackAvailable() bool { return false }

func RunAs([]string, string) error {
	return errors.New("windows runas is not available on this platform")
}

// Elevate re-executes the current binary through a detected privilege method.
// Callers must obtain interactive approval before invoking it.
func Elevate(args []string) error {
	if IsElevated() {
		return nil
	}
	if len(args) == 0 {
		return errors.New("cannot elevate without process arguments")
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for privilege escalation: %w", err)
	}
	argv := append([]string{executable}, args[1:]...)
	for _, method := range escalationMethods() {
		path, lookErr := exec.LookPath(method.name)
		if lookErr != nil {
			continue
		}
		methodArgs := append([]string(nil), method.prefix...)
		if method.name == "osascript" {
			methodArgs = append(methodArgs, "-e", appleScriptFor(argv))
		} else {
			methodArgs = append(methodArgs, argv...)
		}
		command := exec.Command(path, methodArgs...)
		command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
		if runErr := command.Run(); runErr == nil {
			return nil
		}
	}
	if terminalAvailable() {
		return runSu(argv)
	}
	return errors.New("all detected privilege escalation methods failed")
}

type escalationMethod struct {
	name   string
	prefix []string
}

func escalationMethods() []escalationMethod {
	methods := make([]escalationMethod, 0, 4)
	if commandSucceeds("sudo", "-n", "true") || (supportsSudoGroupDetection() && memberOfEscalationGroup()) {
		methods = append(methods, escalationMethod{name: "sudo"})
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd" || runtime.GOOS == "netbsd" {
		if _, err := exec.LookPath("doas"); err == nil && (commandSucceeds("doas", "-n", "true") || commandSucceeds("doas", "-C", "/etc/doas.conf", "true")) {
			methods = append(methods, escalationMethod{name: "doas"})
		}
	}
	if runtime.GOOS == "linux" && hasGUI() {
		methods = append(methods, escalationMethod{name: "pkexec"})
	}
	if runtime.GOOS == "darwin" && hasGUI() {
		methods = append(methods, escalationMethod{name: "osascript"})
	}
	return methods
}

func appleScriptFor(args []string) string {
	quoted := make([]string, len(args))
	for index, arg := range args {
		quoted[index] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
	}
	command := "exec " + strings.Join(quoted, " ")
	command = strings.ReplaceAll(command, `\`, `\\`)
	command = strings.ReplaceAll(command, `"`, `\"`)
	return `do shell script "` + command + `" with administrator privileges`
}

func commandSucceeds(name string, args ...string) bool {
	path, err := exec.LookPath(name)
	if err != nil {
		return false
	}
	return exec.Command(path, args...).Run() == nil
}

func memberOfEscalationGroup() bool {
	current, err := user.Current()
	if err != nil {
		return false
	}
	groups, err := current.GroupIds()
	if err != nil {
		return false
	}
	allowed := map[string]bool{"sudo": true, "wheel": true, "admin": true}
	for _, gid := range groups {
		group, lookupErr := user.LookupGroupId(gid)
		if lookupErr == nil && allowed[group.Name] {
			return true
		}
	}
	return false
}

func supportsSudoGroupDetection() bool {
	return runtime.GOOS == "linux" || runtime.GOOS == "darwin"
}

func hasGUI() bool {
	return strings.TrimSpace(os.Getenv("DISPLAY")) != "" || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != ""
}

func terminalAvailable() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func runSu(args []string) error {
	if !terminalAvailable() {
		return errors.New("privilege escalation requires an interactive terminal")
	}
	quoted := make([]string, len(args))
	for index, arg := range args {
		quoted[index] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
	}
	command := exec.Command("su", "-c", "exec "+strings.Join(quoted, " "))
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("su privilege escalation failed: %w", err)
	}
	return nil
}
