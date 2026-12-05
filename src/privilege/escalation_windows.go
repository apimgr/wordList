//go:build windows

package privilege

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// CanEscalate reports whether the current interactive administrator can use UAC.
func CanEscalate() bool {
	if IsElevated() {
		return true
	}
	return HasInteractiveDesktop() || RunAsFallbackAvailable()
}

// HasInteractiveDesktop reports whether this process can reach a user's input desktop.
func HasInteractiveDesktop() bool {
	var sessionID uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &sessionID); err != nil || sessionID == 0 {
		return false
	}
	user32 := windows.NewLazySystemDLL("user32.dll")
	openInputDesktop := user32.NewProc("OpenInputDesktop")
	closeDesktop := user32.NewProc("CloseDesktop")
	desktop, _, _ := openInputDesktop.Call(0, 0, 0x0001)
	if desktop == 0 {
		return false
	}
	_, _, _ = closeDesktop.Call(desktop)
	return true
}

// ConfirmDesktopOperation asks for consent using the current interactive desktop.
func ConfirmDesktopOperation(prompt string) (bool, error) {
	message, err := windows.UTF16PtrFromString(prompt)
	if err != nil {
		return false, fmt.Errorf("encode desktop confirmation: %w", err)
	}
	title, _ := windows.UTF16PtrFromString("wordList")
	result, err := windows.MessageBox(0, message, title, 0x00000004|0x00000030|0x00010000)
	if err != nil {
		return false, fmt.Errorf("show desktop confirmation: %w", err)
	}
	return result == 6, nil
}

// IsInteractive reports whether the process is attached to an interactive console.
func IsInteractive() bool {
	input, err := windows.GetStdHandle(windows.STD_INPUT_HANDLE)
	if err != nil || input == windows.InvalidHandle {
		return false
	}
	var mode uint32
	return windows.GetConsoleMode(input, &mode) == nil
}

// Elevate starts the current command through the Windows UAC runas verb.
func Elevate(args []string) error {
	if IsElevated() {
		return nil
	}
	if !HasInteractiveDesktop() {
		return errors.New("Windows elevation requires an interactive desktop")
	}
	if len(args) == 0 {
		return errors.New("cannot elevate without process arguments")
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for UAC elevation: %w", err)
	}
	arguments := make([]string, 0, len(args)-1)
	for _, arg := range args[1:] {
		arguments = append(arguments, windows.EscapeArg(arg))
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(executable)
	argumentLine, _ := windows.UTF16PtrFromString(strings.Join(arguments, " "))
	workingDirectory, _ := os.Getwd()
	cwd, _ := windows.UTF16PtrFromString(workingDirectory)
	if err := windows.ShellExecute(0, verb, file, argumentLine, cwd, windows.SW_NORMAL); err != nil {
		return fmt.Errorf("UAC elevation failed: %w", err)
	}
	return nil
}

// RunAsFallbackAvailable reports whether a console can invoke the Windows runas prompt.
func RunAsFallbackAvailable() bool {
	return IsInteractive() && runasExecutableAvailable()
}

func runasExecutableAvailable() bool {
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	if root == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(root, "System32", "runas.exe"))
	return err == nil && info.Mode().IsRegular()
}

// RunAs starts the requested operation through Windows' own credential prompt.
func RunAs(args []string, account string) error {
	if !RunAsFallbackAvailable() {
		return errors.New("Windows runas fallback requires an interactive console")
	}
	if len(args) == 0 {
		return errors.New("cannot elevate without process arguments")
	}
	if !ValidRunAsAccount(account) {
		return errors.New("invalid Windows target account name")
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for Windows runas: %w", err)
	}
	commandArgs := make([]string, 0, len(args))
	commandArgs = append(commandArgs, windows.EscapeArg(executable))
	for _, arg := range args[1:] {
		commandArgs = append(commandArgs, windows.EscapeArg(arg))
	}
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	runas := filepath.Join(root, "System32", "runas.exe")
	command := exec.Command(runas, "/user:"+account, strings.Join(commandArgs, " "))
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("Windows runas failed: %w", err)
	}
	return nil
}
