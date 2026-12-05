//go:build windows

package display

import (
	"os"

	"golang.org/x/sys/windows"
)

func (env *DisplayEnv) detectPlatformDisplay() {
	var sessionID uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sessionID); err != nil || sessionID == 0 {
		env.DisplayType = "none"
		return
	}
	if os.Getenv("SESSIONNAME") != "" {
		env.HasDisplay, env.DisplayType = true, "windows-rdp"
		return
	}
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	getConsoleWindow := kernel32.NewProc("GetConsoleWindow")
	hwnd, _, _ := getConsoleWindow.Call()
	env.HasDisplay = hwnd != 0
	if env.HasDisplay {
		env.DisplayType = "windows"
		return
	}
	env.DisplayType = "none"
}
