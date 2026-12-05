//go:build !windows

package display

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func (env *DisplayEnv) detectPlatformDisplay() {
	if runtime.GOOS == "linux" && os.Getenv("WAYLAND_DISPLAY") != "" {
		env.HasDisplay, env.DisplayType = true, "wayland"
		return
	}
	if os.Getenv("DISPLAY") != "" {
		env.HasDisplay, env.DisplayType = true, "x11"
		return
	}
	if runtime.GOOS == "darwin" && !env.IsRemoteSession() {
		if os.Getenv("__CFBundleIdentifier") != "" {
			env.HasDisplay, env.DisplayType = true, "macos"
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, "launchctl", "managername").Output()
		if err == nil && strings.Contains(string(output), "Aqua") {
			env.HasDisplay, env.DisplayType = true, "macos"
			return
		}
	}
	env.DisplayType = "none"
}
