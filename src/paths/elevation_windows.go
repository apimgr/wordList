//go:build windows

package paths

import "golang.org/x/sys/windows"

func initialElevation() bool { return windows.GetCurrentProcessToken().IsElevated() }
