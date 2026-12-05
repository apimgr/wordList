//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

func clientUnicodeSupported(enabled bool) bool {
	if !enabled || !term.IsTerminal(int(os.Stdout.Fd())) || os.Getenv("TERM") == "dumb" {
		return false
	}
	codePage, err := windows.GetConsoleOutputCP()
	return err == nil && codePage == 65001
}
