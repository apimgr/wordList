//go:build gui && (linux || darwin)

package main

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func autoStartPath() (string, error) {
	home := userHomeDir()
	if home == "" {
		return "", errors.New("user home directory is unavailable")
	}
	if os.Getenv("XDG_CONFIG_HOME") != "" && runtimeGOOS() == "linux" {
		return filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "autostart", "wordList-cli.desktop"), nil
	}
	if runtimeGOOS() == "darwin" {
		return filepath.Join(home, "Library", "LaunchAgents", "org.apimgr.wordList-cli.plist"), nil
	}
	return filepath.Join(home, ".config", "autostart", "wordList-cli.desktop"), nil
}

func autoStartEnabled() bool {
	path, err := autoStartPath()
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

func setAutoStart(enabled bool) error {
	path, err := autoStartPath()
	if err != nil {
		return err
	}
	if !enabled {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	var contents string
	if runtimeGOOS() == "darwin" {
		var escaped strings.Builder
		if err := xml.EscapeText(&escaped, []byte(executable)); err != nil {
			return err
		}
		contents = fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>org.apimgr.wordList-cli</string><key>ProgramArguments</key><array><string>%s</string></array><key>RunAtLoad</key><true/></dict></plist>\n", escaped.String())
	} else {
		quoted := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n").Replace(executable)
		contents = fmt.Sprintf("[Desktop Entry]\nType=Application\nName=WordList CLI\nExec=\"%s\"\nTerminal=true\nX-GNOME-Autostart-enabled=true\n", quoted)
	}
	return os.WriteFile(path, []byte(contents), 0600)
}

func runtimeGOOS() string { return goos }
