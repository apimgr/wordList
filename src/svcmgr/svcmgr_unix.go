//go:build !windows

package svcmgr

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func runWindowsService(func(context.Context) error) (bool, error) { return false, nil }

func InstallUser() error {
	binaryPath, err := currentBinaryPath()
	if err != nil {
		return err
	}
	switch runtime.GOOS {
	case "linux":
		if DetectServiceManager() != ServiceSystemd {
			return ErrNoUserServiceAvailable
		}
		if err := exec.Command("systemctl", "--user", "show-environment").Run(); err != nil {
			return fmt.Errorf("systemd user service is unavailable: %w", err)
		}
		path, err := userSystemdPath()
		if err != nil {
			return err
		}
		content := renderUserSystemdUnit(binaryPath)
		if err := writeUserServiceFile(path, []byte(content)); err != nil {
			return err
		}
		if err := exec.Command("systemctl", "--user", "daemon-reload").Run(); err != nil {
			return fmt.Errorf("reload user systemd units: %w", err)
		}
		if err := exec.Command("systemctl", "--user", "enable", "--now", appName+".service").Run(); err != nil {
			return fmt.Errorf("enable and start user service: %w", err)
		}
		return nil
	case "darwin":
		current, err := user.Current()
		if err != nil {
			return fmt.Errorf("resolve current user for launch agent: %w", err)
		}
		uid, err := strconv.Atoi(current.Uid)
		if err != nil || uid < 1 {
			return errors.New("current user has an invalid UID for launch agent")
		}
		domain := "gui/" + strconv.Itoa(uid)
		if err := exec.Command("launchctl", "print", domain).Run(); err != nil {
			return fmt.Errorf("launch agent requires an active graphical user session: %w", err)
		}
		path, err := userLaunchAgentPath()
		if err != nil {
			return err
		}
		logDir := filepath.Join(current.HomeDir, "Library", "Logs", orgName, appName)
		if err := os.MkdirAll(logDir, 0700); err != nil {
			return fmt.Errorf("create launch agent log directory: %w", err)
		}
		content, err := renderUserLaunchAgent(binaryPath, logDir)
		if err != nil {
			return err
		}
		if err := writeUserServiceFile(path, content); err != nil {
			return err
		}
		label := "com." + orgName + "." + appName
		if err := setUserLaunchAgentEnabled(true); err != nil {
			return fmt.Errorf("enable user launch agent: %w", err)
		}
		if err := exec.Command("launchctl", "bootstrap", domain, path).Run(); err != nil {
			return fmt.Errorf("load user launch agent: %w", err)
		}
		if err := exec.Command("launchctl", "kickstart", "-k", domain+"/"+label).Run(); err != nil {
			return fmt.Errorf("start user launch agent: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("user services are not supported on %s", runtime.GOOS)
	}
}

func currentBinaryPath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve current executable for user service: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	return filepath.Abs(path)
}

func userSystemdPath() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user configuration directory: %w", err)
	}
	return filepath.Join(configDir, "systemd", "user", appName+".service"), nil
}

func userLaunchAgentPath() (string, error) {
	current, err := user.Current()
	if err != nil {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	return filepath.Join(current.HomeDir, "Library", "LaunchAgents", "com."+orgName+"."+appName+".plist"), nil
}

func renderUserSystemdUnit(binaryPath string) string {
	return "[Unit]\nDescription=" + appName + " user service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=" + systemdExecArg(binaryPath) + "\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n"
}

func systemdExecArg(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return `"` + value + `"`
}

func renderUserLaunchAgent(binaryPath, logDir string) ([]byte, error) {
	var data bytes.Buffer
	data.WriteString(xml.Header)
	data.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n")
	if err := writePlistString(&data, "Label", "com."+orgName+"."+appName); err != nil {
		return nil, fmt.Errorf("render launch agent label: %w", err)
	}
	data.WriteString("<key>ProgramArguments</key><array>")
	if err := writePlistValue(&data, binaryPath); err != nil {
		return nil, fmt.Errorf("render launch agent executable: %w", err)
	}
	data.WriteString("</array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n")
	if err := writePlistString(&data, "StandardOutPath", filepath.Join(logDir, "output.log")); err != nil {
		return nil, fmt.Errorf("render launch agent stdout path: %w", err)
	}
	if err := writePlistString(&data, "StandardErrorPath", filepath.Join(logDir, "error.log")); err != nil {
		return nil, fmt.Errorf("render launch agent stderr path: %w", err)
	}
	data.WriteString("</dict>\n</plist>\n")
	return data.Bytes(), nil
}

func writePlistString(data *bytes.Buffer, key, value string) error {
	data.WriteString("<key>")
	if err := xml.EscapeText(data, []byte(key)); err != nil {
		return err
	}
	data.WriteString("</key>")
	if err := writePlistValue(data, value); err != nil {
		return err
	}
	data.WriteByte('\n')
	return nil
}

func writePlistValue(data *bytes.Buffer, value string) error {
	data.WriteString("<string>")
	if err := xml.EscapeText(data, []byte(value)); err != nil {
		return err
	}
	data.WriteString("</string>")
	return nil
}

func writeUserServiceFile(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create user service directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wordList-service-*")
	if err != nil {
		return fmt.Errorf("create temporary user service file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure temporary user service file: %w", err)
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write user service file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync user service file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close user service file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("install user service file: %w", err)
	}
	return nil
}

func userServiceInstalled() bool {
	if runtime.GOOS == "linux" {
		if DetectServiceManager() != ServiceSystemd {
			return false
		}
		userPath, userErr := userSystemdPath()
		systemPath := filepath.Join("/etc", "systemd", "system", appName+".service")
		return userErr == nil && pathExists(userPath) && !pathExists(systemPath)
	}
	if runtime.GOOS == "darwin" {
		userPath, userErr := userLaunchAgentPath()
		systemPath := filepath.Join("/Library", "LaunchDaemons", "com."+orgName+"."+appName+".plist")
		return userErr == nil && pathExists(userPath) && !pathExists(systemPath)
	}
	return false
}

// IsUserServiceInstalled reports whether the current account has its own service.
func IsUserServiceInstalled() bool { return userServiceInstalled() }

func startUserService() error {
	if runtime.GOOS == "linux" {
		return exec.Command("systemctl", "--user", "start", appName+".service").Run()
	}
	if err := setUserLaunchAgentEnabled(true); err != nil {
		return err
	}
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("resolve current user for launch agent: %w", err)
	}
	domain := "gui/" + current.Uid
	target := domain + "/com." + orgName + "." + appName
	if err := exec.Command("launchctl", "print", target).Run(); err != nil {
		path, pathErr := userLaunchAgentPath()
		if pathErr != nil {
			return pathErr
		}
		if err := exec.Command("launchctl", "bootstrap", domain, path).Run(); err != nil {
			return fmt.Errorf("load user launch agent: %w", err)
		}
	}
	return launchctlUserAction("kickstart", "-k")
}

func stopUserService() error {
	if runtime.GOOS == "linux" {
		return exec.Command("systemctl", "--user", "stop", appName+".service").Run()
	}
	return launchctlUserAction("kill", "SIGTERM")
}

func restartUserService() error {
	if runtime.GOOS == "linux" {
		return exec.Command("systemctl", "--user", "restart", appName+".service").Run()
	}
	if err := stopUserService(); err != nil {
		return err
	}
	return startUserService()
}

func disableUserService() error {
	if runtime.GOOS == "linux" {
		if err := stopUserService(); err != nil {
			return fmt.Errorf("stop user service: %w", err)
		}
		return exec.Command("systemctl", "--user", "disable", appName+".service").Run()
	}
	if err := setUserLaunchAgentEnabled(false); err != nil {
		return fmt.Errorf("disable user launch agent: %w", err)
	}
	return unloadUserLaunchAgent()
}

func uninstallUserService() error {
	if runtime.GOOS == "linux" {
		if err := exec.Command("systemctl", "--user", "disable", "--now", appName+".service").Run(); err != nil {
			return fmt.Errorf("disable user service: %w", err)
		}
		path, err := userSystemdPath()
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove user service file: %w", err)
		}
		return exec.Command("systemctl", "--user", "daemon-reload").Run()
	}
	if err := setUserLaunchAgentEnabled(false); err != nil {
		return fmt.Errorf("disable user launch agent: %w", err)
	}
	if err := unloadUserLaunchAgent(); err != nil {
		return fmt.Errorf("unload user launch agent: %w", err)
	}
	path, err := userLaunchAgentPath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove user launch agent: %w", err)
	}
	return nil
}

func setUserLaunchAgentEnabled(enabled bool) error {
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("resolve current user for launch agent: %w", err)
	}
	verb := "disable"
	if enabled {
		verb = "enable"
	}
	target := "gui/" + current.Uid + "/com." + orgName + "." + appName
	return exec.Command("launchctl", verb, target).Run()
}

func unloadUserLaunchAgent() error {
	if _, err := exec.LookPath("launchctl"); err != nil {
		return fmt.Errorf("launchctl is unavailable: %w", err)
	}
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("resolve current user for launch agent: %w", err)
	}
	target := "gui/" + current.Uid + "/com." + orgName + "." + appName
	if err := exec.Command("launchctl", "print", target).Run(); err != nil {
		return nil
	}
	return exec.Command("launchctl", "bootout", target).Run()
}

func launchctlUserAction(action string, args ...string) error {
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("resolve current user for launch agent: %w", err)
	}
	domain := "gui/" + current.Uid
	label := domain + "/com." + orgName + "." + appName
	commandArgs := append([]string{action}, args...)
	commandArgs = append(commandArgs, label)
	return exec.Command("launchctl", commandArgs...).Run()
}
