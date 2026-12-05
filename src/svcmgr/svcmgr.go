package svcmgr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/privilege"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

const (
	appName = "wordList"
	orgName = "apimgr"
)

var ErrNoUserServiceAvailable = errors.New("no per-user service manager is available")

// RunWindowsService delegates application startup and shutdown to the Windows SCM when applicable.
func RunWindowsService(run func(context.Context) error) (bool, error) {
	if run == nil {
		return false, errors.New("service runtime is required")
	}
	return runWindowsService(run)
}

// ServiceType represents the type of service manager
type ServiceType int

// ServiceStatus describes the installed service and its current state.
type ServiceStatus struct {
	Installed bool
	State     string
	AutoStart string
	PID       string
}

const (
	ServiceUnknown ServiceType = iota
	ServiceSystemd
	ServiceOpenRC
	ServiceRunit
	ServiceS6
	ServiceSysV
	ServiceLaunchd
	ServiceWindows
	ServiceBSDRC
)

// DetectServiceManager detects the system's service manager
func DetectServiceManager() ServiceType {
	return detectServiceManager(runtime.GOOS, pathExists, exec.LookPath, s6SupervisorRunning)
}

// RestartsOnFailure reports whether this manager supervises a non-zero exit.
func RestartsOnFailure(manager ServiceType) bool {
	switch manager {
	case ServiceSystemd, ServiceRunit, ServiceS6, ServiceLaunchd, ServiceBSDRC:
		return true
	default:
		return false
	}
}

// IsManagedProcess reports whether a service manager launched this server process.
func IsManagedProcess() bool {
	for _, key := range []string{"INVOCATION_ID", "RC_SVCNAME", "LAUNCH_JOB_LABEL", "NOTIFY_SOCKET"} {
		if os.Getenv(key) != "" {
			return true
		}
	}
	if runtime.GOOS == "linux" {
		if parent, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(os.Getppid()), "comm")); err == nil {
			switch strings.TrimSpace(string(parent)) {
			case "runsv", "s6-supervise":
				return true
			}
		}
	}
	return false
}

func detectServiceManager(goos string, exists func(string) bool, lookPath func(string) (string, error), s6Running func() bool) ServiceType {
	switch goos {
	case "linux":
		if exists("/run/systemd/system") {
			return ServiceSystemd
		}
		if exists("/sbin/openrc-run") && exists("/run/openrc") {
			return ServiceOpenRC
		}
		if exists("/etc/runit") || commandExists(lookPath, "sv") {
			return ServiceRunit
		}
		if commandExists(lookPath, "s6-svc") && s6Running() {
			return ServiceS6
		}
		if exists("/etc/init.d/") && (commandExists(lookPath, "update-rc.d") || commandExists(lookPath, "chkconfig")) {
			return ServiceSysV
		}
		return ServiceUnknown

	case "darwin", "macos":
		return ServiceLaunchd

	case "windows":
		return ServiceWindows

	case "freebsd", "openbsd", "netbsd":
		return ServiceBSDRC

	default:
		return ServiceUnknown
	}
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func commandExists(lookPath func(string) (string, error), command string) bool {
	_, err := lookPath(command)
	return err == nil
}

func s6SupervisorRunning() bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		command, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err == nil && strings.Contains(string(command), "s6-svscan") {
			return true
		}
	}
	return false
}

// Install installs the service for the detected service manager
func Install() error {
	if userServiceInstalled() {
		return errors.New("a user service is already installed; uninstall it before installing a system service")
	}
	serviceType := DetectServiceManager()

	switch serviceType {
	case ServiceSystemd:
		return installSystemd()
	case ServiceOpenRC:
		return installOpenRC()
	case ServiceRunit:
		return installRunit()
	case ServiceS6:
		return installS6()
	case ServiceSysV:
		return installSysV()
	case ServiceLaunchd:
		return installLaunchd()
	case ServiceWindows:
		return installWindows()
	case ServiceBSDRC:
		return installBSDRC()
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// Uninstall removes the service
func Uninstall() error {
	if userServiceInstalled() {
		return uninstallUserService()
	}
	serviceType := DetectServiceManager()

	switch serviceType {
	case ServiceSystemd:
		return uninstallSystemd()
	case ServiceOpenRC:
		return uninstallOpenRC()
	case ServiceRunit:
		return uninstallRunit()
	case ServiceS6:
		return uninstallS6()
	case ServiceSysV:
		return uninstallSysV()
	case ServiceLaunchd:
		return uninstallLaunchd()
	case ServiceWindows:
		return uninstallWindows()
	case ServiceBSDRC:
		return uninstallBSDRC()
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// Disable stops the service and removes its automatic-start registration while keeping its files.
func Disable() error {
	if userServiceInstalled() {
		return disableUserService()
	}
	serviceType := DetectServiceManager()
	switch serviceType {
	case ServiceSystemd:
		return exec.Command("systemctl", "disable", "--now", appName).Run()
	case ServiceOpenRC:
		if err := stopOpenRC(); err != nil {
			return fmt.Errorf("stop OpenRC service: %w", err)
		}
		return exec.Command("rc-update", "del", appName, "default").Run()
	case ServiceRunit:
		if err := exec.Command("sv", "stop", appName).Run(); err != nil {
			return fmt.Errorf("stop runit service: %w", err)
		}
		if err := os.Remove(filepath.Join("/var/service", appName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("disable runit service: %w", err)
		}
		return nil
	case ServiceS6:
		path := s6ServicePath()
		if err := exec.Command("s6-svc", "-d", path).Run(); err != nil {
			return fmt.Errorf("stop s6 service: %w", err)
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("disable s6 service: %w", err)
		}
		return exec.Command("s6-svscanctl", "-a", s6ScanDirectory()).Run()
	case ServiceSysV:
		path := fmt.Sprintf("/etc/init.d/%s", appName)
		if err := exec.Command(path, "stop").Run(); err != nil {
			return fmt.Errorf("stop SysV service: %w", err)
		}
		if commandExists(exec.LookPath, "update-rc.d") {
			return exec.Command("update-rc.d", "-f", appName, "remove").Run()
		}
		return exec.Command("chkconfig", "--del", appName).Run()
	case ServiceLaunchd:
		return exec.Command("launchctl", "bootout", "system", fmt.Sprintf("/Library/LaunchDaemons/com.%s.%s.plist", orgName, appName)).Run()
	case ServiceWindows:
		if err := exec.Command("sc.exe", "stop", appName).Run(); err != nil {
			return fmt.Errorf("stop Windows service: %w", err)
		}
		return exec.Command("sc.exe", "config", appName, "start=", "disabled").Run()
	case ServiceBSDRC:
		return exec.Command("sysrc", fmt.Sprintf("%s_enable=NO", appName)).Run()
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// GetBinaryPath returns the path where the binary should be installed
func GetBinaryPath() string {
	switch runtime.GOOS {
	case "windows":
		return fmt.Sprintf(`C:\Program Files\%s\%s\%s.exe`, orgName, appName, appName)
	default:
		return fmt.Sprintf("/usr/local/bin/%s", appName)
	}
}

// installSystemd creates systemd service file
func installSystemd() error {
	binaryPath := GetBinaryPath()

	serviceContent := fmt.Sprintf(`[Unit]
Description=%s service
Documentation=https://%s.github.io/%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=PID_FILE=/var/run/%s/%s/%s.pid
ExecStart=%s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
ProtectSystem=true
ProtectHome=yes
PrivateTmp=yes
ExecStartPre=+/usr/bin/install -d -m 0755 /etc/%s/%s /var/lib/%s/%s /var/cache/%s/%s /var/log/%s/%s /var/run/%s/%s
ReadWritePaths=-/etc/%s/%s
ReadWritePaths=-/var/lib/%s/%s
ReadWritePaths=-/var/cache/%s/%s
ReadWritePaths=-/var/log/%s/%s
ReadWritePaths=-/var/run/%s/%s
ReadWritePaths=-/mnt/Backups/%s/%s
ReadWritePaths=-/usr/local/bin

[Install]
WantedBy=multi-user.target
`, appName, orgName, appName, orgName, appName, appName, binaryPath,
		orgName, appName, orgName, appName, orgName, appName, orgName, appName, orgName, appName,
		orgName, appName, orgName, appName, orgName, appName, orgName, appName, orgName, appName, orgName, appName)

	servicePath := fmt.Sprintf("/etc/systemd/system/%s.service", appName)

	// Create the parent directories needed before systemd applies its filesystem sandbox.
	dirs := []string{
		fmt.Sprintf("/var/lib/%s/%s", orgName, appName),
		fmt.Sprintf("/var/cache/%s/%s", orgName, appName),
		fmt.Sprintf("/var/log/%s/%s", orgName, appName),
		fmt.Sprintf("/etc/%s/%s", orgName, appName),
		fmt.Sprintf("/var/run/%s/%s", orgName, appName),
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	// Write service file
	if err := os.WriteFile(servicePath, []byte(serviceContent), 0644); err != nil {
		return fmt.Errorf("failed to write service file: %w", err)
	}
	if err := os.Chmod(servicePath, 0644); err != nil {
		return fmt.Errorf("set systemd service permissions: %w", err)
	}

	// Copy binary if not already in place
	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}

	// Reload systemd
	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		return fmt.Errorf("failed to reload systemd: %w", err)
	}

	// Enable and start the installed service.
	if err := exec.Command("systemctl", "enable", appName).Run(); err != nil {
		return fmt.Errorf("failed to enable service: %w", err)
	}
	if err := exec.Command("systemctl", "start", appName).Run(); err != nil {
		return fmt.Errorf("failed to start service: %w", err)
	}
	fmt.Printf("Service installed and started at: %s\n", servicePath)
	fmt.Printf("Binary installed at: %s\n", binaryPath)

	return nil
}

// uninstallSystemd removes systemd service
func uninstallSystemd() error {
	servicePath := fmt.Sprintf("/etc/systemd/system/%s.service", appName)
	if _, err := os.Stat(servicePath); err == nil {
		if err := stopSystemdServiceIfActive(); err != nil {
			return err
		}
		if err := exec.Command("systemctl", "disable", appName).Run(); err != nil {
			return fmt.Errorf("disable systemd service: %w", err)
		}
		if err := os.Remove(servicePath); err != nil {
			return fmt.Errorf("remove systemd service file: %w", err)
		}
		if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
			return fmt.Errorf("reload systemd configuration: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect systemd service file: %w", err)
	}

	fmt.Printf("Service uninstalled: %s\n", servicePath)
	return nil
}

func stopSystemdServiceIfActive() error {
	if err := exec.Command("systemctl", "is-active", "--quiet", appName).Run(); err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			return nil
		}
		return fmt.Errorf("check systemd service state: %w", err)
	}
	if err := exec.Command("systemctl", "stop", appName).Run(); err != nil {
		return fmt.Errorf("stop systemd service: %w", err)
	}
	return nil
}

func installOpenRC() error {
	binaryPath := GetBinaryPath()
	servicePath := fmt.Sprintf("/etc/init.d/%s", appName)
	serviceContent := renderOpenRCService(binaryPath)

	for _, dir := range []string{
		fmt.Sprintf("/var/run/%s/%s", orgName, appName),
		fmt.Sprintf("/var/log/%s/%s", orgName, appName),
	} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create OpenRC directory %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(servicePath, []byte(serviceContent), 0755); err != nil {
		return fmt.Errorf("write OpenRC service file: %w", err)
	}
	if err := os.Chmod(servicePath, 0755); err != nil {
		return fmt.Errorf("set OpenRC service permissions: %w", err)
	}
	if err := copyInstalledBinary(binaryPath); err != nil {
		return err
	}
	if !pathExists(filepath.Join("/etc/runlevels/default", appName)) {
		if err := exec.Command("rc-update", "add", appName, "default").Run(); err != nil {
			return fmt.Errorf("enable OpenRC service: %w", err)
		}
	}
	if err := exec.Command("rc-service", appName, "start").Run(); err != nil {
		return fmt.Errorf("start OpenRC service: %w", err)
	}
	fmt.Printf("Service installed and started at: %s\n", servicePath)
	return nil
}

func renderOpenRCService(binaryPath string) string {
	accountName := privilege.SystemAccountName()
	return fmt.Sprintf(`#!/sbin/openrc-run
export PID_FILE="/var/run/%s/%s/%s.pid"
name="%s"
description="%s API"
command="%s"
command_args=""
pidfile="/var/run/%s-%s.pid"
command_background=true
output_log="/var/log/%s/%s/server.log"
error_log="/var/log/%s/%s/error.log"

depend() {
    need net
    after firewall
    use dns logger
}

start_pre() {
    checkpath -d -m 0755 /var/run/%s
    checkpath -d -m 0755 /var/log/%s
    checkpath -d -m 0755 -o %s:%s /var/run/%s/%s
    checkpath -d -m 0755 -o %s:%s /var/log/%s/%s
}

reload() {
    start-stop-daemon --signal HUP --pidfile "$pidfile"
}

`, orgName, appName, appName, appName, appName, binaryPath, orgName, appName, orgName, appName, orgName, appName,
		orgName, orgName, accountName, accountName, orgName, appName, accountName, accountName, orgName, appName)
}

func uninstallOpenRC() error {
	servicePath := fmt.Sprintf("/etc/init.d/%s", appName)
	if err := exec.Command("rc-service", appName, "status").Run(); err == nil {
		if err := stopOpenRC(); err != nil {
			return fmt.Errorf("stop OpenRC service: %w", err)
		}
	}
	if pathExists(filepath.Join("/etc/runlevels/default", appName)) {
		if err := exec.Command("rc-update", "del", appName, "default").Run(); err != nil {
			return fmt.Errorf("disable OpenRC service: %w", err)
		}
	}
	if err := os.Remove(servicePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove OpenRC service file: %w", err)
	}
	fmt.Println("OpenRC service uninstalled")
	return nil
}

func copyInstalledBinary(binaryPath string) error {
	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("install binary: %w", err)
		}
	}
	return nil
}

func installSysV() error {
	binaryPath := GetBinaryPath()
	servicePath := fmt.Sprintf("/etc/init.d/%s", appName)
	serviceContent := fmt.Sprintf(`#!/bin/sh
### BEGIN INIT INFO
# Provides:          %s
# Required-Start:    $network $remote_fs $syslog
# Required-Stop:     $network $remote_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: %s service
### END INIT INFO

NAME=%s
DAEMON=%s
DAEMON_USER=%s
PIDFILE=/var/run/%s-%s.pid
LOGFILE=/var/log/%s/%s/server.log

case "$1" in
    start)
        mkdir -p "$(dirname "$LOGFILE")"
        chown -R "$DAEMON_USER:$DAEMON_USER" "$(dirname "$LOGFILE")"
        start-stop-daemon --start --quiet --background --make-pidfile --pidfile "$PIDFILE" --exec "$DAEMON" --no-close >> "$LOGFILE" 2>&1
        ;;
    stop)
        start-stop-daemon --stop --quiet --pidfile "$PIDFILE" --retry 30
        rm -f "$PIDFILE"
        ;;
    reload)
        start-stop-daemon --signal HUP --pidfile "$PIDFILE"
        ;;
    restart)
        "$0" stop
        sleep 1
        "$0" start
        ;;
    status)
        if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
            echo "$NAME is running (pid $(cat "$PIDFILE"))"
            exit 0
        fi
        echo "$NAME is stopped"
        exit 3
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}" >&2
        exit 2
        ;;
esac
`, appName, appName, appName, binaryPath, appName, orgName, appName, orgName, appName)
	for _, dir := range []string{filepath.Dir(servicePath), fmt.Sprintf("/var/run/%s", orgName), fmt.Sprintf("/var/log/%s/%s", orgName, appName)} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create SysV directory %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(servicePath, []byte(serviceContent), 0755); err != nil {
		return fmt.Errorf("write SysV service file: %w", err)
	}
	if err := copyInstalledBinary(binaryPath); err != nil {
		return err
	}
	if commandExists(exec.LookPath, "update-rc.d") {
		if err := exec.Command("update-rc.d", appName, "defaults").Run(); err != nil {
			return fmt.Errorf("enable SysV service: %w", err)
		}
	} else if err := exec.Command("chkconfig", "--add", appName).Run(); err != nil {
		return fmt.Errorf("enable SysV service: %w", err)
	}
	if err := exec.Command(servicePath, "start").Run(); err != nil {
		return fmt.Errorf("start SysV service: %w", err)
	}
	fmt.Printf("Service installed and started at: %s\n", servicePath)
	return nil
}

func uninstallSysV() error {
	servicePath := fmt.Sprintf("/etc/init.d/%s", appName)
	if err := exec.Command(servicePath, "status").Run(); err == nil {
		if err := exec.Command(servicePath, "stop").Run(); err != nil {
			return fmt.Errorf("stop SysV service: %w", err)
		}
	}
	if commandExists(exec.LookPath, "update-rc.d") {
		if err := exec.Command("update-rc.d", "-f", appName, "remove").Run(); err != nil {
			return fmt.Errorf("disable SysV service: %w", err)
		}
	} else if err := exec.Command("chkconfig", "--del", appName).Run(); err != nil {
		return fmt.Errorf("disable SysV service: %w", err)
	}
	if err := os.Remove(servicePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove SysV service file: %w", err)
	}
	fmt.Println("SysV service uninstalled")
	return nil
}

func s6ScanDirectory() string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return "/run/service"
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		command, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil {
			continue
		}
		args := strings.Split(string(command), "\x00")
		for index, arg := range args {
			if filepath.Base(arg) == "s6-svscan" && index+1 < len(args) && args[index+1] != "" {
				return args[index+1]
			}
		}
	}
	return "/run/service"
}

func s6ServicePath() string {
	return filepath.Join(s6ScanDirectory(), appName)
}

func installS6() error {
	serviceDir := filepath.Join("/etc/s6/sv", appName)
	binaryPath := GetBinaryPath()
	if err := os.MkdirAll(filepath.Join(serviceDir, "log"), 0755); err != nil {
		return fmt.Errorf("create s6 service directory: %w", err)
	}
	if err := os.WriteFile(filepath.Join(serviceDir, "run"), []byte(fmt.Sprintf("#!/bin/sh\nexec %s 2>&1\n", binaryPath)), 0755); err != nil {
		return fmt.Errorf("write s6 run script: %w", err)
	}
	if err := os.WriteFile(filepath.Join(serviceDir, "log", "run"), []byte(fmt.Sprintf("#!/bin/sh\nexec s6-log n10 s1000000 /var/log/%s/%s\n", orgName, appName)), 0755); err != nil {
		return fmt.Errorf("write s6 log script: %w", err)
	}
	if err := os.Symlink(serviceDir, s6ServicePath()); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("enable s6 service: %w", err)
	} else if errors.Is(err, os.ErrExist) {
		target, readErr := os.Readlink(s6ServicePath())
		if readErr != nil || target != serviceDir {
			return fmt.Errorf("s6 service link already exists with a different target")
		}
	}
	if err := copyInstalledBinary(binaryPath); err != nil {
		return err
	}
	if err := exec.Command("s6-svscanctl", "-a", s6ScanDirectory()).Run(); err != nil {
		return fmt.Errorf("reload s6 scan directory: %w", err)
	}
	if err := exec.Command("s6-svc", "-u", s6ServicePath()).Run(); err != nil {
		return fmt.Errorf("start s6 service: %w", err)
	}
	fmt.Printf("Service installed and started at: %s\n", serviceDir)
	return nil
}

func uninstallS6() error {
	servicePath := s6ServicePath()
	if pathExists(servicePath) {
		if err := exec.Command("s6-svc", "-d", servicePath).Run(); err != nil {
			return fmt.Errorf("stop s6 service: %w", err)
		}
	}
	if err := os.Remove(servicePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("disable s6 service: %w", err)
	}
	if err := exec.Command("s6-svscanctl", "-a", s6ScanDirectory()).Run(); err != nil {
		return fmt.Errorf("reload s6 scan directory: %w", err)
	}
	if err := os.RemoveAll(filepath.Join("/etc/s6/sv", appName)); err != nil {
		return fmt.Errorf("remove s6 service directory: %w", err)
	}
	fmt.Println("s6 service uninstalled")
	return nil
}

// installRunit creates runit service
func installRunit() error {
	svDir := fmt.Sprintf("/etc/sv/%s", appName)
	binaryPath := GetBinaryPath()

	// Create service directory
	if err := os.MkdirAll(svDir, 0755); err != nil {
		return fmt.Errorf("failed to create service directory: %w", err)
	}

	runScript := fmt.Sprintf(`#!/bin/sh
exec %s 2>&1
`, binaryPath)

	runPath := filepath.Join(svDir, "run")
	if err := os.WriteFile(runPath, []byte(runScript), 0755); err != nil {
		return fmt.Errorf("failed to write run script: %w", err)
	}

	// Create log directory
	logDir := filepath.Join(svDir, "log")
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return fmt.Errorf("failed to create log directory: %w", err)
	}

	logRunScript := `#!/bin/sh
exec svlogd -tt /var/log/apimgr/wordList
`
	logRunPath := filepath.Join(logDir, "run")
	if err := os.WriteFile(logRunPath, []byte(logRunScript), 0755); err != nil {
		return fmt.Errorf("failed to write log run script: %w", err)
	}

	// Link to service directory
	linkPath := fmt.Sprintf("/var/service/%s", appName)
	if err := os.Symlink(svDir, linkPath); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("link runit service: %w", err)
		}
		existingTarget, targetErr := os.Readlink(linkPath)
		if targetErr != nil || existingTarget != svDir {
			return fmt.Errorf("runit service link already exists with a different target")
		}
	}
	if err := copyInstalledBinary(binaryPath); err != nil {
		return err
	}

	fmt.Printf("✅ Runit service installed at: %s\n", svDir)
	return nil
}

// uninstallRunit removes runit service
func uninstallRunit() error {
	svDir := fmt.Sprintf("/etc/sv/%s", appName)
	linkPath := fmt.Sprintf("/var/service/%s", appName)

	if _, err := os.Stat(svDir); err == nil {
		if err := exec.Command("sv", "stop", appName).Run(); err != nil {
			return fmt.Errorf("stop runit service: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect runit service directory: %w", err)
	}

	// Remove link
	if err := os.Remove(linkPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove runit service link: %w", err)
	}

	// Remove service directory
	if err := os.RemoveAll(svDir); err != nil {
		return fmt.Errorf("remove runit service directory: %w", err)
	}

	fmt.Printf("✅ Runit service uninstalled\n")
	return nil
}

// installLaunchd creates macOS launchd plist
func installLaunchd() error {
	binaryPath := GetBinaryPath()
	plistPath := fmt.Sprintf("/Library/LaunchDaemons/com.%s.%s.plist", orgName, appName)

	plistContent := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.%s.%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/Library/Logs/%s/%s/error.log</string>
    <key>StandardOutPath</key>
    <string>/Library/Logs/%s/%s/output.log</string>
</dict>
</plist>
`, orgName, appName, binaryPath, orgName, appName, orgName, appName)

	// Create directories
	dirs := []string{
		fmt.Sprintf("/Library/Application Support/%s/%s", orgName, appName),
		fmt.Sprintf("/Library/Logs/%s/%s", orgName, appName),
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	// Write plist file
	if err := os.WriteFile(plistPath, []byte(plistContent), 0644); err != nil {
		return fmt.Errorf("failed to write plist file: %w", err)
	}

	// Copy binary
	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}

	fmt.Printf("✅ LaunchDaemon installed at: %s\n", plistPath)
	fmt.Println()
	fmt.Println("To load the service:")
	fmt.Printf("  sudo launchctl load %s\n", plistPath)

	return nil
}

// uninstallLaunchd removes macOS launchd plist
func uninstallLaunchd() error {
	plistPath := fmt.Sprintf("/Library/LaunchDaemons/com.%s.%s.plist", orgName, appName)

	// Unload if running
	if err := exec.Command("launchctl", "unload", plistPath).Run(); err != nil {
		return fmt.Errorf("unload launchd service: %w", err)
	}

	// Remove plist
	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove plist file: %w", err)
	}

	fmt.Printf("✅ LaunchDaemon uninstalled\n")
	return nil
}

// installWindows creates Windows service
func installWindows() error {
	binaryPath := GetBinaryPath()

	// Copy binary
	binDir := filepath.Dir(binaryPath)
	if err := os.MkdirAll(binDir, 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}

	// Create service using sc.exe
	displayName := cases.Title(language.Und).String(appName) + " API"
	cmd := exec.Command("sc.exe", "create", appName,
		"binPath=", binaryPath,
		"DisplayName=", displayName,
		"start=", "auto",
		"obj=", `NT SERVICE\`+appName)

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to create Windows service: %w", err)
	}

	fmt.Printf("✅ Windows service '%s' installed\n", appName)
	fmt.Println()
	fmt.Println("To start the service:")
	fmt.Printf("  sc.exe start %s\n", appName)

	return nil
}

// uninstallWindows removes Windows service
func uninstallWindows() error {
	// Stop service
	if err := exec.Command("sc.exe", "stop", appName).Run(); err != nil {
		return fmt.Errorf("stop Windows service: %w", err)
	}

	// Delete service
	if err := exec.Command("sc.exe", "delete", appName).Run(); err != nil {
		return fmt.Errorf("failed to delete Windows service: %w", err)
	}

	fmt.Printf("✅ Windows service '%s' uninstalled\n", appName)
	return nil
}

// installBSDRC creates BSD rc.d script
func installBSDRC() error {
	binaryPath := GetBinaryPath()
	rcPath := fmt.Sprintf("/usr/local/etc/rc.d/%s", appName)

	rcContent := fmt.Sprintf(`#!/bin/sh

# PROVIDE: %s
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="%s"
rcvar="%s_enable"
command="%s"
pidfile="/var/run/%s.pid"

load_rc_config $name
: ${%s_enable:="NO"}

run_rc_command "$1"
`, appName, appName, appName, binaryPath, appName, appName)

	if err := os.WriteFile(rcPath, []byte(rcContent), 0755); err != nil {
		return fmt.Errorf("failed to write rc.d script: %w", err)
	}

	// Copy binary
	if exePath, err := os.Executable(); err == nil && exePath != binaryPath {
		if err := copyBinary(exePath, binaryPath); err != nil {
			return fmt.Errorf("failed to copy binary: %w", err)
		}
	}

	fmt.Printf("✅ BSD rc.d script installed at: %s\n", rcPath)
	fmt.Println()
	fmt.Printf("Add '%s_enable=\"YES\"' to /etc/rc.conf\n", appName)
	fmt.Println()
	fmt.Println("To start the service:")
	fmt.Printf("  service %s start\n", appName)

	return nil
}

// uninstallBSDRC removes BSD rc.d script
func uninstallBSDRC() error {
	rcPath := fmt.Sprintf("/usr/local/etc/rc.d/%s", appName)

	// Stop service
	if err := exec.Command("service", appName, "stop").Run(); err != nil {
		return fmt.Errorf("stop BSD service: %w", err)
	}

	// Remove script
	if err := os.Remove(rcPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove rc.d script: %w", err)
	}

	fmt.Printf("✅ BSD rc.d script uninstalled\n")
	return nil
}

// copyBinary copies the binary to the destination
func copyBinary(src, dst string) error {
	// Create destination directory if needed
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}

	// Read source
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}

	// Write to destination
	if err := os.WriteFile(dst, data, 0755); err != nil {
		return err
	}
	if err := os.Chmod(dst, 0755); err != nil {
		return err
	}

	return nil
}

// Start starts the service
func Start() error {
	if userServiceInstalled() {
		return startUserService()
	}
	serviceType := DetectServiceManager()

	switch serviceType {
	case ServiceSystemd:
		return exec.Command("systemctl", "start", appName).Run()
	case ServiceOpenRC:
		if err := resetOpenRCIfStopped(); err != nil {
			return err
		}
		return exec.Command("rc-service", appName, "start").Run()
	case ServiceRunit:
		return exec.Command("sv", "start", appName).Run()
	case ServiceS6:
		return exec.Command("s6-svc", "-u", s6ServicePath()).Run()
	case ServiceSysV:
		return exec.Command(fmt.Sprintf("/etc/init.d/%s", appName), "start").Run()
	case ServiceLaunchd:
		plistPath := fmt.Sprintf("/Library/LaunchDaemons/com.%s.%s.plist", orgName, appName)
		return exec.Command("launchctl", "load", plistPath).Run()
	case ServiceWindows:
		return exec.Command("sc.exe", "start", appName).Run()
	case ServiceBSDRC:
		return exec.Command("service", appName, "start").Run()
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// Stop stops the service
func Stop() error {
	if userServiceInstalled() {
		return stopUserService()
	}
	serviceType := DetectServiceManager()

	switch serviceType {
	case ServiceSystemd:
		return exec.Command("systemctl", "stop", appName).Run()
	case ServiceOpenRC:
		return stopOpenRC()
	case ServiceRunit:
		return exec.Command("sv", "stop", appName).Run()
	case ServiceS6:
		return exec.Command("s6-svc", "-d", s6ServicePath()).Run()
	case ServiceSysV:
		return exec.Command(fmt.Sprintf("/etc/init.d/%s", appName), "stop").Run()
	case ServiceLaunchd:
		plistPath := fmt.Sprintf("/Library/LaunchDaemons/com.%s.%s.plist", orgName, appName)
		return exec.Command("launchctl", "unload", plistPath).Run()
	case ServiceWindows:
		return exec.Command("sc.exe", "stop", appName).Run()
	case ServiceBSDRC:
		return exec.Command("service", appName, "stop").Run()
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

// Restart restarts the service
func Restart() error {
	if userServiceInstalled() {
		return restartUserService()
	}
	serviceType := DetectServiceManager()

	switch serviceType {
	case ServiceSystemd:
		return exec.Command("systemctl", "restart", appName).Run()
	case ServiceOpenRC:
		if err := stopOpenRC(); err != nil {
			return fmt.Errorf("stop OpenRC service before restart: %w", err)
		}
		if err := Start(); err != nil {
			return fmt.Errorf("start OpenRC service after restart: %w", err)
		}
		return nil
	case ServiceRunit:
		return exec.Command("sv", "restart", appName).Run()
	case ServiceS6:
		return exec.Command("s6-svc", "-r", s6ServicePath()).Run()
	case ServiceSysV:
		return exec.Command(fmt.Sprintf("/etc/init.d/%s", appName), "restart").Run()
	case ServiceLaunchd:
		if err := Stop(); err != nil {
			return fmt.Errorf("stop launchd service before restart: %w", err)
		}
		return Start()
	case ServiceWindows:
		if err := exec.Command("sc.exe", "stop", appName).Run(); err != nil {
			return fmt.Errorf("stop Windows service before restart: %w", err)
		}
		return exec.Command("sc.exe", "start", appName).Run()
	case ServiceBSDRC:
		return exec.Command("service", appName, "restart").Run()
	default:
		return fmt.Errorf("unsupported service manager")
	}
}

func stopOpenRC() error {
	stopErr := exec.Command("rc-service", appName, "stop").Run()
	serverPIDFile := filepath.Join("/var/run", orgName, appName, appName+".pid")
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, statErr := os.Stat(serverPIDFile)
		if os.IsNotExist(statErr) {
			if stopErr != nil {
				return resetOpenRCState()
			}
			return nil
		}
		if statErr != nil {
			return fmt.Errorf("check OpenRC server PID file after stop: %w", statErr)
		}
		stale, staleErr := staleOpenRCPIDFile(serverPIDFile, "/proc")
		if staleErr != nil {
			return fmt.Errorf("check OpenRC server process after stop: %w", staleErr)
		}
		if stale {
			if err := os.Remove(serverPIDFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove stale OpenRC server PID file: %w", err)
			}
			return resetOpenRCState()
		}
		if time.Now().After(deadline) {
			if stopErr != nil {
				return fmt.Errorf("stop OpenRC service: %w", stopErr)
			}
			return errors.New("OpenRC server PID file remained after stop")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func staleOpenRCPIDFile(pidFile, procRoot string) (bool, error) {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return false, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return false, fmt.Errorf("invalid OpenRC PID file contents")
	}
	_, err = os.Stat(filepath.Join(procRoot, strconv.Itoa(pid)))
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return false, err
}

func resetOpenRCIfStopped() error {
	serverPIDFile := filepath.Join("/var/run", orgName, appName, appName+".pid")
	if _, err := os.Stat(serverPIDFile); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("check OpenRC server PID file: %w", err)
	}
	return resetOpenRCState()
}

func resetOpenRCState() error {
	if err := exec.Command("rc-service", appName, "zap").Run(); err != nil {
		return fmt.Errorf("reset stopped OpenRC service: %w", err)
	}
	supervisorPIDFile := filepath.Join("/var/run", orgName+"-"+appName+".pid")
	if err := os.Remove(supervisorPIDFile); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale OpenRC PID file: %w", err)
	}
	return nil
}

// Reload sends reload signal to the service
func Reload() error {
	if userServiceInstalled() {
		return restartUserService()
	}
	serviceType := DetectServiceManager()

	switch serviceType {
	case ServiceSystemd:
		return exec.Command("systemctl", "reload", appName).Run()
	case ServiceOpenRC:
		return exec.Command("rc-service", appName, "reload").Run()
	case ServiceRunit:
		return exec.Command("sv", "hup", appName).Run()
	case ServiceS6:
		return exec.Command("s6-svc", "-h", s6ServicePath()).Run()
	case ServiceSysV:
		return exec.Command(fmt.Sprintf("/etc/init.d/%s", appName), "reload").Run()
	default:
		// For others, restart is the fallback
		return Restart()
	}
}
