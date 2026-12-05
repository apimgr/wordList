//go:build !windows

package svcmgr

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// CurrentStatus reports the installed service state, startup mode, and process ID.
func CurrentStatus() ServiceStatus {
	if userServiceInstalled() {
		return userServiceStatus()
	}
	switch DetectServiceManager() {
	case ServiceSystemd:
		return systemdStatus(false)
	case ServiceOpenRC:
		path := filepath.Join("/etc", "init.d", appName)
		installed := pathExists(path)
		return ServiceStatus{Installed: installed, State: commandRunning("rc-service", appName, "status"), AutoStart: enabledState(pathExists(filepath.Join("/etc", "runlevels", "default", appName))), PID: servicePIDFile()}
	case ServiceRunit:
		installed := pathExists(filepath.Join("/etc", "sv", appName))
		link := pathExists(filepath.Join("/var", "service", appName))
		state, pid := commandStatePID("sv", "status", appName)
		return ServiceStatus{Installed: installed, State: state, AutoStart: enabledState(link), PID: pid}
	case ServiceS6:
		installed := pathExists(filepath.Join("/etc", "s6", "sv", appName))
		state, pid := commandStatePID("s6-svstat", s6ServicePath())
		return ServiceStatus{Installed: installed, State: state, AutoStart: enabledState(pathExists(s6ServicePath())), PID: pid}
	case ServiceSysV:
		path := filepath.Join("/etc", "init.d", appName)
		links, _ := filepath.Glob(filepath.Join("/etc", "rc[2345].d", "S*"+appName))
		return ServiceStatus{Installed: pathExists(path), State: commandRunning(path, "status"), AutoStart: enabledState(len(links) > 0), PID: servicePIDFile()}
	case ServiceLaunchd:
		path := filepath.Join("/Library", "LaunchDaemons", "com."+orgName+"."+appName+".plist")
		state, pid := launchdState("", "com."+orgName+"."+appName)
		return ServiceStatus{Installed: pathExists(path), State: state, AutoStart: enabledState(pathExists(path)), PID: pid}
	case ServiceBSDRC:
		path := filepath.Join("/usr/local", "etc", "rc.d", appName)
		data, _ := os.ReadFile("/etc/rc.conf")
		enabled := strings.Contains(string(data), appName+"_enable=\"YES\"")
		return ServiceStatus{Installed: pathExists(path), State: commandRunning("service", appName, "onestatus"), AutoStart: enabledState(enabled), PID: servicePIDFile()}
	default:
		return ServiceStatus{State: "stopped", AutoStart: "disabled"}
	}
}

func systemdStatus(userMode bool) ServiceStatus {
	unitPath := filepath.Join("/etc", "systemd", "system", appName+".service")
	args := []string{"show", "--property=LoadState,ActiveState,UnitFileState,MainPID", appName + ".service"}
	if userMode {
		path, err := userSystemdPath()
		if err != nil {
			return ServiceStatus{State: "stopped", AutoStart: "disabled"}
		}
		unitPath = path
		args = []string{"--user", "show", "--property=LoadState,ActiveState,UnitFileState,MainPID", appName + ".service"}
	}
	if !pathExists(unitPath) {
		return ServiceStatus{State: "stopped", AutoStart: "disabled"}
	}
	output, err := exec.Command("systemctl", args...).Output()
	if err != nil {
		return ServiceStatus{Installed: true, State: "stopped", AutoStart: "disabled"}
	}
	values := parseProperties(string(output))
	return ServiceStatus{
		Installed: values["LoadState"] == "loaded",
		State:     stateFromActive(values["ActiveState"]),
		AutoStart: enabledState(values["UnitFileState"] == "enabled" || values["UnitFileState"] == "linked"),
		PID:       nonzeroPID(values["MainPID"]),
	}
}

func userServiceStatus() ServiceStatus {
	if runtime.GOOS == "linux" {
		return systemdStatus(true)
	}
	path, err := userLaunchAgentPath()
	if err != nil || !pathExists(path) {
		return ServiceStatus{State: "stopped", AutoStart: "disabled"}
	}
	current, err := user.Current()
	if err != nil {
		return ServiceStatus{Installed: true, State: "stopped", AutoStart: "enabled"}
	}
	state, pid := launchdState("gui/"+current.Uid, "com."+orgName+"."+appName)
	return ServiceStatus{Installed: true, State: state, AutoStart: "enabled", PID: pid}
}

func launchdState(domain, label string) (string, string) {
	var output []byte
	var err error
	if domain == "" {
		output, err = exec.Command("launchctl", "list", label).Output()
	} else {
		output, err = exec.Command("launchctl", "print", domain+"/"+label).Output()
	}
	if err != nil {
		return "stopped", ""
	}
	text := string(output)
	pid := ""
	if domain == "" {
		fields := strings.Fields(text)
		if len(fields) > 0 {
			pid = nonzeroPID(fields[0])
		}
	}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(fields) != 2 {
			continue
		}
		if strings.TrimSpace(fields[0]) == "pid" {
			pid = nonzeroPID(strings.TrimSpace(fields[1]))
		}
	}
	if pid != "" || strings.Contains(text, "state = running") {
		return "running", pid
	}
	return "stopped", ""
}

func commandRunning(name string, args ...string) string {
	if exec.Command(name, args...).Run() == nil {
		return "running"
	}
	return "stopped"
}

func commandStatePID(name string, args ...string) (string, string) {
	output, err := exec.Command(name, args...).Output()
	if err != nil {
		return "stopped", ""
	}
	text := strings.ToLower(string(output))
	if strings.Contains(text, "run:") || strings.HasPrefix(strings.TrimSpace(text), "up") {
		return "running", pidFromOutput(string(output))
	}
	return "stopped", ""
}

func parseProperties(output string) map[string]string {
	properties := make(map[string]string)
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			properties[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return properties
}

func stateFromActive(state string) string {
	if state == "active" || state == "activating" {
		return "running"
	}
	return "stopped"
}

func enabledState(enabled bool) string {
	if enabled {
		return "enabled"
	}
	return "disabled"
}

func nonzeroPID(value string) string {
	pid, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || pid <= 0 {
		return ""
	}
	return strconv.Itoa(pid)
}

func pidFromFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return nonzeroPID(string(data))
}

func servicePIDFile() string {
	return pidFromFile(filepath.Join("/var", "run", orgName, appName, appName+".pid"))
}

func pidFromOutput(output string) string {
	index := strings.Index(output, "pid")
	if index < 0 {
		return ""
	}
	value := output[index+3:]
	for len(value) > 0 && (value[0] < '0' || value[0] > '9') {
		value = value[1:]
	}
	end := 0
	for end < len(value) && value[end] >= '0' && value[end] <= '9' {
		end++
	}
	return nonzeroPID(value[:end])
}
