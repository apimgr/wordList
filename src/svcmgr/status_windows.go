//go:build windows

package svcmgr

import (
	"os/exec"
	"strings"
)

// CurrentStatus reports the installed service state, startup mode, and process ID.
func CurrentStatus() ServiceStatus {
	if userServiceInstalled() {
		output, err := exec.Command("schtasks.exe", "/Query", "/TN", appName, "/FO", "LIST", "/V").Output()
		if err != nil {
			return ServiceStatus{Installed: true, State: "unknown", AutoStart: "unknown"}
		}
		values := parseStatusLines(string(output))
		return ServiceStatus{
			Installed: true,
			State:     stateFromTask(values["Status"]),
			AutoStart: enabledState(strings.EqualFold(values["Scheduled Task State"], "Enabled")),
		}
	}
	output, err := exec.Command("sc.exe", "queryex", appName).Output()
	if err != nil {
		return ServiceStatus{State: "unknown", AutoStart: "unknown"}
	}
	config, _ := exec.Command("sc.exe", "qc", appName).Output()
	values := parseStatusLines(string(output))
	configValues := parseStatusLines(string(config))
	return ServiceStatus{
		Installed: true,
		State:     stateFromSC(values["STATE"]),
		AutoStart: enabledState(strings.Contains(strings.ToUpper(configValues["START_TYPE"]), "AUTO_START")),
		PID:       nonzeroPID(values["PID"]),
	}
}

func parseStatusLines(output string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(output, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if found {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return values
}

func stateFromTask(state string) string {
	if strings.EqualFold(strings.TrimSpace(state), "Running") {
		return "running"
	}
	if strings.EqualFold(strings.TrimSpace(state), "Ready") {
		return "stopped"
	}
	return "unknown"
}

func stateFromSC(state string) string {
	if strings.Contains(strings.ToUpper(state), "RUNNING") {
		return "running"
	}
	if strings.Contains(strings.ToUpper(state), "STOPPED") {
		return "stopped"
	}
	return "unknown"
}

func enabledState(enabled bool) string {
	if enabled {
		return "enabled"
	}
	return "disabled"
}

func nonzeroPID(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "0" {
		return ""
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return ""
		}
	}
	return value
}
