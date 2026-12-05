//go:build windows

package svcmgr

import "testing"

func TestParseTaskAndWindowsServiceStatus(t *testing.T) {
	task := parseStatusLines("Status: Running\nScheduled Task State: Enabled\n")
	if stateFromTask(task["Status"]) != "running" || task["Scheduled Task State"] != "Enabled" {
		t.Fatalf("unexpected task status: %#v", task)
	}
	service := parseStatusLines("STATE : 4 RUNNING\nPID : 123\n")
	if stateFromSC(service["STATE"]) != "running" || nonzeroPID(service["PID"]) != "123" {
		t.Fatalf("unexpected Windows service status: %#v", service)
	}
}

func TestMissingWindowsServiceStateIsUnknown(t *testing.T) {
	if got := stateFromTask(""); got != "unknown" {
		t.Fatalf("empty task state = %q, want unknown", got)
	}
	if got := stateFromSC(""); got != "unknown" {
		t.Fatalf("empty SCM state = %q, want unknown", got)
	}
}
