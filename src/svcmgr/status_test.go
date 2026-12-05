//go:build !windows

package svcmgr

import "testing"

func TestParsePropertiesAndSystemdStatusValues(t *testing.T) {
	values := parseProperties("LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nMainPID=1234\n")
	if values["LoadState"] != "loaded" || stateFromActive(values["ActiveState"]) != "running" || nonzeroPID(values["MainPID"]) != "1234" {
		t.Fatalf("unexpected parsed systemd status: %#v", values)
	}
	if stateFromActive("inactive") != "stopped" || nonzeroPID("0") != "" {
		t.Fatal("inactive systemd values were not normalized")
	}
}
