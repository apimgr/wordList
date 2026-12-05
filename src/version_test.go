package main

import "testing"

func TestUnconfiguredBuildInfoDefaults(t *testing.T) {
	if Version != "devel" || CommitID != "N/A" || BuildDate != "N/A" || BuildEpoch != "0" || OfficialSite != "" {
		t.Fatalf("default build metadata = version %q, commit %q, date %q, epoch %q, site %q", Version, CommitID, BuildDate, BuildEpoch, OfficialSite)
	}
}

func TestBuildDateDerivedFromBuildEpoch(t *testing.T) {
	previousEpoch, previousDate := BuildEpoch, BuildDate
	t.Cleanup(func() {
		BuildEpoch, BuildDate = previousEpoch, previousDate
	})
	BuildEpoch = "1765112713"
	BuildDate = "N/A"
	setBuildDateFromBuildEpoch()
	if BuildDate != "2025-12-07T13:05:13Z" {
		t.Fatalf("BuildDate = %q", BuildDate)
	}
}

func TestBuildEpochInvalidValueReturnsZero(t *testing.T) {
	previousEpoch := BuildEpoch
	t.Cleanup(func() { BuildEpoch = previousEpoch })
	for _, value := range []string{"", "invalid"} {
		BuildEpoch = value
		if got := buildEpoch(); got != 0 {
			t.Errorf("buildEpoch(%q) = %d, want 0", value, got)
		}
	}
}

func TestBuildDateUnsetForNonpositiveEpoch(t *testing.T) {
	previousEpoch, previousDate := BuildEpoch, BuildDate
	t.Cleanup(func() {
		BuildEpoch, BuildDate = previousEpoch, previousDate
	})
	for _, value := range []string{"0", "-1", "invalid"} {
		BuildEpoch, BuildDate = value, "stale"
		setBuildDateFromBuildEpoch()
		if BuildDate != "N/A" {
			t.Errorf("BuildDate for BuildEpoch %q = %q, want N/A", value, BuildDate)
		}
	}
}
