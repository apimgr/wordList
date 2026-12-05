package version

import (
	"runtime"
	"strings"
	"testing"
)

func TestOutput(t *testing.T) {
	got := Output("wordList", "1.2.3", "abcdef012345", "1765112713")
	for _, want := range []string{
		"wordList 1.2.3 (abcdef0)\n",
		"Built: December 07, 2025 at",
		"Go: " + runtime.Version(),
		"OS/Arch: " + runtime.GOOS + "/" + runtime.GOARCH,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Output() = %q, missing %q", got, want)
		}
	}
}

func TestOutputMissingBuildEpochAndCommit(t *testing.T) {
	got := Output("renamed", "devel", "", "0")
	if !strings.HasPrefix(got, "renamed devel (unknown)\nBuilt: N/A\n") {
		t.Fatalf("Output() = %q", got)
	}
}
