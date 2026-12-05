//go:build windows

package paths

import "testing"

func TestWindowsNeverUsesPIDFile(t *testing.T) {
	t.Setenv("container", "")
	t.Setenv("PID_FILE", `C:\ProgramData\apimgr\wordList\wordList.pid`)
	if got := PIDFile(); got != "" {
		t.Fatalf("PIDFile() = %q, want empty on Windows", got)
	}
}
