//go:build !windows

package privilege

import (
	"runtime"
	"strings"
	"testing"
)

func TestAppleScriptForQuotesExecutableArguments(t *testing.T) {
	command := appleScriptFor([]string{"/path/wordList", "--service=start", "value with ' quote"})
	for _, want := range []string{"do shell script", "value with", `\\`, "with administrator privileges"} {
		if !strings.Contains(command, want) {
			t.Errorf("AppleScript command %q does not contain %q", command, want)
		}
	}
	if strings.Contains(command, "value with ' quote") {
		t.Fatalf("shell quote was not escaped in AppleScript command %q", command)
	}
}

func TestEscalationMethodsExcludeUnavailablePlatformMethods(t *testing.T) {
	for _, method := range escalationMethods() {
		if method.name == "pkexec" && runtime.GOOS != "linux" {
			t.Fatalf("pkexec is listed on %s", runtime.GOOS)
		}
		if method.name == "osascript" && runtime.GOOS != "darwin" {
			t.Fatalf("osascript is listed on %s", runtime.GOOS)
		}
	}
}
