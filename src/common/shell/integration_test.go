package shell

import (
	"strings"
	"testing"
)

func TestDetectShell(t *testing.T) {
	for _, test := range []struct{ input, want string }{{"/bin/zsh", "zsh"}, {"/usr/bin/env", "bash"}, {"/usr/bin/env fish", "fish"}, {"C:\\Program Files\\PowerShell\\pwsh.exe", "pwsh"}, {"", "bash"}} {
		if got := Detect(test.input); got != test.want {
			t.Errorf("Detect(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestInitAndCompletionsSupportEachShell(t *testing.T) {
	for _, name := range []string{"bash", "zsh", "fish", "powershell", "pwsh"} {
		init, err := Init(name, "my wordList")
		if err != nil || !strings.Contains(init, "my wordList") {
			t.Errorf("Init(%q) = %q, %v", name, init, err)
		}
		completion, err := Completions(name, "my wordList")
		if err != nil || !strings.Contains(completion, "--help") {
			t.Errorf("Completions(%q) omitted expected options: %v", name, err)
		}
	}
}

func TestPOSIXInitIsHarmlessAndCompletionsAreUnsupported(t *testing.T) {
	for _, name := range []string{"sh", "dash", "ksh"} {
		init, err := Init(name, "wordList-cli")
		if err != nil || !strings.HasPrefix(init, "# ") {
			t.Errorf("Init(%q) = %q, %v; want a harmless comment", name, init, err)
		}
		if _, err := Completions(name, "wordList-cli"); err == nil || !strings.Contains(err.Error(), "no programmable completion") {
			t.Errorf("Completions(%q) error = %v", name, err)
		}
	}
}

func TestClientCompletionsOnlyContainClientOptions(t *testing.T) {
	for _, shellName := range []string{"bash", "zsh", "fish", "powershell", "pwsh"} {
		completion, err := Completions(shellName, "wordList-cli")
		if err != nil {
			t.Fatalf("Completions(%q): %v", shellName, err)
		}
		for _, want := range []string{"--token-file", "--output", "--lang", "--limit", "--count", "completions", "powershell", "table", "contains", "passphrase", "search", "dice"} {
			if !strings.Contains(completion, want) {
				t.Errorf("%s client completions omit %q", shellName, want)
			}
		}
		for _, unwanted := range []string{"--status", "--maintenance", "--service", "--address", "--quiet", "--verbose"} {
			if strings.Contains(completion, unwanted) {
				t.Errorf("%s client completions include server-only/unsupported option %q", shellName, unwanted)
			}
		}
	}
}

func TestUnsupportedShellIsRejected(t *testing.T) {
	if _, err := Completions("unknown", "wordList"); err == nil {
		t.Fatal("unsupported shell accepted")
	}
	if _, err := Init("unknown", "wordList"); err == nil {
		t.Fatal("unsupported shell accepted for init")
	}
}
