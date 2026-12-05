package display

import "testing"

func TestAutomaticDisplayModeHierarchy(t *testing.T) {
	tests := []struct {
		name string
		env  DisplayEnv
		want DisplayMode
	}{
		{name: "headless", env: DisplayEnv{}, want: DisplayModeHeadless},
		{name: "dumb terminal", env: DisplayEnv{IsTerminal: true, TerminalType: "dumb", HasDisplay: true}, want: DisplayModeCLI},
		{name: "local graphical display", env: DisplayEnv{IsTerminal: true, HasDisplay: true}, want: DisplayModeGUI},
		{name: "remote terminal with display", env: DisplayEnv{IsTerminal: true, HasDisplay: true, IsSSH: true}, want: DisplayModeTUI},
		{name: "interactive terminal", env: DisplayEnv{IsTerminal: true}, want: DisplayModeTUI},
		{name: "remote display without terminal", env: DisplayEnv{HasDisplay: true, IsMosh: true}, want: DisplayModeCLI},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.env.autoDetectDisplayMode(); got != test.want {
				t.Fatalf("autoDetectDisplayMode() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCanUseANSIRequiresCapableTerminal(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	if !CanUseANSI(DisplayEnv{IsTerminal: true}) {
		t.Fatal("capable terminal unexpectedly disabled ANSI")
	}
	for name, env := range map[string]DisplayEnv{
		"headless":      {},
		"dumb terminal": {IsTerminal: true, TerminalType: "dumb"},
	} {
		t.Run(name, func(t *testing.T) {
			if CanUseANSI(env) {
				t.Fatal("ANSI enabled without a capable terminal")
			}
		})
	}
	t.Setenv("NO_COLOR", "1")
	if CanUseANSI(DisplayEnv{IsTerminal: true}) {
		t.Fatal("NO_COLOR did not disable ANSI")
	}
}
