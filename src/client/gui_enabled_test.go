//go:build gui && (linux || darwin || windows)

package main

import (
	"reflect"
	"testing"

	"github.com/gogpu/ui/core/scrollview"
	"github.com/gogpu/ui/primitives"
	"github.com/gogpu/ui/widget"
)

type guiFocusableStub struct {
	focusable bool
	focused   bool
}

func (s *guiFocusableStub) IsFocusable() bool       { return s.focusable }
func (s *guiFocusableStub) SetFocused(focused bool) { s.focused = focused }
func (s *guiFocusableStub) IsFocused() bool         { return s.focused }

func TestGUICommandScreensMatchCLIInventory(t *testing.T) {
	wantCommands := []string{"passphrase", "random", "words", "list", "count", "stats", "letter", "length", "search", "dice"}
	if !reflect.DeepEqual(clientCommandNames, wantCommands) {
		t.Fatalf("CLI command inventory = %v, want %v", clientCommandNames, wantCommands)
	}
	gotCommands := make([]string, len(guiCommands))
	for index, command := range guiCommands {
		gotCommands[index] = command.name
	}
	if !reflect.DeepEqual(gotCommands, wantCommands) {
		t.Fatalf("GUI screens = %v, want %v", gotCommands, wantCommands)
	}
}

func TestGUIWindowUsesLogicalDIPAndNativeDPI(t *testing.T) {
	configuration := clientGUIWindowConfig()
	if !configuration.Resizable || configuration.Width != 1024 || configuration.Height != 720 || configuration.MinWidth != 800 || configuration.MinHeight != 600 {
		t.Fatalf("GUI window config = %#v", configuration)
	}
	if clientGUIFontSize(14, 1.5) != 21 || clientGUIFontSize(14, 0) != 14 {
		t.Fatal("GUI text size did not respect the native user font scale")
	}
	if guiLayoutForWidth(1920).columns != 2 || guiLayoutForWidth(1920*1.5).columns != 3 {
		t.Fatal("responsive layout did not use physical width derived from logical size and native DPI")
	}
}

func TestGUIResponsiveDashboardBreakpoints(t *testing.T) {
	tests := []struct {
		width   float64
		mode    string
		columns int
	}{
		{width: 1279, mode: "mobile", columns: 1},
		{width: 1280, mode: "compact", columns: 1},
		{width: 1919, mode: "compact", columns: 1},
		{width: 1920, mode: "standard", columns: 2},
		{width: 2559, mode: "standard", columns: 2},
		{width: 2560, mode: "wide", columns: 3},
		{width: 3839, mode: "wide", columns: 3},
		{width: 3840, mode: "dashboard", columns: 4},
	}
	for _, test := range tests {
		got := guiLayoutForWidth(test.width)
		if got.mode != test.mode || got.columns != test.columns {
			t.Errorf("guiLayoutForWidth(%g) = %#v, want mode %q with %d columns", test.width, got, test.mode, test.columns)
		}
	}
}

func TestGUIPagesAreVerticallyScrollable(t *testing.T) {
	page := guiScrollablePage(nil, primitives.Text("content"))
	if _, ok := page.(*scrollview.Widget); !ok {
		t.Fatalf("GUI page type = %T, want a scroll view", page)
	}
}

func TestGUIErrorDismissalRestoresFocusableTrigger(t *testing.T) {
	trigger := &guiFocusableStub{focusable: true}
	var restored widget.Focusable
	restoreGUIFocus(trigger, func(target widget.Focusable) { restored = target })()
	if restored != trigger {
		t.Fatalf("restored focus target = %v, want trigger %v", restored, trigger)
	}

	called := false
	restoreGUIFocus(&guiFocusableStub{}, func(widget.Focusable) { called = true })()
	restoreGUIFocus(nil, func(widget.Focusable) { called = true })()
	if called {
		t.Fatal("focus restoration was called for an absent or ineligible trigger")
	}
}

func TestClientGUIThemeFollowsConfiguredOrSystemMode(t *testing.T) {
	seed := uint32(0x6750a4)
	if !clientGUITheme("dark", false, seed).IsDark() {
		t.Fatal("explicit dark GUI theme was not applied")
	}
	if clientGUITheme("light", true, seed).IsDark() {
		t.Fatal("explicit light GUI theme was not applied")
	}
	if !clientGUITheme("auto", true, seed).IsDark() || clientGUITheme("auto", false, seed).IsDark() {
		t.Fatal("automatic GUI theme did not follow the system mode")
	}
}
