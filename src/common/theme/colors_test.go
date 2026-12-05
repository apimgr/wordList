package theme

import "testing"

func TestTerminalPaletteMapping(t *testing.T) {
	if got := GetTerminalPalette("dark"); got.Primary != "13" || got.Error != "9" {
		t.Fatalf("dark palette = %#v", got)
	}
	if got := GetTerminalPalette("light"); got.Primary != "4" || got.Success != "2" {
		t.Fatalf("light palette = %#v", got)
	}
}

func TestTerminalPaletteAutoUsesColorFGBGAndDefaultsDark(t *testing.T) {
	t.Setenv("COLORFGBG", "0;7")
	if got := GetTerminalPalette("auto"); got.Primary != TerminalPaletteLight.Primary {
		t.Fatalf("auto light palette = %#v", got)
	}
	t.Setenv("COLORFGBG", "15;0")
	if got := GetTerminalPalette("system"); got.Primary != TerminalPaletteDark.Primary {
		t.Fatalf("system dark palette = %#v", got)
	}
	t.Setenv("COLORFGBG", "")
	if got := GetTerminalPalette("auto"); got.Primary != TerminalPaletteDark.Primary {
		t.Fatalf("unset auto palette = %#v", got)
	}
}
