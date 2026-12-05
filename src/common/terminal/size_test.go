package terminal

import "testing"

func TestCalculateModeBreakpoints(t *testing.T) {
	for _, test := range []struct {
		cols, rows int
		want       SizeMode
	}{
		{39, 24, SizeModeMicro}, {40, 9, SizeModeMicro}, {40, 10, SizeModeMinimal},
		{60, 16, SizeModeCompact}, {80, 24, SizeModeStandard}, {120, 40, SizeModeWide},
		{200, 60, SizeModeUltrawide}, {400, 80, SizeModeMassive},
	} {
		if got := calculateMode(test.cols, test.rows); got != test.want {
			t.Errorf("calculateMode(%d, %d) = %v, want %v", test.cols, test.rows, got, test.want)
		}
	}
}

func TestCurrentTerminalSizeUsesLastObservedDimensions(t *testing.T) {
	want := storeTerminalSize(61, 20)
	if got := CurrentTerminalSize(); got != want {
		t.Fatalf("CurrentTerminalSize() = %+v, want %+v", got, want)
	}
}
