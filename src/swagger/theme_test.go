package swagger

import (
	"strings"
	"testing"
)

func TestCSSUsesSharedThemePalette(t *testing.T) {
	css := CSS()
	for _, color := range []string{"#282a36", "#8be9fd", "#50fa7b", "#ffb86c", "#ff5555", "#ffffff", "#0969da"} {
		if !strings.Contains(css, color) {
			t.Errorf("theme CSS does not contain palette color %s", color)
		}
	}
}
