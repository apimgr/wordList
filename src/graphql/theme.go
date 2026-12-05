package graphql

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/apimgr/wordList/src/common/theme"
)

func CSS() string {
	dark := theme.ThemePaletteDark
	light := theme.ThemePaletteLight
	return ".graphiql-container { min-block-size: var(--wordlist-docs-min-block); }" + paletteCSS(".theme-dark", dark, "dark") + paletteCSS(".theme-light", light, "light") +
		"@media (prefers-color-scheme: dark) {" + paletteCSS(".theme-auto", dark, "dark") + "}" +
		"@media (prefers-color-scheme: light) {" + paletteCSS(".theme-auto", light, "light") + "}" + responsiveCSS()
}

func MonacoThemes() map[string]map[string]interface{} {
	return map[string]map[string]interface{}{
		"dark":  monacoTheme(theme.ThemePaletteDark, "vs-dark"),
		"light": monacoTheme(theme.ThemePaletteLight, "vs"),
	}
}

func monacoTheme(palette theme.ThemePalette, base string) map[string]interface{} {
	return map[string]interface{}{
		"base": base, "inherit": true,
		"rules": []map[string]string{
			{"token": "keyword", "foreground": strings.TrimPrefix(palette.Primary, "#"), "fontStyle": "bold"},
			{"token": "string", "foreground": strings.TrimPrefix(palette.Success, "#")},
			{"token": "number", "foreground": strings.TrimPrefix(palette.Warning, "#")},
			{"token": "comment", "foreground": strings.TrimPrefix(palette.Muted, "#"), "fontStyle": "italic"},
			{"token": "variable", "foreground": strings.TrimPrefix(palette.Info, "#")},
		},
		"colors": map[string]string{
			"editor.background": palette.Background, "editor.foreground": palette.Foreground,
			"editorLineNumber.foreground": palette.Muted, "editorLineNumber.activeForeground": palette.Foreground,
			"editorCursor.foreground": palette.Info, "editor.selectionBackground": alpha(palette.Primary, "55"),
			"editorWidget.background": palette.SurfaceAlt, "editorWidget.foreground": palette.Foreground,
			"editorSuggestWidget.background": palette.SurfaceAlt, "editorSuggestWidget.selectedBackground": palette.Surface,
			"editorSuggestWidget.selectedForeground": palette.Foreground, "input.background": palette.Surface,
			"input.foreground": palette.Foreground, "focusBorder": palette.Primary, "list.hoverBackground": palette.Surface,
		},
	}
}

func alpha(color, opacity string) string {
	if len(color) != 7 || color[0] != '#' {
		return color
	}
	return color + opacity
}

func paletteCSS(selector string, palette theme.ThemePalette, mode string) string {
	return fmt.Sprintf(`
%s .graphiql-container { color-scheme: %s; background: %s; color: %s; --color-primary: %s; --color-secondary: %s; --color-tertiary: %s; --color-info: %s; --color-success: %s; --color-warning: %s; --color-error: %s; --color-neutral: %s; --color-base: %s; }
%s .graphiql-container input, %s .graphiql-container textarea, %s .graphiql-container button { color: %s; }
%s .graphiql-container .graphiql-session-header, %s .graphiql-container .graphiql-response-header, %s .graphiql-container .graphiql-activity-rail { background: %s; color: %s; }
%s .graphiql-container .graphiql-tab-button { background: %s; color: %s; }
`, selector, mode, palette.Background, palette.Foreground, hsl(palette.Primary), hsl(palette.Accent), hsl(palette.Info), hsl(palette.Info), hsl(palette.Success), hsl(palette.Warning), hsl(palette.Error), hsl(palette.Border), hsl(palette.Background), selector, selector, selector, palette.Foreground, selector, selector, selector, palette.Surface, palette.Foreground, selector, palette.Surface, palette.Foreground)
}

func responsiveCSS() string {
	return `
#graphiql { inline-size: 100%; min-inline-size: 0; max-inline-size: 100%; overflow: hidden; contain: paint; }
#graphiql .graphiql-container { inline-size: 100%; min-inline-size: 0; max-inline-size: 100%; overflow: hidden; }
#graphiql .monaco-editor { max-inline-size: 100%; overflow: hidden; contain: paint; }
#graphiql .graphiql-body { flex-direction: column; }
#graphiql .graphiql-response-header { height: auto; min-block-size: var(--session-header-height); flex-wrap: wrap; padding-block: 4px; }
#graphiql .graphiql-transport-upgrade-banner { min-inline-size: 0; max-inline-size: 100%; flex: 1 1 calc(100% - var(--tap-target) - var(--px-8)); flex-wrap: wrap; line-height: 1.4; }
#graphiql .graphiql-transport-upgrade-banner-text { min-inline-size: 0; overflow-wrap: anywhere; }
#graphiql .graphiql-activity-rail { width: 100%; height: auto; flex: 0 0 auto; flex-direction: row; border-right: 0; border-inline-end: 0; border-bottom: 1px solid; }
#graphiql .graphiql-activity-rail-list { flex-direction: row; flex-wrap: wrap; }
#graphiql .graphiql-session-row { min-inline-size: 0; flex-direction: column; }
#graphiql .graphiql-editor-column, #graphiql .graphiql-response-column { inline-size: 100% !important; min-inline-size: 0; max-inline-size: 100%; flex: 1 1 50%; }
#graphiql .graphiql-horizontal-drag-bar { display: none; }
#graphiql .graphiql-session-header, #graphiql .graphiql-tab-strip-actions { height: auto; flex-wrap: wrap; }
#graphiql .graphiql-session-header { justify-content: flex-start; }
#graphiql .graphiql-tab-strip-actions { margin-inline-start: 0; }
#graphiql button, #graphiql a[href], #graphiql [role="button"] { min-inline-size: var(--tap-target); min-block-size: var(--tap-target); }
#graphiql textarea.ime-text-area { min-block-size: var(--tap-target) !important; }
#graphiql .monaco-editor { min-block-size: var(--tap-target); }
@media (min-width: 768px) {
  #graphiql .graphiql-body { flex-direction: row; }
  #graphiql .graphiql-response-header { height: var(--session-header-height); min-block-size: 0; flex-wrap: nowrap; padding-block: 0; }
  #graphiql .graphiql-transport-upgrade-banner { max-inline-size: none; flex: initial; flex-wrap: nowrap; line-height: 1; }
  #graphiql .graphiql-activity-rail { width: var(--rail-width); height: auto; flex-direction: column; border-right: 0; border-inline-end: 1px solid; border-bottom: 0; }
  #graphiql .graphiql-activity-rail-list { flex-direction: column; flex-wrap: nowrap; }
  #graphiql .graphiql-session-row { flex-direction: row; }
  #graphiql .graphiql-editor-column, #graphiql .graphiql-response-column { inline-size: 50% !important; max-inline-size: 50%; }
  #graphiql .graphiql-horizontal-drag-bar { display: block; }
  #graphiql .graphiql-session-header, #graphiql .graphiql-tab-strip-actions { flex-wrap: nowrap; }
  #graphiql .graphiql-session-header { height: var(--session-header-height); }
  #graphiql .graphiql-tab-strip-actions { margin-inline-start: auto; }
  #graphiql button, #graphiql a[href], #graphiql [role="button"] { min-inline-size: 24px; min-block-size: 24px; }
}
`
}

func hsl(color string) string {
	value, err := strconv.ParseUint(strings.TrimPrefix(color, "#"), 16, 32)
	if err != nil || len(color) != 7 {
		return "0, 0%, 50%"
	}
	r := float64((value>>16)&0xff) / 255
	g := float64((value>>8)&0xff) / 255
	b := float64(value&0xff) / 255
	max := math.Max(r, math.Max(g, b))
	min := math.Min(r, math.Min(g, b))
	hue, saturation := 0.0, 0.0
	lightness := (max + min) / 2
	if max != min {
		delta := max - min
		if lightness > .5 {
			saturation = delta / (2 - max - min)
		} else {
			saturation = delta / (max + min)
		}
		switch max {
		case r:
			hue = (g - b) / delta
			if g < b {
				hue += 6
			}
		case g:
			hue = (b-r)/delta + 2
		case b:
			hue = (r-g)/delta + 4
		}
		hue *= 60
	}
	return fmt.Sprintf("%.0f, %.0f%%, %.0f%%", hue, saturation*100, lightness*100)
}
