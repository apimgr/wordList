package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
)

func runtimeCSS(cfg *config.ServerConfig) (string, string, bool) {
	if cfg == nil {
		return "", "", false
	}
	accent := strings.TrimSpace(cfg.Web.UI.Accent)
	validAccent := len(accent) == 7 && accent[0] == '#'
	if validAccent {
		_, err := strconv.ParseUint(accent[1:], 16, 24)
		validAccent = err == nil
	}
	toasts := cfg.Server.Notifications.WebUI
	customDuration := toasts.Duration != 3 || toasts.WarningDuration != 5
	if !validAccent && !customDuration {
		return "", "", false
	}
	var css strings.Builder
	css.WriteString("@layer tokens {\n")
	if validAccent {
		red, green, blue, _ := parseAccent(accent)
		dark := accessibleAccent(red, green, blue, 40, 42, 54, true)
		light := accessibleAccent(red, green, blue, 255, 255, 255, false)
		writeAccentTokens(&css, ":root", dark, 15)
		writeAccentTokens(&css, "html.theme-light", light, 12)
		css.WriteString("@media (prefers-color-scheme: light) {\n")
		writeAccentTokens(&css, "html.theme-auto", light, 12)
		css.WriteString("}\n")
	}
	if customDuration {
		css.WriteString(":root {\n")
		if toasts.Duration != 3 {
			fmt.Fprintf(&css, "--toast-duration: %ds;\n", toasts.Duration)
		}
		if toasts.WarningDuration != 5 {
			fmt.Fprintf(&css, "--toast-duration-warning: %ds;\n", toasts.WarningDuration)
		}
		css.WriteString("}\n")
	}
	css.WriteString("}\n")
	content := css.String()
	hash := sha256.Sum256([]byte(content))
	return content, hex.EncodeToString(hash[:]), true
}

func runtimeCSSHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "error.method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		content, stamp, ok := runtimeCSS(cfg)
		if !ok {
			http.NotFound(w, r)
			return
		}
		etag := `"` + stamp + `"`
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(content))
		}
	}
}

type rgbColor struct {
	r int
	g int
	b int
}

func parseAccent(value string) (int, int, int, bool) {
	if len(value) != 7 || value[0] != '#' {
		return 0, 0, 0, false
	}
	parsed, err := strconv.ParseUint(value[1:], 16, 24)
	if err != nil {
		return 0, 0, 0, false
	}
	return int(parsed >> 16), int(parsed>>8) & 255, int(parsed) & 255, true
}

func accessibleAccent(r, g, b, bgR, bgG, bgB int, lighten bool) rgbColor {
	h, s, l := rgbToHSL(r, g, b)
	background := luminance(bgR, bgG, bgB)
	color := rgbColor{r: r, g: g, b: b}
	for contrastRatio(luminance(color.r, color.g, color.b), background) < 4.5 && l >= 0 && l <= 1 {
		if lighten {
			l = min(1.0, l+0.01)
		} else {
			l = max(0.0, l-0.01)
		}
		color.r, color.g, color.b = hslToRGB(h, s, l)
		if lighten && l == 1 || !lighten && l == 0 {
			break
		}
	}
	return color
}

func rgbToHSL(r, g, b int) (float64, float64, float64) {
	red, green, blue := float64(r)/255, float64(g)/255, float64(b)/255
	maximum, minimum := max(red, green, blue), min(red, green, blue)
	delta := maximum - minimum
	lightness := (maximum + minimum) / 2
	if delta == 0 {
		return 0, 0, lightness
	}
	saturation := delta / (1 - absFloat(2*lightness-1))
	var hue float64
	switch maximum {
	case red:
		hue = (green - blue) / delta
		if green < blue {
			hue += 6
		}
	case green:
		hue = (blue-red)/delta + 2
	default:
		hue = (red-green)/delta + 4
	}
	return hue / 6, saturation, lightness
}

func hslToRGB(hue, saturation, lightness float64) (int, int, int) {
	chroma := (1 - absFloat(2*lightness-1)) * saturation
	x := chroma * (1 - absFloat(float64(int(hue*6)%2)-1))
	var red, green, blue float64
	switch int(hue * 6) {
	case 0:
		red, green = chroma, x
	case 1:
		red, green = x, chroma
	case 2:
		green, blue = chroma, x
	case 3:
		green, blue = x, chroma
	case 4:
		red, blue = x, chroma
	default:
		red, blue = chroma, x
	}
	m := lightness - chroma/2
	return int((red + m) * 255), int((green + m) * 255), int((blue + m) * 255)
}

func luminance(r, g, b int) float64 {
	linear := func(value int) float64 {
		channel := float64(value) / 255
		if channel <= 0.04045 {
			return channel / 12.92
		}
		return pow((channel+0.055)/1.055, 2.4)
	}
	return 0.2126*linear(r) + 0.7152*linear(g) + 0.0722*linear(b)
}

func contrastRatio(first, second float64) float64 {
	if first < second {
		first, second = second, first
	}
	return (first + 0.05) / (second + 0.05)
}

func absFloat(value float64) float64 {
	if value < 0 {
		return -value
	}
	return value
}

func pow(value, exponent float64) float64 {
	return math.Pow(value, exponent)
}

func writeAccentTokens(css *strings.Builder, selector string, color rgbColor, alpha int) {
	fmt.Fprintf(css, "%s {\n--color-primary: #%02x%02x%02x;\n--color-primary-bg: rgb(%d %d %d / %d%%);\n}\n", selector, color.r, color.g, color.b, color.r, color.g, color.b, alpha)
}
