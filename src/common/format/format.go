package format

import (
	"math"
	"os"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

var durationUnits = []struct {
	name  string
	value int64
}{{"days", 86400}, {"hours", 3600}, {"minutes", 60}, {"seconds", 1}}

// Duration renders a duration using at most its two largest non-zero units.
func Duration(value time.Duration, lang string) string {
	seconds := int64(value / time.Second)
	if seconds < 0 {
		seconds = -seconds
	}
	if seconds == 0 {
		return i18n.TranslatePlural(lang, "plurals.duration.seconds", 0)
	}
	parts := make([]string, 0, 2)
	for _, unit := range durationUnits {
		count := seconds / unit.value
		seconds %= unit.value
		if count == 0 {
			continue
		}
		parts = append(parts, i18n.TranslatePlural(lang, "plurals.duration."+unit.name, int(count)))
		if len(parts) == 2 {
			break
		}
	}
	return join(parts)
}

// Size renders bytes using binary units up to terabytes and one decimal place.
func Size(value int64, lang string) string {
	if value < 0 {
		value = 0
	}
	units := []struct {
		name  string
		value float64
	}{{"bytes", 1}, {"kilobytes", 1 << 10}, {"megabytes", 1 << 20}, {"gigabytes", 1 << 30}, {"terabytes", 1 << 40}}
	amount := float64(value)
	unit := units[0]
	for _, candidate := range units {
		if amount >= candidate.value {
			unit = candidate
		}
	}
	amount /= unit.value
	printer := message.NewPrinter(language.Make(normalizeLanguage(lang)))
	if amount != math.Trunc(amount) {
		amount = math.Round(amount*10) / 10
		formatted := printer.Sprintf("%.1f", amount)
		return i18n.TranslatePluralOther(lang, "plurals.size."+unit.name, formatted)
	}
	formatted := printer.Sprintf("%.0f", amount)
	return i18n.TranslatePluralNumber(lang, "plurals.size."+unit.name, int(amount), formatted)
}

// Count formats an integer with the locale's grouping conventions.
func Count(value int64, lang string) string {
	return message.NewPrinter(language.Make(normalizeLanguage(lang))).Sprintf("%d", value)
}

// Decimal formats a fixed-precision decimal with locale-specific separators.
func Decimal(value float64, places int, lang string) string {
	return message.NewPrinter(language.Make(normalizeLanguage(lang))).Sprintf("%.*f", places, value)
}

// Timestamp renders a user-facing timestamp with a zero-padded day and timezone.
func Timestamp(value time.Time) string {
	return FormatTimeInZone(value, "en", ConfiguredTimeZone())
}

// ConfiguredTimeZone returns the configured IANA timezone or the documented default.
func ConfiguredTimeZone() string {
	zone := strings.TrimSpace(os.Getenv("TZ"))
	if zone != "" {
		if _, err := time.LoadLocation(zone); err == nil {
			return zone
		}
	}
	return "America/New_York"
}

// FormatTimeInZone formats a user-facing timestamp with a locale layout and explicit IANA zone.
func FormatTimeInZone(value time.Time, lang, zone string) string {
	location, err := time.LoadLocation(strings.TrimSpace(zone))
	if err != nil {
		location = time.UTC
	}
	value = value.In(location)
	layout := i18n.Translate(lang, "format.datetime")
	if layout == "format.datetime" {
		layout = "January 02, 2006 at 15:04:05 MST"
	}
	return localizeDateTime(value, layout, i18n.Translate(lang, "format.digits"), i18n.Translate(lang, "format.am"), i18n.Translate(lang, "format.pm"))
}

func localizeDateTime(value time.Time, layout, digitSet, am, pm string) string {
	formatted := value.Format(layout)
	if am != "format.am" && am != "" {
		formatted = strings.ReplaceAll(formatted, "AM", am)
	}
	if pm != "format.pm" && pm != "" {
		formatted = strings.ReplaceAll(formatted, "PM", pm)
	}
	if digits := []rune(digitSet); len(digits) == 10 {
		var output strings.Builder
		for _, digit := range formatted {
			if digit >= '0' && digit <= '9' {
				output.WriteRune(digits[digit-'0'])
			} else {
				output.WriteRune(digit)
			}
		}
		formatted = output.String()
	}
	return formatted
}

func normalizeLanguage(lang string) string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	for _, supported := range i18n.Supported() {
		if supported.Code == lang || len(lang) > len(supported.Code) && lang[:len(supported.Code)] == supported.Code && lang[len(supported.Code)] == '-' {
			return supported.Code
		}
	}
	return "en"
}

func join(parts []string) string {
	if len(parts) == 2 {
		return parts[0] + " " + parts[1]
	}
	return parts[0]
}
