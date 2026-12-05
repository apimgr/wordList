package format

import (
	"testing"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
)

func TestDuration(t *testing.T) {
	tests := []struct {
		lang  string
		value time.Duration
		want  string
	}{
		{"en", 1 * time.Second, "1 second"},
		{"en", 45 * time.Second, "45 seconds"},
		{"en", 3 * time.Minute, "3 minutes"},
		{"en", 2*time.Minute + 5*time.Second, "2 minutes 5 seconds"},
		{"en", 90 * time.Minute, "1 hour 30 minutes"},
		{"en", 3*24*time.Hour + 4*time.Hour + time.Second, "3 days 4 hours"},
		{"fr", 0, "0 seconde"},
		{"en", -2 * time.Second, "2 seconds"},
	}
	for _, test := range tests {
		if got := Duration(test.value, test.lang); got != test.want {
			t.Errorf("Duration(%v, %q) = %q, want %q", test.value, test.lang, got, test.want)
		}
	}
}

func TestSize(t *testing.T) {
	tests := []struct {
		lang  string
		value int64
		want  string
	}{
		{"en", 1, "1 byte"},
		{"en", 512, "512 bytes"},
		{"en", 1024, "1 kilobyte"},
		{"en", 2621440, "2.5 megabytes"},
		{"en", 5 << 30, "5 gigabytes"},
		{"en", 0, "0 bytes"},
		{"fr", 1, "1 octet"},
	}
	for _, test := range tests {
		if got := Size(test.value, test.lang); got != test.want {
			t.Errorf("Size(%d, %q) = %q, want %q", test.value, test.lang, got, test.want)
		}
	}
}

func TestCount(t *testing.T) {
	if got := Count(12847, "en"); got != "12,847" {
		t.Fatalf("Count(12847, en) = %q, want 12,847", got)
	}
	if got := Count(12847, "de"); got != "12.847" {
		t.Fatalf("Count(12847, de) = %q, want 12.847", got)
	}
}

func TestDecimal(t *testing.T) {
	if got := Decimal(1234.5, 1, "en"); got != "1,234.5" {
		t.Fatalf("Decimal(1234.5, 1, en) = %q, want 1,234.5", got)
	}
	if got := Decimal(1234.5, 1, "de"); got != "1.234,5" {
		t.Fatalf("Decimal(1234.5, 1, de) = %q, want 1.234,5", got)
	}
}

func TestTimestamp(t *testing.T) {
	zone := time.FixedZone("EST", -5*60*60)
	value := time.Date(2026, time.January, 5, 14, 3, 7, 0, zone)
	if got := Timestamp(value); got != "January 05, 2026 at 14:03:07 EST" {
		t.Fatalf("Timestamp() = %q", got)
	}
}

func TestFormatTimeInZoneUsesLocaleLayoutAndDigits(t *testing.T) {
	value := time.Date(2026, time.January, 5, 19, 3, 7, 0, time.UTC)
	if got := FormatTimeInZone(value, "de", "America/New_York"); got != "05.01.2026 14:03:07 EST" {
		t.Fatalf("German timestamp = %q", got)
	}
	if got := FormatTimeInZone(value, "ar", "UTC"); got != "٠٥/٠١/٢٠٢٦ في ١٩:٠٣:٠٧ UTC" {
		t.Fatalf("Arabic timestamp = %q", got)
	}
}

func TestFormatTimeInZoneUsesEveryLocaleCatalogAndExplicitZone(t *testing.T) {
	t.Setenv("TZ", "Pacific/Honolulu")
	value := time.Date(2026, time.April, 5, 13, 7, 9, 0, time.UTC)
	want := map[string]string{
		"ar": "٠٥/٠٤/٢٠٢٦ في ١٣:٠٧:٠٩ UTC",
		"de": "05.04.2026 13:07:09 UTC",
		"en": "April 05, 2026 at 13:07:09 UTC",
		"es": "05/04/2026 a las 13:07:09 UTC",
		"fr": "05/04/2026 à 13:07:09 UTC",
		"it": "05/04/2026 alle 13:07:09 UTC",
	}
	for _, lang := range i18n.Codes() {
		if got := FormatTimeInZone(value, lang, "UTC"); got != want[lang] {
			t.Errorf("FormatTimeInZone(%s) = %q, want %q", lang, got, want[lang])
		}
	}
	if got := FormatTimeInZone(value, "en", "America/New_York"); got != "April 05, 2026 at 09:07:09 EDT" {
		t.Errorf("explicit New York zone = %q", got)
	}
}

func TestFormatTimeSubstitutesLocaleAMPMAndDigits(t *testing.T) {
	value := time.Date(2026, time.April, 5, 9, 7, 0, 0, time.UTC)
	if got := localizeDateTime(value, "3:04 PM", "٠١٢٣٤٥٦٧٨٩", "ص", "م"); got != "٩:٠٧ ص" {
		t.Fatalf("localized morning time = %q", got)
	}
	value = value.Add(12 * time.Hour)
	if got := localizeDateTime(value, "3:04 PM", "0123456789", "AM", "nachm."); got != "9:07 nachm." {
		t.Fatalf("localized afternoon time = %q", got)
	}
}

func TestFormatTimeInvalidZoneFallsBackToUTC(t *testing.T) {
	t.Setenv("TZ", "Pacific/Honolulu")
	value := time.Date(2026, time.April, 5, 13, 7, 9, 0, time.UTC)
	if got := FormatTimeInZone(value, "en", "not/a-zone"); got != "April 05, 2026 at 13:07:09 UTC" {
		t.Fatalf("invalid explicit zone fell back to implicit configuration: %q", got)
	}
}
