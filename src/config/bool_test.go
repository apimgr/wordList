package config

import "testing"

func TestParseBool(t *testing.T) {
	for _, value := range []string{"1", "Y", "t", "yes", "true", "on", "ok", "enabled", "yep", "yup", "yeah", "aye", "si", "oui", "da", "hai", "affirmative", "accept", "allow", "grant", "sure", "totally"} {
		got, err := ParseBool(value, false)
		if err != nil || !got {
			t.Errorf("ParseBool(%q) = %v, %v; want true, nil", value, got, err)
		}
	}
	for _, value := range []string{"0", "N", "f", "no", "false", "off", "disabled", "nope", "nah", "nay", "nein", "non", "niet", "iie", "lie", "negative", "reject", "block", "revoke", "deny", "never", "noway"} {
		got, err := ParseBool(value, true)
		if err != nil || got {
			t.Errorf("ParseBool(%q) = %v, %v; want false, nil", value, got, err)
		}
	}
	if got, err := ParseBool("", true); err != nil || !got {
		t.Errorf("empty ParseBool = %v, %v; want default true", got, err)
	}
	if _, err := ParseBool("maybe", false); err == nil {
		t.Error("ParseBool accepted an invalid value")
	}
}

func TestBooleanHelpers(t *testing.T) {
	if !IsTruthy(" YES ") || IsTruthy("false") || !IsFalsy("No") || IsFalsy("yes") {
		t.Fatal("truthiness helpers did not classify values correctly")
	}
	if !ParseBoolOrDefault("feature.enabled", "enable", false) {
		t.Fatal("ParseBoolOrDefault did not parse a valid value")
	}
	if !ParseBoolOrDefault("feature.enabled", "invalid", true) {
		t.Fatal("ParseBoolOrDefault did not preserve its fallback for an invalid value")
	}
}

func TestNormalizeColorMode(t *testing.T) {
	tests := map[string]string{
		"": "auto", "auto": "auto", "ON": "on", "yes": "on", "1": "on",
		"enabled": "on", "off": "off", "no": "off", "0": "off", "disabled": "off",
	}
	for input, want := range tests {
		got, err := NormalizeColorMode(input)
		if err != nil || got != want {
			t.Errorf("NormalizeColorMode(%q) = %q, %v; want %q, nil", input, got, err, want)
		}
	}
	if _, err := NormalizeColorMode("maybe"); err == nil {
		t.Fatal("NormalizeColorMode accepted an invalid value")
	}
}
