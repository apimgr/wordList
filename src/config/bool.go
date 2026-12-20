package config

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
)

var truthyValues = map[string]bool{
	"1": true, "y": true, "t": true,
	"yes": true, "true": true, "on": true, "ok": true,
	"enable": true, "enabled": true,
	"yep": true, "yup": true, "yeah": true,
	"aye": true, "si": true, "oui": true, "da": true, "hai": true,
	"affirmative": true, "accept": true, "allow": true, "grant": true,
	"sure": true, "totally": true,
}

var falsyValues = map[string]bool{
	"0": true, "n": true, "f": true,
	"no": true, "false": true, "off": true,
	"disable": true, "disabled": true,
	"nope": true, "nah": true, "nay": true,
	"nein": true, "non": true, "niet": true, "iie": true, "lie": true,
	"negative": true, "reject": true, "block": true, "revoke": true,
	"deny": true, "never": true, "noway": true,
}

var invalidBoolWarnings sync.Map

// ParseBool accepts the project's documented truthy and falsy values.
func ParseBool(value string, defaultValue bool) (bool, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return defaultValue, nil
	}
	if truthyValues[value] {
		return true, nil
	}
	if falsyValues[value] {
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean value: %q", value)
}

// NormalizeColorMode accepts automatic output or any documented boolean value.
func NormalizeColorMode(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || value == "auto" {
		return "auto", nil
	}
	enabled, err := ParseBool(value, false)
	if err != nil {
		return "", err
	}
	if enabled {
		return "on", nil
	}
	return "off", nil
}

// ParseBoolOrDefault ignores invalid configuration values after warning.
func ParseBoolOrDefault(name, value string, defaultValue bool) bool {
	parsed, err := ParseBool(value, defaultValue)
	if err != nil {
		if _, loaded := invalidBoolWarnings.LoadOrStore(name, struct{}{}); !loaded {
			slog.Warn("invalid boolean, ignoring this layer", "setting", name, "value", value, "default", defaultValue)
		}
		return defaultValue
	}
	return parsed
}

// IsTruthy reports whether value is one of the documented truthy values.
func IsTruthy(value string) bool {
	return truthyValues[strings.ToLower(strings.TrimSpace(value))]
}

// IsFalsy reports whether value is one of the documented falsy values.
func IsFalsy(value string) bool {
	return falsyValues[strings.ToLower(strings.TrimSpace(value))]
}
