package output

import (
	"os"
	"sync"

	"golang.org/x/term"
)

type preferences struct {
	colorSet bool
	color    bool
	emojiSet bool
	emoji    bool
}

var configured struct {
	sync.RWMutex
	value preferences
}

// SetPreferences replaces the optional configured color and emoji settings.
func SetPreferences(color, emoji *bool) {
	value := preferences{}
	if color != nil {
		value.colorSet = true
		value.color = *color
	}
	if emoji != nil {
		value.emojiSet = true
		value.emoji = *emoji
	}
	configured.Lock()
	configured.value = value
	configured.Unlock()
}

// ColorEnabled reports whether ANSI color may be written to standard output.
func ColorEnabled(forceColor *bool) bool {
	return colorEnabled(forceColor, term.IsTerminal(int(os.Stdout.Fd())), os.Getenv("TERM"), os.Getenv("NO_COLOR"), configuredPreferences())
}

// EmojiEnabled reports whether emoji may be written to standard output.
func EmojiEnabled() bool {
	return emojiEnabled(term.IsTerminal(int(os.Stdout.Fd())), os.Getenv("TERM"), os.Getenv("NO_COLOR"), configuredPreferences())
}

func configuredPreferences() preferences {
	configured.RLock()
	defer configured.RUnlock()
	return configured.value
}

func colorEnabled(forceColor *bool, terminal bool, termType, noColor string, prefs preferences) bool {
	if !terminal {
		return false
	}
	if noColor != "" {
		return false
	}
	if forceColor != nil && !*forceColor {
		return false
	}
	if termType == "dumb" {
		return forceColor != nil && *forceColor
	}
	if forceColor != nil && *forceColor {
		return true
	}
	if prefs.colorSet {
		return prefs.color
	}
	return noColor == ""
}

func emojiEnabled(terminal bool, termType, noColor string, prefs preferences) bool {
	if !terminal || termType == "dumb" {
		return false
	}
	if noColor != "" {
		return false
	}
	if prefs.emojiSet {
		return prefs.emoji
	}
	return true
}
