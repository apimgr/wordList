package output

import "testing"

func TestColorEnabledPriority(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		name     string
		force    *bool
		terminal bool
		term     string
		noColor  string
		prefs    preferences
		want     bool
	}{
		{name: "pipe", force: &yes, terminal: false, want: false},
		{name: "explicit no", force: &no, terminal: true, want: false},
		{name: "dumb auto", terminal: true, term: "dumb", want: false},
		{name: "dumb forced", force: &yes, terminal: true, term: "dumb", want: true},
		{name: "forced under no color", force: &yes, terminal: true, noColor: "1", want: false},
		{name: "config under no color", terminal: true, noColor: "1", prefs: preferences{colorSet: true, color: true}, want: false},
		{name: "no color", terminal: true, noColor: "1", want: false},
		{name: "auto terminal", terminal: true, term: "xterm", want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := colorEnabled(test.force, test.terminal, test.term, test.noColor, test.prefs); got != test.want {
				t.Fatalf("colorEnabled() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestEmojiEnabledPriority(t *testing.T) {
	tests := []struct {
		name     string
		terminal bool
		term     string
		noColor  string
		prefs    preferences
		want     bool
	}{
		{name: "pipe", terminal: false, want: false},
		{name: "dumb", terminal: true, term: "dumb", prefs: preferences{emojiSet: true, emoji: true}, want: false},
		{name: "explicit config under no color", terminal: true, noColor: "1", prefs: preferences{emojiSet: true, emoji: true}, want: false},
		{name: "explicit config off", terminal: true, prefs: preferences{emojiSet: true, emoji: false}, want: false},
		{name: "no color", terminal: true, noColor: "1", want: false},
		{name: "default", terminal: true, term: "xterm", want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := emojiEnabled(test.terminal, test.term, test.noColor, test.prefs); got != test.want {
				t.Fatalf("emojiEnabled() = %t, want %t", got, test.want)
			}
		})
	}
}
