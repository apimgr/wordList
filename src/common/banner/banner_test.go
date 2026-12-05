package banner

import (
	"strings"
	"testing"

	"github.com/mattn/go-runewidth"
)

func TestRenderStartupBannerLayouts(t *testing.T) {
	banner := Banner{
		Groups: [][]Line{
			{{Plain: "wordList · 1.2.3", Fancy: "🚀 wordList · 📦 1.2.3"}},
			{{Icon: "🔒", Plain: "Running in mode: production"}},
			{{Icon: "📡", Plain: "Listening on https://example.test"}},
		},
		Micro: "wordList https://example.test",
		After: []string{"Admin token (shown once): adm_secret"},
	}
	for _, test := range []struct {
		name  string
		width int
		plain bool
		want  string
		avoid string
	}{
		{name: "plain", width: 120, plain: true, want: "wordList · 1.2.3", avoid: "🚀"},
		{name: "small", width: 39, want: "wordList https://example.test", avoid: "Running in mode"},
		{name: "medium", width: 59, want: "Running in mode: production", avoid: "🔒"},
		{name: "large", width: 79, want: "📡 Listening on https://example.test", avoid: "╭"},
		{name: "xlarge", width: 140, want: "╭", avoid: "NOT_PRESENT"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := render(banner, test.width, test.plain, false)
			if !strings.Contains(got, test.want) || strings.Contains(got, test.avoid) {
				t.Fatalf("banner = %q; want %q and no %q", got, test.want, test.avoid)
			}
			if !strings.HasSuffix(got, "Admin token (shown once): adm_secret\n") {
				t.Fatalf("banner omitted unboxed after line: %q", got)
			}
		})
	}
}

func TestRenderStartupBannerFallsBackFromBoxAndWraps(t *testing.T) {
	banner := Banner{Groups: [][]Line{{{Icon: "📡", Plain: "Listening on https://example.test/" + strings.Repeat("long-path-segment", 8)}}}}
	got := render(banner, 100, false, false)
	if strings.Contains(got, "╭") {
		t.Fatalf("long URL should fall back from boxed layout: %q", got)
	}
	for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if width := runewidth.StringWidth(line); width > 100 {
			t.Errorf("banner line width %d exceeds 100 columns: %q", width, line)
		}
	}
}

func TestRenderStartupBannerKeepsAfterLineOutsideBox(t *testing.T) {
	banner := Banner{Groups: [][]Line{{{Plain: "wordList · 1.2.3", Fancy: "🚀 wordList · 📦 1.2.3"}}}, After: []string{"first run"}}
	got := render(banner, 120, false, false)
	boxEnd := strings.LastIndex(got, "╰")
	if boxEnd < 0 || strings.Index(got, "first run") < boxEnd {
		t.Fatalf("after line must follow the closed banner box: %q", got)
	}
}

func TestPlainBannerKeepsOnlyForcedAnsiColor(t *testing.T) {
	banner := Banner{Groups: [][]Line{{{Plain: "wordList · 1.2.3", Fancy: "🚀 wordList · 📦 1.2.3"}}, {{Icon: "📡", Plain: "Server: https://example.test"}}}}
	got := render(banner, 100, true, true)
	if strings.ContainsAny(got, "🚀📦📡╭╮├┤│") {
		t.Fatalf("plain banner contains icons or box characters: %q", got)
	}
	if !strings.Contains(got, "\x1b[1;36mwordList · 1.2.3\x1b[0m") {
		t.Fatalf("plain banner omitted explicitly allowed ANSI color: %q", got)
	}
	if strings.Contains(got[strings.IndexByte(got, '\n')+1:], "\x1b[") {
		t.Fatalf("plain banner colored lines after the first: %q", got)
	}
}

func TestColorFirstLine(t *testing.T) {
	got := colorFirstLine("wordList · 1.2.3\nserver line\n")
	if got != "\x1b[1;36mwordList · 1.2.3\x1b[0m\nserver line\n" {
		t.Fatalf("colored banner = %q", got)
	}
}

func TestClientLinesMatchBannerAndTUIHeaderContract(t *testing.T) {
	lines := ClientLines("renamed-wordList-cli", "1.2.3", "https://words.example.test")
	if len(lines) != 2 {
		t.Fatalf("client line count = %d, want 2", len(lines))
	}
	if lines[0].Plain != "renamed-wordList-cli · 1.2.3" || lines[0].Fancy != "🚀 renamed-wordList-cli · 📦 1.2.3" {
		t.Fatalf("client identity line = %#v", lines[0])
	}
	if lines[1].Plain != "Server: https://words.example.test" || lines[1].Icon != "📡" {
		t.Fatalf("client server line = %#v", lines[1])
	}
}

func TestWrapLinePreservesLongBannerContent(t *testing.T) {
	value := "Server: https://words.example.test/" + strings.Repeat("long-path-segment", 6)
	wrapped := WrapLine(value, 32)
	if strings.Join(wrapped, "") == value || strings.Join(wrapped, " ") == value {
		t.Fatal("line was not wrapped at the requested width")
	}
	joined := strings.Join(wrapped, "")
	if !strings.Contains(joined, "words.example.test/") || !strings.Contains(joined, "long-path-segment") {
		t.Fatalf("wrapped lines lost source content: %q", wrapped)
	}
	for _, line := range wrapped {
		if width := runewidth.StringWidth(line); width > 32 {
			t.Errorf("wrapped line width %d exceeds 32 columns: %q", width, line)
		}
	}
}
