package banner

import (
	"os"
	"strings"

	"github.com/apimgr/wordList/src/common/logging"
	"github.com/apimgr/wordList/src/common/output"
	"github.com/apimgr/wordList/src/common/terminal"
	"github.com/mattn/go-runewidth"
	"golang.org/x/term"
)

// Line contains the plain and decorated forms of one startup-banner line.
type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (line Line) fancy() string {
	if line.Fancy != "" {
		return line.Fancy
	}
	if line.Icon != "" {
		return line.Icon + " " + line.Plain
	}
	return line.Plain
}

// Banner describes the ordered groups and the compact one-line form.
type Banner struct {
	Groups     [][]Line
	Micro      string
	After      []string
	ForceColor *bool
}

// Render selects the banner layout using the current width and output mode.
func Render(banner Banner) string {
	size := terminal.CurrentTerminalSize()
	fd := int(os.Stdout.Fd())
	plain := !term.IsTerminal(fd) || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" || !output.EmojiEnabled()
	return render(banner, size.Cols, plain, output.ColorEnabled(banner.ForceColor))
}

func render(banner Banner, width int, plain, colors bool) string {
	if width < 1 {
		width = 80
	}
	var output strings.Builder
	writeLines := func(fancy bool) {
		for _, group := range banner.Groups {
			for _, line := range group {
				value := line.Plain
				if fancy {
					value = line.fancy()
				}
				for _, wrapped := range wrap(value, width) {
					output.WriteString(wrapped + "\n")
				}
			}
		}
	}
	switch {
	case plain:
		writeLines(false)
	case width < 40:
		for _, line := range wrap(banner.Micro, width) {
			output.WriteString(line + "\n")
		}
	case width < 60:
		writeLines(false)
	case width < 80:
		writeLines(true)
	default:
		if box, ok := renderBox(banner.Groups, width); ok {
			output.WriteString(box)
		} else {
			writeLines(true)
		}
	}
	for _, line := range banner.After {
		output.WriteString(line + "\n")
	}
	result := output.String()
	if colors {
		result = colorFirstLine(result)
	}
	return result
}

func renderBox(groups [][]Line, width int) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, line := range group {
			inner = max(inner, runewidth.StringWidth(line.fancy()))
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var output strings.Builder
	output.WriteString("╭" + bar + "╮\n")
	for index, group := range groups {
		if index > 0 {
			output.WriteString("├" + bar + "┤\n")
		}
		for _, line := range group {
			value := line.fancy()
			output.WriteString("│  " + value + strings.Repeat(" ", inner-runewidth.StringWidth(value)) + "  │\n")
		}
	}
	output.WriteString("╰" + bar + "╯\n")
	return output.String(), true
}

func wrap(value string, width int) []string {
	if width < 1 || runewidth.StringWidth(value) <= width {
		return []string{value}
	}
	var lines []string
	for runewidth.StringWidth(value) > width {
		displayWidth, byteCut, lastSpace := 0, 0, -1
		for index, character := range value {
			runeWidth := runewidth.RuneWidth(character)
			if displayWidth+runeWidth > width {
				break
			}
			displayWidth += runeWidth
			byteCut = index + len(string(character))
			if character == ' ' {
				lastSpace = index
			}
		}
		if lastSpace > 0 {
			byteCut = lastSpace
		}
		if byteCut == 0 {
			return append(lines, value)
		}
		lines = append(lines, strings.TrimRight(value[:byteCut], " "))
		value = strings.TrimLeft(value[byteCut:], " ")
	}
	if value != "" {
		lines = append(lines, value)
	}
	return lines
}

// WrapLine preserves the full banner line while fitting it to a terminal width.
func WrapLine(value string, width int) []string { return wrap(value, width) }

func colorFirstLine(value string) string {
	lineEnd := strings.IndexByte(value, '\n')
	if lineEnd <= 0 {
		return value
	}
	return "\x1b[1;36m" + value[:lineEnd] + "\x1b[0m" + value[lineEnd:]
}

// Print writes the complete banner once while holding the console logging lock.
func Print(banner Banner) {
	logging.ConsoleMu.Lock()
	defer logging.ConsoleMu.Unlock()
	_, _ = os.Stdout.WriteString(Render(banner))
}

// PrintClient writes the client startup banner when an interactive UI starts.
func PrintClient(binaryName, version, serverURL string, forceColor *bool) {
	lines := ClientLines(binaryName, version, serverURL)
	banner := Banner{
		Groups:     [][]Line{{lines[0]}, {lines[1]}},
		Micro:      binaryName + " " + serverURL,
		ForceColor: forceColor,
	}
	Print(banner)
}

// ClientLines returns the two startup lines shown by the client banner and TUI header.
func ClientLines(binaryName, version, serverURL string) []Line {
	line := Line{Plain: binaryName + " · " + version, Fancy: "🚀 " + binaryName + " · 📦 " + version}
	serverLine := Line{Icon: "📡", Plain: "Server: " + serverURL}
	return []Line{line, serverLine}
}
