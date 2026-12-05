package main

import (
	"os"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/apimgr/wordList/src/common/theme"
)

type TUIStyles struct {
	Base     lipgloss.Style
	Title    lipgloss.Style
	Selected lipgloss.Style
	Error    lipgloss.Style
	Success  lipgloss.Style
	Warning  lipgloss.Style
	Muted    lipgloss.Style
	Border   lipgloss.Style
	palette  theme.TerminalPalette
}

func StylesFromTerminalPalette(palette theme.TerminalPalette) TUIStyles {
	return TUIStyles{
		Base:     lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Foreground)),
		Title:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Primary)).Bold(true),
		Selected: lipgloss.NewStyle().Reverse(true),
		Error:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Error)),
		Success:  lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Success)),
		Warning:  lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Warning)),
		Muted:    lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Muted)),
		Border:   lipgloss.NewStyle().BorderForeground(lipgloss.Color(palette.Border)),
		palette:  palette,
	}
}

func CurrentTUIStyles(themeMode string) TUIStyles {
	mode := strings.ToLower(strings.TrimSpace(themeMode))
	if mode == "auto" || mode == "system" {
		mode = "dark"
		parts := strings.Split(os.Getenv("COLORFGBG"), ";")
		if len(parts) > 0 {
			background, err := strconv.Atoi(parts[len(parts)-1])
			if err == nil && background > 7 {
				mode = "light"
			}
		}
	}
	if mode != "light" {
		mode = "dark"
	}
	return StylesFromTerminalPalette(theme.GetTerminalPalette(mode))
}
