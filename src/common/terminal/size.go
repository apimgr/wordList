package terminal

import (
	"os"
	"sync/atomic"

	"golang.org/x/term"
)

type SizeMode int

const (
	SizeModeMicro SizeMode = iota
	SizeModeMinimal
	SizeModeCompact
	SizeModeStandard
	SizeModeWide
	SizeModeUltrawide
	SizeModeMassive
)

type TerminalSize struct {
	Cols int
	Rows int
	Mode SizeMode
}

var currentCols atomic.Int64
var currentRows atomic.Int64

func GetTerminalSize() TerminalSize {
	cols, rows, _ := term.GetSize(int(os.Stdout.Fd()))
	return storeTerminalSize(cols, rows)
}

// CurrentTerminalSize returns the last size observed by the resize watcher.
func CurrentTerminalSize() TerminalSize {
	cols, rows := int(currentCols.Load()), int(currentRows.Load())
	if cols < 1 || rows < 1 {
		return GetTerminalSize()
	}
	return TerminalSize{Cols: cols, Rows: rows, Mode: calculateMode(cols, rows)}
}

func storeTerminalSize(cols, rows int) TerminalSize {
	if cols < 1 {
		cols = 80
	}
	if rows < 1 {
		rows = 24
	}
	currentCols.Store(int64(cols))
	currentRows.Store(int64(rows))
	return TerminalSize{Cols: cols, Rows: rows, Mode: calculateMode(cols, rows)}
}

func updateTerminalSize() { GetTerminalSize() }

func calculateMode(cols, rows int) SizeMode {
	switch {
	case cols < 40 || rows < 10:
		return SizeModeMicro
	case cols < 60 || rows < 16:
		return SizeModeMinimal
	case cols < 80 || rows < 24:
		return SizeModeCompact
	case cols < 120 || rows < 40:
		return SizeModeStandard
	case cols < 200 || rows < 60:
		return SizeModeWide
	case cols < 400 || rows < 80:
		return SizeModeUltrawide
	default:
		return SizeModeMassive
	}
}

func (mode SizeMode) ShowBorders() bool { return mode >= SizeModeCompact }
func (mode SizeMode) ShowSidebar() bool { return mode >= SizeModeWide }
func (mode SizeMode) ShowIcons() bool   { return mode >= SizeModeMinimal }
