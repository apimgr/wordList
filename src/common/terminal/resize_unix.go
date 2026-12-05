//go:build !windows

package terminal

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// WatchTerminalSize updates the cached terminal dimensions until ctx ends.
func WatchTerminalSize(ctx context.Context) {
	updateTerminalSize()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGWINCH)
	defer signal.Stop(signals)
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			updateTerminalSize()
		}
	}
}
