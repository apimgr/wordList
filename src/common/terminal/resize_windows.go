//go:build windows

package terminal

import (
	"context"
	"time"
)

// WatchTerminalSize polls terminal dimensions until ctx ends.
func WatchTerminalSize(ctx context.Context) {
	updateTerminalSize()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			updateTerminalSize()
		}
	}
}
