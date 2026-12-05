// Package signal defines the process signals used by the application.
package signal

import (
	"context"
	"os"
	osSignal "os/signal"
)

// ShutdownSignals returns signals that request an orderly application shutdown.
func ShutdownSignals() []os.Signal { return shutdownSignals() }

// LogControlSignals returns signals used for log reopening and status reporting.
func LogControlSignals() []os.Signal { return logControlSignals() }

// IsReopenLogs reports whether sig requests log files to be reopened.
func IsReopenLogs(sig os.Signal) bool { return isReopenLogs(sig) }

// IsStatusDump reports whether sig requests a runtime status dump.
func IsStatusDump(sig os.Signal) bool { return isStatusDump(sig) }

// IgnoreHangup disables SIGHUP handling when the platform supports it.
func IgnoreHangup() { ignoreHangup() }

// NotifyContext returns a context canceled by a shutdown signal.
func NotifyContext(parent context.Context) (context.Context, func()) {
	return osSignal.NotifyContext(parent, ShutdownSignals()...)
}
