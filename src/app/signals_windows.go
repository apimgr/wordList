//go:build windows

package app

import "os"

import signalhandler "github.com/apimgr/wordList/src/signal"

func gracefulShutdownSignals() []os.Signal {
	return signalhandler.ShutdownSignals()
}

func logControlSignals() []os.Signal { return signalhandler.LogControlSignals() }

func isReopenLogsSignal(sig os.Signal) bool { return signalhandler.IsReopenLogs(sig) }

func isStatusDumpSignal(sig os.Signal) bool { return signalhandler.IsStatusDump(sig) }

func ignoreHangup() { signalhandler.IgnoreHangup() }
