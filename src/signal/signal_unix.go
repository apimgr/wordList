//go:build !windows

package signal

import (
	"os"
	"os/signal"
	"runtime"
	"syscall"
)

func shutdownSignals() []os.Signal {
	signals := []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT}
	if runtime.GOOS == "linux" {
		signals = append(signals, syscall.Signal(37))
	}
	return signals
}

func logControlSignals() []os.Signal { return []os.Signal{syscall.SIGUSR1, syscall.SIGUSR2} }

func isReopenLogs(sig os.Signal) bool { return sig == syscall.SIGUSR1 }

func isStatusDump(sig os.Signal) bool { return sig == syscall.SIGUSR2 }

func ignoreHangup() { signal.Ignore(syscall.SIGHUP) }
