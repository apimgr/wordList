//go:build windows

package signal

import "os"

func shutdownSignals() []os.Signal { return []os.Signal{os.Interrupt} }

func logControlSignals() []os.Signal { return nil }

func isReopenLogs(os.Signal) bool { return false }

func isStatusDump(os.Signal) bool { return false }

func ignoreHangup() {}
