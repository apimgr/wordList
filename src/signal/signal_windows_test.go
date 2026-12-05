//go:build windows

package signal

import (
	"os"
	"testing"
)

func TestWindowsSignalContract(t *testing.T) {
	signals := ShutdownSignals()
	if len(signals) != 1 || signals[0] != os.Interrupt {
		t.Fatalf("shutdown signals = %v, want os.Interrupt", signals)
	}
	if len(LogControlSignals()) != 0 || IsReopenLogs(os.Interrupt) || IsStatusDump(os.Interrupt) {
		t.Fatal("Windows must not register Unix log control signals")
	}
}
