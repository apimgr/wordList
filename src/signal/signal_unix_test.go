//go:build !windows

package signal

import (
	"runtime"
	"syscall"
	"testing"
)

func TestUnixSignalContract(t *testing.T) {
	wantShutdown := []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT}
	if runtime.GOOS == "linux" {
		wantShutdown = append(wantShutdown, syscall.Signal(37))
	}
	gotShutdown := ShutdownSignals()
	if len(gotShutdown) != len(wantShutdown) {
		t.Fatalf("shutdown signals = %v, want %v", gotShutdown, wantShutdown)
	}
	for index, got := range gotShutdown {
		if got != wantShutdown[index] {
			t.Errorf("shutdown signal %d = %v, want %v", index, got, wantShutdown[index])
		}
	}
	gotControls := LogControlSignals()
	if len(gotControls) != 2 || gotControls[0] != syscall.SIGUSR1 || gotControls[1] != syscall.SIGUSR2 {
		t.Fatalf("log control signals = %v, want SIGUSR1 and SIGUSR2", gotControls)
	}
	if !IsReopenLogs(syscall.SIGUSR1) || !IsStatusDump(syscall.SIGUSR2) {
		t.Fatal("Unix log control signals were not mapped to their actions")
	}
}
