//go:build !windows

package app

import (
	"context"
	"net"
	"net/http"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestGracefulShutdownSignals(t *testing.T) {
	signals := gracefulShutdownSignals()
	want := []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT}
	if runtime.GOOS == "linux" {
		want = append(want, syscall.Signal(37))
	}
	if len(signals) != len(want) {
		t.Fatalf("graceful shutdown signals = %v, want %v", signals, want)
	}
	for i, signal := range signals {
		if signal != want[i] {
			t.Errorf("graceful shutdown signal %d = %v, want %v", i, signal, want[i])
		}
	}
}

func TestLogControlSignals(t *testing.T) {
	signals := logControlSignals()
	if len(signals) != 2 || signals[0] != syscall.SIGUSR1 || signals[1] != syscall.SIGUSR2 {
		t.Fatalf("log control signals = %v, want SIGUSR1 and SIGUSR2", signals)
	}
	if !isReopenLogsSignal(syscall.SIGUSR1) || !isStatusDumpSignal(syscall.SIGUSR2) {
		t.Fatal("Unix log control signals were not mapped to their actions")
	}
}

func TestRunWithShutdownHandlesSIGQUIT(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.NotFoundHandler()}
	ready := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, runErr := runWithShutdown(context.Background(), server, []net.Listener{listener}, ready, nil, nil)
		result <- runErr
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not signal readiness")
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGQUIT); err != nil {
		t.Fatalf("send SIGQUIT: %v", err)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("run returned error after SIGQUIT: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not shut down after SIGQUIT")
	}
}
