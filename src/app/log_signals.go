package app

import (
	"context"
	"log"
	"os"
	"os/signal"
	"runtime"
	"time"
)

func startLogSignalHandler(ctx context.Context, startedAt time.Time, accessLogs *accessLogSink, applicationLogs *LogOutput, reopenAudit func() error) func() {
	signals := logControlSignals()
	if len(signals) == 0 {
		return func() {}
	}
	controlContext, cancel := context.WithCancel(ctx)
	signalChannel := make(chan os.Signal, 1)
	signal.Notify(signalChannel, signals...)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-controlContext.Done():
				return
			case received := <-signalChannel:
				switch {
				case isReopenLogsSignal(received):
					log.Printf("Received SIGUSR1, reopening logs...")
					if accessLogs != nil {
						if err := accessLogs.Reopen(); err != nil {
							log.Printf("ERROR: access log reopen failed: %v", err)
						}
					}
					if applicationLogs != nil {
						if err := applicationLogs.Reopen(); err != nil {
							log.Printf("ERROR: application log reopen failed: %v", err)
						}
					}
					if reopenAudit != nil {
						if err := reopenAudit(); err != nil {
							log.Printf("ERROR: audit log reopen failed: %v", err)
						}
					}
				case isStatusDumpSignal(received):
					var memory runtime.MemStats
					runtime.ReadMemStats(&memory)
					log.Printf("Received SIGUSR2, dumping status...")
					log.Printf("status uptime=%s goroutines=%d heap_alloc_bytes=%d heap_sys_bytes=%d", time.Since(startedAt).Round(time.Second), runtime.NumGoroutine(), memory.HeapAlloc, memory.HeapSys)
				}
			}
		}
	}()
	return func() {
		cancel()
		signal.Stop(signalChannel)
		<-done
	}
}
