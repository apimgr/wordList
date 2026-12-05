package server

import (
	"sync"
	"time"
)

var remoteLogSink = struct {
	sync.RWMutex
	write func(string, string, time.Time, string)
}{}

var remoteLokiStatus = struct {
	sync.RWMutex
	read func() any
}{}

// SetRemoteLogSink installs the asynchronous process-owned remote log dispatcher.
func SetRemoteLogSink(write func(string, string, time.Time, string)) {
	remoteLogSink.Lock()
	remoteLogSink.write = write
	remoteLogSink.Unlock()
}

// ForwardRemoteLog hands a sanitized local record to the asynchronous dispatcher.
func ForwardRemoteLog(category, level string, timestamp time.Time, message string) {
	remoteLogSink.RLock()
	write := remoteLogSink.write
	remoteLogSink.RUnlock()
	if write != nil {
		write(category, level, timestamp, message)
	}
}

// SetRemoteLokiStatus installs a read-only snapshot of the process-owned Loki worker.
func SetRemoteLokiStatus(read func() any) {
	remoteLokiStatus.Lock()
	remoteLokiStatus.read = read
	remoteLokiStatus.Unlock()
}

func currentRemoteLokiStatus() any {
	remoteLokiStatus.RLock()
	read := remoteLokiStatus.read
	remoteLokiStatus.RUnlock()
	if read == nil {
		return map[string]any{"enabled": false, "state": "disabled", "queue_depth": 0, "last_success_at": nil, "last_failure_code": nil}
	}
	return read()
}
