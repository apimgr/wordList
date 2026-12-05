//go:build !windows

package main

import (
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestClientLogRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.log")
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		file, err := openClientLogFile(path)
		if file != nil {
			_ = file.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("client log helper accepted a FIFO")
		}
	case <-time.After(100 * time.Millisecond):
		reader, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = unix.Close(reader)
		if err := <-result; err == nil {
			t.Fatal("client log helper accepted a FIFO")
		}
		t.Fatal("client log helper blocked while opening a FIFO")
	}
}
