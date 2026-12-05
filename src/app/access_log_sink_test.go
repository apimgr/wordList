package app

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
)

func TestAccessLogSinkWritesFileAndConsole(t *testing.T) {
	directory := t.TempDir()
	var console bytes.Buffer
	sink, err := openAccessLogSink(directory, &config.ServerConfig{}, &console)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sink.Close(); err != nil {
			t.Errorf("close access log sink: %v", err)
		}
	})
	if _, err := sink.Write([]byte("GET /lookup 200\n")); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filepath.Join(directory, "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "GET /lookup 200\n" || console.String() != string(contents) {
		t.Fatalf("file=%q console=%q", contents, console.String())
	}
}

func TestAccessLogSinkRotatesAtSizeLimitAndReopens(t *testing.T) {
	directory := t.TempDir()
	var console bytes.Buffer
	cfg := &config.ServerConfig{}
	cfg.Server.Logs.Access.Filename = "access.log"
	cfg.Server.Logs.Access.Rotate = "1MB"
	cfg.Server.Logs.Access.Keep = "forever"
	sink, err := openAccessLogSink(directory, cfg, &console)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sink.Close(); err != nil {
			t.Errorf("close access log sink: %v", err)
		}
	})
	line := strings.Repeat("x", 1<<20)
	if _, err := sink.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(directory, "access.log")
	if info, err := os.Stat(active); err != nil || info.Size() != 0 {
		t.Fatalf("replacement active file size: info=%v error=%v", info, err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var archive string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "access.log.") {
			archive = filepath.Join(directory, entry.Name())
			break
		}
	}
	if archive == "" {
		t.Fatal("size-triggered archive was not created")
	}
	contents, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents) != len(line) {
		t.Fatalf("archive size = %d, want %d", len(contents), len(line))
	}
	if _, err := sink.Write([]byte("next\n")); err != nil {
		t.Fatal(err)
	}
	contents, err = os.ReadFile(active)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "next\n" {
		t.Fatalf("active log after rotation = %q", contents)
	}
}

func TestAccessLogSinkReopensAfterExternalRename(t *testing.T) {
	directory := t.TempDir()
	sink, err := openAccessLogSink(directory, &config.ServerConfig{}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sink.Close(); err != nil {
			t.Errorf("close access log sink: %v", err)
		}
	})
	active := filepath.Join(directory, "access.log")
	if _, err := sink.Write([]byte("before\n")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(active, active+".external"); err != nil {
		t.Fatal(err)
	}
	if err := sink.Reopen(); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write([]byte("after\n")); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(active)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "after\n" {
		t.Fatalf("reopened access log = %q", contents)
	}
}
