package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestLogOutputRoutesRecordsAndMirrorsConsole(t *testing.T) {
	directory := t.TempDir()
	var console bytes.Buffer
	output, err := NewLogOutput(directory, newLogOutputConfig(), &console)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = output.Close() })
	for _, record := range []struct{ level, message string }{
		{"INFO", "started"},
		{"WARN", "degraded"},
		{"ERROR", "failed"},
	} {
		if err := output.WriteRecord(record.level, record.message); err != nil {
			t.Fatalf("WriteRecord(%s): %v", record.level, err)
		}
	}
	serverLog := readLogOutput(t, directory, "server.log")
	errorLog := readLogOutput(t, directory, "error.log")
	if strings.Count(serverLog, "\n") != 3 || !strings.Contains(serverLog, "[INFO] started") || !strings.Contains(serverLog, "[WARN] degraded") || !strings.Contains(serverLog, "[ERROR] failed") {
		t.Fatalf("server log does not contain each record: %q", serverLog)
	}
	if strings.Count(errorLog, "\n") != 1 || !strings.Contains(errorLog, "[ERROR] failed") || strings.Contains(errorLog, "degraded") {
		t.Fatalf("error log contains unexpected records: %q", errorLog)
	}
	if strings.Count(console.String(), "\n") != 3 || !strings.Contains(console.String(), "[ERROR] failed") {
		t.Fatalf("console output does not mirror records: %q", console.String())
	}
}

func TestSlogTextRecordsUseConfiguredApplicationLogOutput(t *testing.T) {
	directory := t.TempDir()
	cfg := newLogOutputConfig()
	cfg.Server.Mode = "development"
	output, err := NewLogOutput(directory, cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = output.Close() })
	line := []byte("time=2026-12-01T12:00:00Z level=DEBUG msg=\"request\" method=GET path=/ status=200\n")
	if _, err := (slogOutputWriter{output: output}).Write(line); err != nil {
		t.Fatal(err)
	}
	serverLog := readLogOutput(t, directory, "server.log")
	if !strings.Contains(serverLog, "[DEBUG] request method=GET path=/ status=200") || strings.Contains(serverLog, "level=DEBUG") {
		t.Fatalf("slog record was not normalized into the configured format: %q", serverLog)
	}
}

func TestLogOutputJSONLineRedactsCredentialsAndControls(t *testing.T) {
	directory := t.TempDir()
	var console bytes.Buffer
	cfg := newLogOutputConfig()
	cfg.Server.Logs.Server.Format = "json"
	cfg.Server.Logs.Error.Format = "json"
	output, err := NewLogOutput(directory, cfg, &console)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = output.Close() })
	message := "password=secret token=abc authorization=Bearer hidden\nnext own_12345678901234567890\t\x1b[31m"
	if err := output.WriteRecord("ERROR", message); err != nil {
		t.Fatal(err)
	}
	for _, filename := range []string{"server.log", "error.log"} {
		line := strings.TrimSpace(readLogOutput(t, directory, filename))
		var record map[string]string
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("%s is not JSON: %v: %s", filename, err, line)
		}
		if record["level"] != "ERROR" {
			t.Errorf("%s level = %q", filename, record["level"])
		}
		for _, secret := range []string{"secret", "abc", "hidden", "own_12345678901234567890"} {
			if strings.Contains(line, secret) {
				t.Errorf("%s leaked credential %q: %s", filename, secret, line)
			}
		}
		if strings.ContainsAny(record["msg"], "\r\n\t\x1b") || !strings.Contains(record["msg"], "[REDACTED]") || strings.ContainsAny(line, "\x1b") {
			t.Errorf("%s message was not sanitized: %#v", filename, record["msg"])
		}
		for _, character := range record["msg"] {
			if character > 0x7e {
				t.Errorf("%s contains a non-ASCII character %q", filename, character)
				break
			}
		}
	}
}

func TestLogOutputHonorsLevelAndOptionalDebugFile(t *testing.T) {
	directory := t.TempDir()
	var console bytes.Buffer
	cfg := newLogOutputConfig()
	cfg.Server.Logs.Debug.Enabled = true
	output, err := NewLogOutput(directory, cfg, &console)
	if err != nil {
		t.Fatal(err)
	}
	if err := output.WriteRecord("DEBUG", "not enabled in production"); err != nil {
		t.Fatal(err)
	}
	if err := output.WriteRecord("INFO", "visible"); err != nil {
		t.Fatal(err)
	}
	if got := readLogOutput(t, directory, "debug.log"); got != "" {
		t.Fatalf("production debug log = %q", got)
	}
	if strings.Contains(console.String(), "not enabled") || !strings.Contains(console.String(), "visible") {
		t.Fatalf("production level filter failed: %q", console.String())
	}
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Mode = "debug"
	output, err = NewLogOutput(directory, cfg, &console)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = output.Close() })
	if err := output.WriteRecord("DEBUG", "debug record"); err != nil {
		t.Fatal(err)
	}
	if got := readLogOutput(t, directory, "debug.log"); !strings.Contains(got, "[DEBUG] debug record") {
		t.Fatalf("debug log did not receive debug record: %q", got)
	}
}

func TestLogOutputWriterParsesStandardErrorPrefix(t *testing.T) {
	directory := t.TempDir()
	var console bytes.Buffer
	output, err := NewLogOutput(directory, newLogOutputConfig(), &console)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = output.Close() })
	input := []byte("2026/11/29 05:37:58 ERROR: server failed password=hidden\n")
	written, err := output.Write(input)
	if err != nil || written != len(input) {
		t.Fatalf("Write() = %d, %v", written, err)
	}
	if line := readLogOutput(t, directory, "error.log"); !strings.Contains(line, "[ERROR] server failed") || strings.Contains(line, "hidden") {
		t.Fatalf("standard error record was not routed and redacted: %q", line)
	}
}

func TestLogOutputReopenUsesReplacementFile(t *testing.T) {
	directory := t.TempDir()
	output, err := NewLogOutput(directory, newLogOutputConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = output.Close() })
	if err := output.WriteRecord("INFO", "before reopen"); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(directory, "server.log")
	rotated := filepath.Join(directory, "server.log.external")
	if err := os.Rename(active, rotated); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active, []byte("external replacement\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := output.Reopen(); err != nil {
		t.Fatal(err)
	}
	if err := output.WriteRecord("INFO", "after reopen"); err != nil {
		t.Fatal(err)
	}
	if got := readLogOutput(t, directory, "server.log"); !strings.Contains(got, "external replacement") || !strings.Contains(got, "after reopen") {
		t.Fatalf("reopened log did not use replacement: %q", got)
	}
	if got := readLogOutput(t, directory, "server.log.external"); !strings.Contains(got, "before reopen") {
		t.Fatalf("old log descriptor was not closed cleanly: %q", got)
	}
}

func TestLogOutputRotatesBySizeAndSchedule(t *testing.T) {
	directory := t.TempDir()
	var console bytes.Buffer
	cfg := newLogOutputConfig()
	cfg.Server.Logs.Server.Rotate = "1MB"
	cfg.Server.Logs.Server.Keep = "forever"
	output, err := NewLogOutput(directory, cfg, &console)
	if err != nil {
		t.Fatal(err)
	}
	largeMessage := strings.Repeat("x", 1<<20)
	if err := output.WriteRecord("INFO", largeMessage); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(directory, "server.log")
	if info, err := os.Stat(active); err != nil || info.Size() != 0 {
		t.Fatalf("size rotation did not recreate active log: info=%v err=%v", info, err)
	}
	archives, err := filepath.Glob(filepath.Join(directory, "server.log.*"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("size rotation archives = %v, err=%v", archives, err)
	}
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}

	cfg.Server.Logs.Server.Rotate = "daily"
	output, err = NewLogOutput(directory, cfg, &console)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = output.Close() })
	now := time.Now().UTC().Add(36 * time.Hour)
	old := now.Add(-72 * time.Hour)
	if err := os.Chtimes(active, old, old); err != nil {
		t.Fatal(err)
	}
	if err := output.Rotate(cfg, now); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(active); err != nil || info.Size() != 0 {
		t.Fatalf("scheduled rotation did not recreate active log: info=%v err=%v", info, err)
	}
	archives, err = filepath.Glob(filepath.Join(directory, "server.log.*"))
	if err != nil || len(archives) != 2 {
		t.Fatalf("scheduled rotation archives = %v, err=%v", archives, err)
	}
}

func TestLogOutputRejectsUnsafeFilenameAndClosedWrites(t *testing.T) {
	directory := t.TempDir()
	cfg := newLogOutputConfig()
	cfg.Server.Logs.Server.Filename = "../outside.log"
	if _, err := NewLogOutput(directory, cfg, nil); err == nil {
		t.Fatal("NewLogOutput accepted a path traversal filename")
	}
	cfg = newLogOutputConfig()
	output, err := NewLogOutput(directory, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}
	if err := output.WriteRecord("INFO", "after close"); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("WriteRecord after Close() = %v, want os.ErrClosed", err)
	}
}

func TestLogOutputRejectsSymlinkLogFile(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target.log")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "server.log")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := NewLogOutput(directory, newLogOutputConfig(), nil); err == nil {
		t.Fatal("NewLogOutput accepted a symlink log file")
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "untouched" {
		t.Fatalf("symlink target changed: %q, error=%v", got, err)
	}
}

func TestLogOutputSerializesWritesReopensAndRotation(t *testing.T) {
	directory := t.TempDir()
	cfg := newLogOutputConfig()
	output, err := NewLogOutput(directory, cfg, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = output.Close() })
	var wait sync.WaitGroup
	errorChannel := make(chan error, 8)
	for worker := 0; worker < 4; worker++ {
		wait.Add(1)
		go func(worker int) {
			defer wait.Done()
			for record := 0; record < 25; record++ {
				if err := output.WriteRecord("INFO", "parallel record"); err != nil {
					errorChannel <- err
					return
				}
			}
		}(worker)
	}
	for worker := 0; worker < 2; worker++ {
		wait.Add(1)
		go func(worker int) {
			defer wait.Done()
			for operation := 0; operation < 10; operation++ {
				if worker == 0 {
					if err := output.Reopen(); err != nil {
						errorChannel <- err
						return
					}
				} else if err := output.Rotate(cfg, time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)); err != nil {
					errorChannel <- err
					return
				}
			}
		}(worker)
	}
	wait.Wait()
	close(errorChannel)
	for err := range errorChannel {
		t.Errorf("concurrent log operation failed: %v", err)
	}
	if got := strings.Count(readLogOutput(t, directory, "server.log"), "\n"); got != 100 {
		t.Fatalf("concurrent writes produced %d records, want 100", got)
	}
}

func newLogOutputConfig() *config.ServerConfig {
	cfg := &config.ServerConfig{}
	cfg.Server.Mode = "production"
	cfg.Server.Logs = config.LogsConfig{
		Level:    "",
		Defaults: config.LogDefaultsConfig{Rotate: "never", Keep: "forever"},
		Server:   config.LogFileConfig{Filename: "server.log", Format: "text", Rotate: "never", Keep: "forever"},
		Error:    config.LogFileConfig{Filename: "error.log", Format: "text", Rotate: "never", Keep: "forever"},
		Debug: config.DebugLogConfig{
			LogFileConfig: config.LogFileConfig{Filename: "debug.log", Format: "text", Rotate: "never", Keep: "forever"},
		},
	}
	return cfg
}

func readLogOutput(t *testing.T, directory, filename string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(directory, filename))
	if err != nil {
		t.Fatalf("read %s: %v", filename, err)
	}
	return string(data)
}
