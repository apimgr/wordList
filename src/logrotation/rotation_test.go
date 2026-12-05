package logrotation

import (
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParsePolicy(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantPeriod period
		wantSize   int64
		wantNever  bool
		wantError  bool
	}{
		{name: "never", input: "never", wantNever: true},
		{name: "daily", input: "daily", wantPeriod: periodDaily},
		{name: "weekly size", input: "weekly,50MB", wantPeriod: periodWeekly, wantSize: 50 << 20},
		{name: "size weekly", input: "1GB,weekly", wantPeriod: periodWeekly, wantSize: 1 << 30},
		{name: "yearly", input: "yearly", wantPeriod: periodYearly},
		{name: "invalid unit", input: "50M", wantError: true},
		{name: "zero size", input: "0MB", wantError: true},
		{name: "overflow size", input: "999999999999GB", wantError: true},
		{name: "multiple time triggers", input: "daily,weekly", wantError: true},
		{name: "multiple size triggers", input: "10MB,20MB", wantError: true},
		{name: "never combination", input: "never,10MB", wantError: true},
		{name: "empty component", input: "daily,", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParsePolicy(test.input)
			if (err != nil) != test.wantError {
				t.Fatalf("ParsePolicy(%q) error = %v, wantError %v", test.input, err, test.wantError)
			}
			if err != nil {
				return
			}
			if got.period != test.wantPeriod || got.size != test.wantSize || got.never != test.wantNever {
				t.Fatalf("ParsePolicy(%q) = %#v", test.input, got)
			}
		})
	}
}

func TestParseRetention(t *testing.T) {
	tests := []struct {
		input     string
		count     int
		age       time.Duration
		months    int
		forever   bool
		wantError bool
	}{
		{input: "none"},
		{input: "0", count: 0},
		{input: "3", count: 3},
		{input: "7d", age: 7 * 24 * time.Hour},
		{input: "2w", age: 14 * 24 * time.Hour},
		{input: "12m", months: 12},
		{input: "forever", forever: true},
		{input: "0d", wantError: true},
		{input: "2y", wantError: true},
		{input: "", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			got, err := ParseRetention(test.input)
			if (err != nil) != test.wantError {
				t.Fatalf("ParseRetention(%q) error = %v", test.input, err)
			}
			if err != nil {
				return
			}
			if got.count != test.count || got.age != test.age || got.months != test.months || got.forever != test.forever {
				t.Fatalf("ParseRetention(%q) = %#v", test.input, got)
			}
		})
	}
}

func TestPolicyTimeBucketsUseUTC(t *testing.T) {
	tests := []struct {
		name   string
		period period
		last   time.Time
		now    time.Time
		want   bool
	}{
		{name: "same UTC day", period: periodDaily, last: utcTime("2026-04-05T23:59:59Z"), now: utcTime("2026-04-05T00:00:01Z")},
		{name: "next UTC day", period: periodDaily, last: utcTime("2026-04-05T23:59:59Z"), now: utcTime("2026-04-06T00:00:00Z"), want: true},
		{name: "weekly boundary Monday", period: periodWeekly, last: utcTime("2026-04-05T23:59:59Z"), now: utcTime("2026-04-06T00:00:00Z"), want: true},
		{name: "same week", period: periodWeekly, last: utcTime("2026-04-06T00:00:00Z"), now: utcTime("2026-04-12T23:59:59Z")},
		{name: "monthly boundary", period: periodMonthly, last: utcTime("2026-04-30T23:59:59Z"), now: utcTime("2026-05-01T00:00:00Z"), want: true},
		{name: "yearly boundary", period: periodYearly, last: utcTime("2026-12-31T23:59:59Z"), now: utcTime("2027-01-01T00:00:00Z"), want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy := Policy{period: test.period}
			_, got := policy.due(test.now, test.last, 0)
			if got != test.want {
				t.Fatalf("due() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestFirstRotationOnPeriodBoundaryWithoutState(t *testing.T) {
	directory := t.TempDir()
	active := filepath.Join(directory, "server.log")
	writeLog(t, active, "before boundary")
	firstMonday := utcTime("2026-04-06T00:00:00Z")
	setModTime(t, active, firstMonday.Add(time.Hour))
	result, err := Rotate(Config{Directory: directory, Filename: "server.log", Rotate: "weekly", Keep: "forever"}, firstMonday)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Rotated {
		t.Fatal("weekly log did not rotate at the first boundary without state")
	}
}

func TestFirstDailyRotationDoesNotRotateAwayFreshLogAtMidday(t *testing.T) {
	directory := t.TempDir()
	active := filepath.Join(directory, "server.log")
	writeLog(t, active, "current event")
	now := utcTime("2026-04-06T12:00:00Z")
	setModTime(t, active, now)
	result, err := Rotate(Config{Directory: directory, Filename: "server.log", Rotate: "daily", Keep: "none"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if result.Rotated {
		t.Fatalf("fresh daily log unexpectedly rotated: %#v", result)
	}
	if got := readFile(t, active); got != "current event" {
		t.Fatalf("active log = %q, want current event", got)
	}
}

func TestRotateByTimeAndApplyCountRetention(t *testing.T) {
	directory := t.TempDir()
	config := Config{Directory: directory, Filename: "server.log", Rotate: "daily", Keep: "2"}
	first := utcTime("2026-04-05T12:00:00Z")
	writeLog(t, filepath.Join(directory, config.Filename), "first")
	setModTime(t, filepath.Join(directory, config.Filename), first.Add(-24*time.Hour))
	result, err := Rotate(config, first)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Rotated || filepath.Base(result.Archive) != "server.log.2026-04-05" {
		t.Fatalf("first rotation result = %#v", result)
	}
	if got := readFile(t, filepath.Join(directory, config.Filename)); got != "" {
		t.Fatalf("replacement log = %q, want empty", got)
	}
	if got := readFile(t, result.Archive); got != "first" {
		t.Fatalf("first archive = %q", got)
	}
	writeLog(t, filepath.Join(directory, config.Filename), "second")
	second := first.Add(24 * time.Hour)
	result, err = Rotate(config, second)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Rotated || filepath.Base(result.Archive) != "server.log.2026-04-06" {
		t.Fatalf("second rotation result = %#v", result)
	}
	writeLog(t, filepath.Join(directory, config.Filename), "third")
	third := second.Add(24 * time.Hour)
	result, err = Rotate(config, third)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Rotated || len(result.Deleted) != 1 || filepath.Base(result.Deleted[0]) != "server.log.2026-04-05" {
		t.Fatalf("count retention result = %#v", result)
	}
}

func TestRotateBySizeWithUTCDateCollisionAndGzip(t *testing.T) {
	directory := t.TempDir()
	active := filepath.Join(directory, "access.log")
	writeLog(t, active, strings.Repeat("x", 1<<20))
	now := utcTime("2026-04-05T00:05:00-07:00")
	config := Config{Directory: directory, Filename: "access.log", Rotate: "1MB", Keep: "forever", Compress: true}
	result, err := Rotate(config, now)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Rotated || filepath.Base(result.Archive) != "access.log.2026-04-05.gz" {
		t.Fatalf("size rotation result = %#v", result)
	}
	compressed, err := os.Open(result.Archive)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		_ = compressed.Close()
		t.Fatal(err)
	}
	contents, readErr := io.ReadAll(reader)
	closeReaderErr := reader.Close()
	closeFileErr := compressed.Close()
	if err := errors.Join(readErr, closeReaderErr, closeFileErr); err != nil {
		t.Fatal(err)
	}
	if len(contents) != 1<<20 {
		t.Fatalf("decompressed archive length = %d", len(contents))
	}
	if info, err := os.Stat(active); err != nil || info.Size() != 0 {
		t.Fatalf("replacement active log: stat=%v error=%v", info, err)
	}

	writeLog(t, active, strings.Repeat("y", 1<<20))
	result, err = Rotate(config, now)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(result.Archive) != "access.log.2026-04-05.1.gz" {
		t.Fatalf("collision archive = %q", result.Archive)
	}
}

func TestRotateNeverStillAppliesRetention(t *testing.T) {
	directory := t.TempDir()
	writeLog(t, filepath.Join(directory, "debug.log"), "active")
	old := filepath.Join(directory, "debug.log.2026-01-01")
	writeLog(t, old, "old")
	result, err := Rotate(Config{Directory: directory, Filename: "debug.log", Rotate: "never", Keep: "none"}, utcTime("2026-04-05T00:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Rotated || len(result.Deleted) != 1 || result.Deleted[0] != old {
		t.Fatalf("never/retention result = %#v", result)
	}
	if got := readFile(t, filepath.Join(directory, "debug.log")); got != "active" {
		t.Fatalf("active log = %q", got)
	}
}

func TestRotateRejectsUnsafePathsAndSymlinks(t *testing.T) {
	directory := t.TempDir()
	for _, filename := range []string{"", "..", "../server.log", "nested/server.log", "server.log\n"} {
		if _, err := Rotate(Config{Directory: directory, Filename: filename, Rotate: "never", Keep: "none"}, time.Now()); err == nil {
			t.Errorf("Rotate accepted filename %q", filename)
		}
	}
	active := filepath.Join(directory, "server.log")
	if err := os.Symlink(filepath.Join(directory, "target"), active); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := Rotate(Config{Directory: directory, Filename: "server.log", Rotate: "daily", Keep: "none"}, time.Now()); err == nil {
		t.Fatal("Rotate accepted a symlink active log")
	}
}

func TestRotatePersistsLastRotationState(t *testing.T) {
	directory := t.TempDir()
	active := filepath.Join(directory, "server.log")
	writeLog(t, active, "old")
	first := utcTime("2026-04-05T12:00:00Z")
	setModTime(t, active, first.Add(-48*time.Hour))
	config := Config{Directory: directory, Filename: "server.log", Rotate: "daily", Keep: "forever"}
	if result, err := Rotate(config, first); err != nil || !result.Rotated {
		t.Fatalf("first Rotate() = %#v, %v", result, err)
	}
	writeLog(t, active, "new")
	result, err := Rotate(config, first.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if result.Rotated {
		t.Fatal("log rotated twice within the same UTC day")
	}
}

func TestCompressExistingArchives(t *testing.T) {
	directory := t.TempDir()
	archivePath := filepath.Join(directory, "server.log.2026-04-01")
	writeLog(t, archivePath, "rotated contents")
	_, err := Rotate(Config{Directory: directory, Filename: "server.log", Rotate: "never", Keep: "forever", Compress: true}, utcTime("2026-04-05T00:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(archivePath); !os.IsNotExist(err) {
		t.Fatalf("uncompressed archive remains, stat error = %v", err)
	}
	compressed, err := os.Open(archivePath + ".gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		_ = compressed.Close()
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(reader)
	closeReaderErr := reader.Close()
	closeFileErr := compressed.Close()
	if err := errors.Join(readErr, closeReaderErr, closeFileErr); err != nil {
		t.Fatal(err)
	}
	if string(data) != "rotated contents" {
		t.Fatalf("decompressed contents = %q", data)
	}
}

func TestRetentionByAge(t *testing.T) {
	directory := t.TempDir()
	oldest := filepath.Join(directory, "app.log.2026-03-01")
	newer := filepath.Join(directory, "app.log.2026-04-01")
	writeLog(t, oldest, "old")
	writeLog(t, newer, "new")
	_, err := Rotate(Config{Directory: directory, Filename: "app.log", Rotate: "never", Keep: "7d"}, utcTime("2026-04-05T12:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldest); !os.IsNotExist(err) {
		t.Fatalf("old archive should be deleted, stat error = %v", err)
	}
	if _, err := os.Stat(newer); err != nil {
		t.Fatalf("recent archive was deleted: %v", err)
	}
}

func TestRetentionByMonthUsesCalendarCutoff(t *testing.T) {
	directory := t.TempDir()
	old := filepath.Join(directory, "app.log.2026-02-27")
	boundary := filepath.Join(directory, "app.log.2026-02-28")
	newer := filepath.Join(directory, "app.log.2026-03-01")
	for _, path := range []string{old, boundary, newer} {
		writeLog(t, path, "archive")
	}
	_, err := Rotate(Config{Directory: directory, Filename: "app.log", Rotate: "never", Keep: "1m"}, utcTime("2026-03-31T12:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{old, boundary} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("archive %s should be expired, stat error = %v", filepath.Base(path), err)
		}
	}
	if _, err := os.Stat(newer); err != nil {
		t.Fatalf("recent archive was deleted: %v", err)
	}
}

func utcTime(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return parsed
}

func writeLog(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func setModTime(t *testing.T, path string, at time.Time) {
	t.Helper()
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}
