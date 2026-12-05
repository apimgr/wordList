package audit

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditSanitizationProducesPrintableASCII(t *testing.T) {
	value := sanitizeString("café\nline")
	if value != "caf  line" {
		t.Fatalf("sanitized value = %q, want %q", value, "caf  line")
	}
	for _, character := range value {
		if character < 0x20 || character > 0x7e {
			t.Fatalf("sanitized audit value contains non-ASCII/control rune %U", character)
		}
	}
}

func TestVerifyActiveLogCountsAndDetectsBrokenChain(t *testing.T) {
	directory := t.TempDir()
	logger, err := Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"compliance.first", "compliance.second"} {
		if _, err := logger.Append(Event{Event: name, Category: "security", Severity: "info", Actor: Actor{Type: "operator"}, Result: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	count, issues, err := VerifyActiveLog(directory)
	if err != nil || count != 2 || len(issues) != 0 {
		t.Fatalf("VerifyActiveLog() = %d, %#v, %v; want two intact entries", count, issues, err)
	}
	path := filepath.Join(directory, "audit.log")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	contents = []byte(strings.Replace(string(contents), "compliance.first", "compliance.edited", 1))
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	count, issues, err = VerifyActiveLog(directory)
	if err != nil || count != 2 || len(issues) == 0 || issues[0].Line != 2 {
		t.Fatalf("broken VerifyActiveLog() = %d, %#v, %v; want break at line 2", count, issues, err)
	}
}

func TestConfiguredFilenameUsesMatchingAnchor(t *testing.T) {
	directory := t.TempDir()
	logger, err := Open(directory, WithFilename("events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(Event{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Rotate(""); err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(Event{Event: "server.restarted", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, "events.anchor")); err != nil {
		t.Fatalf("configured anchor is missing: %v", err)
	}
	count, issues, err := VerifyActiveLog(directory, "events.jsonl")
	if err != nil || count != 1 || len(issues) != 0 {
		t.Fatalf("VerifyActiveLog() = %d, %#v, %v", count, issues, err)
	}
}

func TestAppendCreatesChainAndRedactsSensitiveValues(t *testing.T) {
	dir := t.TempDir()
	logger, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := logger.Close(); err != nil {
			t.Errorf("close logger: %v", err)
		}
	}()
	info, err := os.Stat(filepath.Join(dir, "audit.log"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("audit.log mode = %v, err = %v", info, err)
	}

	first, err := logger.Append(Event{
		Event: "token.created", Category: "authentication", Severity: "info",
		Actor: Actor{Type: "owner", ID: "owner-123", IP: "192.0.2.1"}, Result: "success", Source: "api",
		Details: map[string]any{"token": "own_1234567890abcdefghijklmnop", "note": "contact alice@example.org"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.ID) != 26 || strings.Trim(first.ID, "0123456789ABCDEFGHJKMNPQRSTVWXYZ") != "" {
		t.Fatalf("audit ID is not a ULID: %q", first.ID)
	}
	if first.Prev != zeroHash {
		t.Fatalf("first prev = %q", first.Prev)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000Z", first.Time); err != nil {
		t.Fatalf("timestamp is not UTC with milliseconds: %q: %v", first.Time, err)
	}
	second, err := logger.Append(Event{
		Event: "server.stopped", Category: "server", Severity: "info",
		Actor: Actor{Type: "system", ID: "must-not-appear"}, Result: "success",
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Actor.ID != "" {
		t.Fatalf("system actor ID = %q", second.Actor.ID)
	}

	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit line count = %d", len(lines))
	}
	var persistedFirst Entry
	if err := json.Unmarshal([]byte(lines[0]), &persistedFirst); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(lines[0]))
	if second.Prev != hex.EncodeToString(digest[:]) {
		t.Fatalf("second prev = %q, want hash of first line", second.Prev)
	}
	if strings.Contains(string(data), "own_1234567890abcdefghijklmnop") || strings.Contains(string(data), "alice@example.org") {
		t.Fatal("audit log persisted a credential or email address")
	}
}

func TestMirrorFailureDoesNotUndoAuthoritativeAppend(t *testing.T) {
	called := false
	var reported error
	logger, err := Open(t.TempDir(), WithMirror(func(Entry) error {
		called = true
		return os.ErrPermission
	}, func(err error) { reported = err }))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := logger.Append(Event{
		Event: "config.updated", Category: "configuration", Severity: "info",
		Actor: Actor{Type: "operator"}, Result: "success",
	})
	if err != nil || entry.ID == "" || !called || reported == nil {
		t.Fatalf("Append() entry=%+v err=%v mirror=%t report=%v", entry, err, called, reported)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRecentEntriesReturnsBoundedSanitizedLogSnapshot(t *testing.T) {
	logger, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})
	for index := 0; index < 3; index++ {
		if _, err := logger.Append(Event{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success", Details: map[string]any{"note": "token=adm_1234567890abcdefghijklmnop person@example.org"}}); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := logger.RecentEntries(context.Background(), 2, time.Hour)
	if err != nil || len(entries) != 2 {
		t.Fatalf("RecentEntries() returned %d entries, %v", len(entries), err)
	}
	if strings.Contains(entries[0].Details["note"].(string), "adm_1234567890") || strings.Contains(entries[0].Details["note"].(string), "person@example.org") {
		t.Fatal("recent audit entries exposed a token or email")
	}
}

func TestOpenReportsTamperedChainAndContinuesAppending(t *testing.T) {
	dir := t.TempDir()
	logger, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.started", "server.stopped"} {
		if _, err := logger.Append(Event{Event: name, Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.log")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.Replace(string(data), "server.started", "server.changed", 1))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	logger, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := logger.Close(); err != nil {
			t.Errorf("close logger after tamper test: %v", err)
		}
	}()
	if len(logger.IntegrityIssues()) == 0 {
		t.Fatal("tampered chain produced no integrity issue")
	}
	if _, err := logger.Append(Event{Event: "server.recovered", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatalf("append after integrity issue: %v", err)
	}
}

func TestRotatePreservesHashAnchorAndContinuesChain(t *testing.T) {
	dir := t.TempDir()
	logger, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	first, err := logger.Append(Event{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	lineFile, err := os.Open(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(lineFile).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if err := lineFile.Close(); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(strings.TrimSuffix(line, "\n")))
	want := hex.EncodeToString(digest[:])
	if err := logger.Rotate(""); err != nil {
		t.Fatal(err)
	}
	anchor, err := os.ReadFile(filepath.Join(dir, "audit.anchor"))
	if err != nil || string(anchor) != want {
		t.Fatalf("audit anchor = %q, err = %v", anchor, err)
	}
	second, err := logger.Append(Event{Event: "server.stopped", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	if second.Prev != want || first.ID == second.ID {
		t.Fatalf("post-rotation chain first=%q second=%q", first.ID, second.Prev)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	logger, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := logger.Close(); err != nil {
			t.Errorf("close reopened logger: %v", err)
		}
	}()
	if issues := logger.IntegrityIssues(); len(issues) != 0 {
		t.Fatalf("valid post-rotation chain issues = %+v", issues)
	}
}

func TestReopenContinuesChainAfterExternalRename(t *testing.T) {
	dir := t.TempDir()
	logger, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	first, err := logger.Append(Event{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(dir, "audit.log")
	rotated := filepath.Join(dir, "audit.log.external")
	if err := os.Rename(active, rotated); err != nil {
		t.Fatal(err)
	}
	if err := logger.Reopen(); err != nil {
		t.Fatal(err)
	}
	second, err := logger.Append(Event{Event: "server.restarted", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"})
	if err != nil {
		t.Fatal(err)
	}
	rotatedData, err := os.ReadFile(rotated)
	if err != nil {
		t.Fatal(err)
	}
	firstLine := strings.TrimSuffix(string(rotatedData), "\n")
	digest := sha256.Sum256([]byte(firstLine))
	wantPrevious := hex.EncodeToString(digest[:])
	if second.Prev != wantPrevious || first.ID == second.ID {
		t.Fatalf("reopened chain first=%q second.prev=%q want=%q", first.ID, second.Prev, wantPrevious)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMissingAnchorIsReportedForNonzeroFirstPreviousHash(t *testing.T) {
	dir := t.TempDir()
	logger, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(Event{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Rotate(filepath.Join(dir, "audit.log.2026-01-01")); err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(Event{Event: "server.stopped", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "audit.anchor")); err != nil {
		t.Fatal(err)
	}
	logger, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := logger.Close(); err != nil {
			t.Errorf("close logger after missing-anchor test: %v", err)
		}
	}()
	issues := logger.IntegrityIssues()
	if len(issues) == 0 || issues[0].Reason != "anchor_missing" {
		t.Fatalf("missing-anchor issues = %+v", issues)
	}
}

func TestRotateScheduledArchivesCompressesAndAppliesRetention(t *testing.T) {
	dir := t.TempDir()
	logger, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	if _, err := logger.Append(Event{Event: "server.started", Category: "server", Severity: "info", Actor: Actor{Type: "system"}, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(48 * time.Hour)
	if err := logger.RotateScheduled("30d", true, now); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "audit.log."+now.Format("2006-01-02")+".gz")
	if info, err := os.Stat(archive); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("compressed archive stat = %v, err = %v", info, err)
	}
	oldArchive := filepath.Join(dir, "audit.log."+now.AddDate(0, -2, 0).Format("2006-01-02"))
	if err := os.WriteFile(oldArchive, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := logger.RotateScheduled("30d", false, now.AddDate(0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldArchive); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired archive remains, stat error = %v", err)
	}
}

func TestRotateScheduledHonorsNeverAndCountRetention(t *testing.T) {
	dir := t.TempDir()
	logger, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	for _, date := range []string{"2026-01-01", "2026-01-02", "2026-01-03"} {
		path := filepath.Join(dir, "audit.log."+date)
		if err := os.WriteFile(path, []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.RotateScheduledWithPolicy("never", "2", false, time.Date(2026, 1, 4, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.log.2026-01-01")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest archive remains, stat error = %v", err)
	}
	for _, date := range []string{"2026-01-02", "2026-01-03"} {
		if _, err := os.Stat(filepath.Join(dir, "audit.log."+date)); err != nil {
			t.Fatalf("retained archive %s is missing: %v", date, err)
		}
	}
}

func TestAppendRotatesAuditLogAtConfiguredSize(t *testing.T) {
	dir := t.TempDir()
	logger, err := Open(dir, WithRotation("1MB", "forever", false))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close() }()
	for index := 0; index < 300; index++ {
		if _, err := logger.Append(Event{
			Event: "server.progress", Category: "server", Severity: "info",
			Actor: Actor{Type: "system"}, Result: "success",
			Details: map[string]any{"payload": strings.Repeat("x", 4096)},
		}); err != nil {
			t.Fatalf("append %d: %v", index, err)
		}
	}
	archives, err := filepath.Glob(filepath.Join(dir, "audit.log.*"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("size rotation archives = %v, err = %v", archives, err)
	}
	if issues := logger.IntegrityIssues(); len(issues) != 0 {
		t.Fatalf("size rotation broke the audit chain: %+v", issues)
	}
}
