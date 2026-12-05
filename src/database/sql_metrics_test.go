package database

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/mode"
)

func TestLogDBQueryUsesStructuredSlogFields(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	logDBQuery("SELECT id FROM owners WHERE id = ?", 12*time.Millisecond, errors.New("auth_token=private-secret"))
	record := output.String()
	for _, expected := range []string{"db query failed", "query=\"SELECT id FROM owners WHERE id = ?\"", "duration_ms=12", "error_type=*errors.errorString"} {
		if !strings.Contains(record, expected) {
			t.Errorf("database debug record %q does not contain %q", record, expected)
		}
	}
	if strings.Contains(record, "private-secret") || strings.Contains(record, "args=") {
		t.Fatalf("database debug record exposed sensitive values: %q", record)
	}
}

func TestPreparedDatabaseQueryUsesDebugSlog(t *testing.T) {
	if err := mode.InitializeWithConfig("production", "", true, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mode.InitializeWithConfig("production", "", false, true); err != nil {
			t.Errorf("restore production debug mode: %v", err)
		}
	})
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "logs.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	statement, err := store.readDB.PrepareContext(context.Background(), "SELECT 1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = statement.Close() }()
	rows, err := statement.QueryContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rows.Next() {
		t.Fatal("prepared query returned no row")
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `query="SELECT 1"`) || !strings.Contains(output.String(), "duration_ms=") || !strings.Contains(output.String(), "rows=1") {
		t.Fatalf("prepared query was not logged through slog: %q", output.String())
	}
}

func TestReadDBForLogsDebugCacheDecision(t *testing.T) {
	if err := mode.InitializeWithConfig("production", "", true, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mode.InitializeWithConfig("production", "", false, true); err != nil {
			t.Errorf("restore production debug mode: %v", err)
		}
	})
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	store := &Store{cache: &SQLiteCache{}, remote: true}
	store.readDBFor(context.Background(), "SELECT id FROM owners")
	record := output.String()
	for _, expected := range []string{"cache", "operation=read", "key=owners", "hit=false", "duration_us="} {
		if !strings.Contains(record, expected) {
			t.Errorf("cache debug record %q does not contain %q", record, expected)
		}
	}
}
