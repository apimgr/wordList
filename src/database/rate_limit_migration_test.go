package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestMigrateRateLimitsAddsSlidingWindowCounter(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`CREATE TABLE rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 1, window_start INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenSQLite(databasePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close migrated database: %v", err)
		}
	}()
	var columns int
	if err := store.ReadDB().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM pragma_table_info('rate_limits') WHERE name='prev_count'`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 1 {
		t.Fatal("prev_count column was not added")
	}
}
