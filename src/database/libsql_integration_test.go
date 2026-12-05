package database

import (
	"context"
	"database/sql"
	"net"
	"net/url"
	"os"
	"testing"
	"time"
)

func TestLibSQLRemoteIntegration(t *testing.T) {
	endpoint := os.Getenv("WORDLIST_TEST_LIBSQL_URL")
	if endpoint == "" {
		t.Skip("WORDLIST_TEST_LIBSQL_URL is not set")
	}
	parsedEndpoint, err := url.Parse(endpoint)
	if err != nil || parsedEndpoint.Scheme != "https" || parsedEndpoint.Port() != "8443" || net.ParseIP(parsedEndpoint.Hostname()) == nil || !net.ParseIP(parsedEndpoint.Hostname()).IsPrivate() {
		t.Fatal("the libSQL integration test requires the isolated local TLS proxy endpoint")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	observer := func(string, string, time.Duration, error) {}
	writeDB, readDB, err := openObservedLibSQL(endpoint, os.Getenv("WORDLIST_TEST_LIBSQL_TOKEN"), 5, observer)
	if err != nil {
		t.Fatalf("open remote libSQL database: %v", err)
	}
	for _, statement := range []string{
		`CREATE TABLE srv_scheduler_tasks (task_id TEXT PRIMARY KEY, task_name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run INTEGER, next_run INTEGER, last_status TEXT, last_error TEXT, run_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO srv_scheduler_tasks(task_id,task_name,enabled,schedule) VALUES('legacy-integration','legacy-integration',1,'@every 1m')`,
		`CREATE TABLE srv_scheduler_history (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, ran_at INTEGER NOT NULL, status TEXT NOT NULL, error TEXT, duration_ms INTEGER)`,
		`INSERT INTO srv_scheduler_history(task_id,ran_at,status) VALUES('legacy-integration',10,'success')`,
		`CREATE TABLE srv_rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 1, window_start INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)`,
	} {
		if _, err := writeDB.ExecContext(ctx, statement); err != nil {
			_ = readDB.Close()
			_ = writeDB.Close()
			t.Fatalf("prepare legacy libSQL schema: %v", err)
		}
	}
	if err := readDB.Close(); err != nil {
		_ = writeDB.Close()
		t.Fatalf("close legacy libSQL reader: %v", err)
	}
	if err := writeDB.Close(); err != nil {
		t.Fatalf("close legacy libSQL writer: %v", err)
	}
	writeDB, readDB, err = openObservedLibSQL(endpoint, os.Getenv("WORDLIST_TEST_LIBSQL_TOKEN"), 5, observer)
	if err != nil {
		t.Fatalf("reopen legacy libSQL database: %v", err)
	}
	store := &Store{writeDB: writeDB, readDB: readDB, remote: true, tokenLookupEnabled: true}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close remote libSQL database: %v", err)
		}
	})
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatalf("ensure remote libSQL schema: %v", err)
	}
	if state, err := store.LoadSchedulerTask("legacy-integration"); err != nil || !state.Found || state.Schedule != "@every 1m" {
		t.Fatalf("migrate remote scheduler task: state=%+v err=%v", state, err)
	}
	if history, err := store.SchedulerHistory("legacy-integration", 10); err != nil || len(history) != 1 || history[0].StartedAt.Unix() != 10 {
		t.Fatalf("migrate remote scheduler history: history=%+v err=%v", history, err)
	}
	taskRows, err := readDB.QueryContext(ctx, `PRAGMA table_info(srv_scheduler_tasks)`)
	if err != nil {
		t.Fatalf("read migrated remote scheduler columns: %v", err)
	}
	taskColumns := make(map[string]bool)
	for taskRows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue sql.NullString
		if err := taskRows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = taskRows.Close()
			t.Fatalf("scan migrated remote scheduler column: %v", err)
		}
		taskColumns[name] = true
	}
	if err := taskRows.Close(); err != nil {
		t.Fatalf("close migrated remote scheduler columns: %v", err)
	}
	if taskColumns["task_id"] || taskColumns["task_name"] || !taskColumns["id"] || !taskColumns["name"] || !taskColumns["locked_by"] || !taskColumns["locked_at"] {
		t.Fatalf("remote scheduler columns were not canonically migrated: %v", taskColumns)
	}
	if err := store.Probe(ctx); err != nil {
		t.Fatalf("probe remote libSQL handles: %v", err)
	}

	for _, table := range []string{"srv_app_secrets", "srv_api_tokens", "srv_scheduler_tasks"} {
		var found string
		if err := readDB.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&found); err != nil {
			t.Errorf("find namespaced table %q: %v", table, err)
		}
	}
	var unprefixedCount int
	if err := readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='app_secrets'`).Scan(&unprefixedCount); err != nil {
		t.Fatalf("check unprefixed table absence: %v", err)
	}
	if unprefixedCount != 0 {
		t.Fatal("remote schema created an unprefixed application table")
	}

	if err := store.SetAppSecret(ctx, "integration_check", "persisted"); err != nil {
		t.Fatalf("write remote application secret: %v", err)
	}
	if got, err := store.AppSecret(ctx, "integration_check"); err != nil || got != "persisted" {
		t.Fatalf("read remote application secret: value=%q err=%v", got, err)
	}

	if err := store.SaveSchedulerTaskSchedule("integration_check", "@every 1m", true, time.Now().UTC()); err != nil {
		t.Fatalf("save remote scheduler task: %v", err)
	}
	if state, err := store.LoadSchedulerTask("integration_check"); err != nil || !state.Found || !state.Enabled {
		t.Fatalf("load remote scheduler task: state=%+v err=%v", state, err)
	}

	rateLimitID, err := randomHex(8)
	if err != nil {
		t.Fatalf("generate integration rate-limit ID: %v", err)
	}
	count, _, err := store.IncrementRateLimit(ctx, "integration-check-"+rateLimitID, time.Now().UTC().Unix(), 60)
	if err != nil || count != 1 {
		t.Fatalf("increment remote rate-limit counter: count=%d err=%v", count, err)
	}

	ownerID, token, err := store.CreateOwnerToken(ctx, make([]byte, 32))
	if err != nil {
		t.Fatalf("create remote owner token: %v", err)
	}
	owner, err := store.CheckToken(ctx, token)
	if err != nil || owner.OwnerID != ownerID || owner.Kind != "primary" {
		t.Fatalf("check remote owner token: owner=%+v err=%v", owner, err)
	}

	secret, err := store.InstallationSecret(ctx)
	if err != nil || len(secret) != 32 {
		t.Fatalf("initialize remote installation secret: length=%d err=%v", len(secret), err)
	}
	if err := store.CheckIntegrity(ctx); err != nil {
		t.Fatalf("check remote libSQL database integrity: %v", err)
	}
}
