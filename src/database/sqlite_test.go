package database

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func databaseTestDir(t *testing.T) string {
	t.Helper()
	parent := filepath.Join(os.TempDir(), "apimgr")
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(parent, "wordList-XXXXXX")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}

func TestOpenSQLiteAndEnsureSchema(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := store.ReadDB().QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='api_tokens'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("api_tokens table count = %d", count)
	}
	if err := store.Probe(context.Background()); err != nil {
		t.Fatalf("probe healthy database handles: %v", err)
	}
}

func TestOpenSQLiteRejectsURLInput(t *testing.T) {
	if _, err := OpenSQLite("file:///tmp/wordList.db", 1); err == nil {
		t.Fatal("SQLite open helper accepted a URL instead of a resolved file path")
	}
}

func TestWriteRollsBackWhenCallbackPanics(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("write callback panic was not propagated")
			}
		}()
		_ = store.Write(context.Background(), func(tx *sql.Tx) error {
			if _, err := tx.Exec(`CREATE TABLE rollback_probe (id INTEGER PRIMARY KEY)`); err != nil {
				return err
			}
			panic("rollback probe")
		})
	}()
	var count int
	if err := store.ReadDB().QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='rollback_probe'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("transaction remained committed after callback panic")
	}
}

func TestHealthRequestStatisticsPersistAndExpire(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Date(2026, 11, 27, 12, 30, 0, 0, time.UTC)
	currentHour := now.Truncate(time.Hour).Unix()
	oldHour := now.Add(-25 * time.Hour).Truncate(time.Hour).Unix()
	if err := store.SaveHealthStats(context.Background(), 120, map[int64]int64{currentHour: 7, oldHour: 99}, now); err != nil {
		t.Fatal(err)
	}
	total, buckets, err := store.LoadHealthStats(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if total != 120 || buckets[currentHour] != 7 || len(buckets) != 1 {
		t.Fatalf("loaded health statistics = total:%d buckets:%v", total, buckets)
	}
}

func TestMigratesSchedulerRetryCountColumn(t *testing.T) {
	path := filepath.Join(databaseTestDir(t), "db", "server.db")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE scheduler_tasks (id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run INTEGER, next_run INTEGER, last_status TEXT, last_error TEXT, run_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0);
		INSERT INTO scheduler_tasks(id,name,enabled,schedule,run_count,fail_count) VALUES ('legacy','legacy',1,'@hourly',2,1);`)
	if err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenSQLite(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	state, err := store.LoadSchedulerTask("legacy")
	if err != nil {
		t.Fatal(err)
	}
	if !state.Found || state.RetryCount != 0 || state.RunCount != 2 || state.FailCount != 1 {
		t.Fatalf("migrated scheduler state = %#v", state)
	}
}

func TestMigratesCanonicalSchedulerColumnsBeforeIndexes(t *testing.T) {
	path := filepath.Join(databaseTestDir(t), "db", "server.db")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE scheduler_tasks (task_id TEXT PRIMARY KEY, task_name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run INTEGER, next_run INTEGER, last_status TEXT, last_error TEXT, run_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0);
		INSERT INTO scheduler_tasks(task_id,task_name,enabled,schedule,run_count) VALUES ('legacy','Legacy task',1,'@hourly',4);
		CREATE TABLE scheduler_history (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, ran_at INTEGER NOT NULL, status TEXT NOT NULL, error TEXT, duration_ms INTEGER);
		INSERT INTO scheduler_history(task_id,ran_at,status) VALUES ('legacy',1700000000,'success');`)
	if err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenSQLite(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var id, name string
	var runCount int
	if err := store.ReadDB().QueryRow(`SELECT id,name,run_count FROM scheduler_tasks WHERE id='legacy'`).Scan(&id, &name, &runCount); err != nil {
		t.Fatal(err)
	}
	if id != "legacy" || name != "Legacy task" || runCount != 4 {
		t.Fatalf("migrated scheduler task = id %q, name %q, run count %d", id, name, runCount)
	}
	var startedAt int64
	var finishedAt sql.NullInt64
	if err := store.ReadDB().QueryRow(`SELECT started_at,finished_at FROM scheduler_history WHERE task_id='legacy'`).Scan(&startedAt, &finishedAt); err != nil {
		t.Fatal(err)
	}
	if startedAt != 1700000000 || finishedAt.Valid {
		t.Fatalf("migrated scheduler history = started %d, finished %#v", startedAt, finishedAt)
	}
	for _, table := range []string{"scheduler_tasks", "scheduler_history"} {
		rows, err := store.ReadDB().Query(`PRAGMA table_info(` + table + `)`)
		if err != nil {
			t.Fatal(err)
		}
		columns := make(map[string]bool)
		for rows.Next() {
			var cid, notNull, primaryKey int
			var column, kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &column, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
			columns[column] = true
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if table == "scheduler_tasks" && (!columns["locked_by"] || !columns["locked_at"] || !columns["id"] || !columns["name"]) {
			t.Fatalf("canonical scheduler task columns missing: %#v", columns)
		}
		if table == "scheduler_history" && (!columns["started_at"] || !columns["finished_at"]) {
			t.Fatalf("canonical scheduler history columns missing: %#v", columns)
		}
	}
}

func TestInstallationSecretIsPersistentAndPrivate(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	first, err := store.InstallationSecret(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.InstallationSecret(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 || string(first) != string(second) {
		t.Fatalf("installation secret did not persist as 32 bytes")
	}
	var stored string
	if err := store.ReadDB().QueryRow(`SELECT value FROM app_secrets WHERE name='installation_secret'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawStdEncoding.DecodeString(stored)
	if err != nil || string(decoded) != string(first) {
		t.Fatal("installation secret is not stored as base64 of the persistent value")
	}
}

func TestAppSecretRoundTripAndMissingValue(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	value, err := store.AppSecret(context.Background(), "update.last_notified")
	if err != nil || value != "" {
		t.Fatalf("missing app setting = %q, %v", value, err)
	}
	if err := store.SetAppSecret(context.Background(), "update.last_notified", "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	value, err = store.AppSecret(context.Background(), "update.last_notified")
	if err != nil || value != "v1.2.3" {
		t.Fatalf("stored app setting = %q, %v", value, err)
	}
	if err := store.SetAppSecret(context.Background(), "update.last_notified", "v1.2.4"); err != nil {
		t.Fatal(err)
	}
	value, err = store.AppSecret(context.Background(), "update.last_notified")
	if err != nil || value != "v1.2.4" {
		t.Fatalf("updated app setting = %q, %v", value, err)
	}
	if err := store.DeleteAppSecret(context.Background(), "update.last_notified"); err != nil {
		t.Fatal(err)
	}
	value, err = store.AppSecret(context.Background(), "update.last_notified")
	if err != nil || value != "" {
		t.Fatalf("deleted app setting = %q, %v", value, err)
	}
}

func TestStoreMetricsObserverRecordsDatabaseActivity(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "metrics.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	observer := &recordingMetricsObserver{}
	store.SetMetricsObserver(observer)
	if err := store.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := store.SetAppSecret(context.Background(), "metrics.test", "value"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppSecret(context.Background(), "metrics.test"); err != nil {
		t.Fatal(err)
	}
	var secretCount int
	if err := store.ReadDB().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM app_secrets WHERE name=?`, "metrics.test").Scan(&secretCount); err != nil || secretCount != 1 {
		t.Fatalf("direct read result = %d, %v", secretCount, err)
	}
	observer.mu.Lock()
	defer observer.mu.Unlock()
	if observer.queries < 4 {
		t.Fatalf("observed query/transaction count = %d, want at least 4", observer.queries)
	}
	if observer.selects < 4 || observer.inserts < 1 {
		t.Fatalf("observed operations: select=%d insert=%d", observer.selects, observer.inserts)
	}
	if observer.waits == 0 || observer.open < 1 || observer.failed > 0 {
		t.Fatalf("database metric observer values: waits=%d open=%d failures=%d", observer.waits, observer.open, observer.failed)
	}
}

type recordingMetricsObserver struct {
	mu                        sync.Mutex
	queries, selects, inserts int
	updates, waits, busy      int
	open, inUse               int
	failed                    int
}

func (observer *recordingMetricsObserver) ObserveDBQuery(operation, table string, duration time.Duration, err error) {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	observer.queries++
	if operation == "select" {
		observer.selects++
	}
	if operation == "update" {
		observer.updates++
	}
	if operation == "insert" {
		observer.inserts++
	}
	if duration < 0 || (table != "other" && table != "app_secrets") {
		observer.failed++
	}
	if err != nil {
		observer.failed++
	}
}

func (observer *recordingMetricsObserver) SetDBConnections(open, inUse int) {
	observer.mu.Lock()
	observer.open, observer.inUse = open, inUse
	observer.mu.Unlock()
}

func (observer *recordingMetricsObserver) RecordDBBusy() {
	observer.mu.Lock()
	observer.busy++
	observer.mu.Unlock()
}

func (observer *recordingMetricsObserver) ObserveDBWriteWait(time.Duration) {
	observer.mu.Lock()
	observer.waits++
	observer.mu.Unlock()
}

func TestSQLiteConcurrentReadersAndWriters(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 25)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close SQLite test store: %v", err)
		}
	})
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec("CREATE TABLE IF NOT EXISTS concurrency_test (value INTEGER NOT NULL)")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var failures atomic.Int64
	var workers sync.WaitGroup
	for worker := 0; worker < 20; worker++ {
		workers.Add(1)
		go func(id int) {
			defer workers.Done()
			for ctx.Err() == nil {
				err := store.Write(ctx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, "INSERT INTO concurrency_test(value) VALUES (?)", id)
					return err
				})
				if err != nil && ctx.Err() == nil {
					failures.Add(1)
				}
			}
		}(worker)
	}
	for worker := 0; worker < 20; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for ctx.Err() == nil {
				var count int
				if err := store.ReadDB().QueryRowContext(ctx, "SELECT count(*) FROM concurrency_test").Scan(&count); err != nil && ctx.Err() == nil {
					failures.Add(1)
				}
			}
		}()
	}
	workers.Wait()
	if got := failures.Load(); got != 0 {
		t.Fatalf("concurrent SQLite operations reported %d errors", got)
	}
	var rows int
	if err := store.ReadDB().QueryRow("SELECT count(*) FROM concurrency_test").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows == 0 {
		t.Fatal("concurrent writers inserted no rows")
	}
}

func TestOwnerTokenLifecyclePrimitives(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := []byte("0123456789abcdef0123456789abcdef")
	ownerID, token, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 36 || token[:4] != "own_" {
		t.Fatalf("created token has invalid format")
	}
	var storedHash, encrypted, storedPrefix string
	if err := store.ReadDB().QueryRow(`SELECT token_hash,token_enc,token_prefix FROM api_tokens WHERE owner_id=?`, ownerID).Scan(&storedHash, &encrypted, &storedPrefix); err != nil {
		t.Fatal(err)
	}
	if storedPrefix != token[:12] {
		t.Fatalf("stored token prefix = %q, want first 12 token characters", storedPrefix)
	}
	if storedHash == token || encrypted == token || storedHash == "" || encrypted == "" {
		t.Fatal("database did not store a hash and encrypted token copy")
	}
	checked, err := store.CheckToken(context.Background(), token)
	if err != nil || checked.OwnerID != ownerID || checked.LastUsed != nil {
		t.Fatalf("CheckToken() = %#v, %v; validation must not record use", checked, err)
	}
	var lastUsed sql.NullInt64
	if err := store.ReadDB().QueryRow(`SELECT last_used_at FROM api_tokens WHERE owner_id=?`, ownerID).Scan(&lastUsed); err != nil || lastUsed.Valid {
		t.Fatalf("CheckToken recorded last use: %#v, %v", lastUsed, err)
	}
	record, err := store.AuthenticateToken(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if record.OwnerID != ownerID || record.Kind != "primary" || record.Last4 != token[len(token)-4:] {
		t.Fatalf("authenticated token metadata = %#v", record)
	}
	if record.LastUsed == nil {
		t.Fatal("AuthenticateToken did not record in-memory token activity")
	}
	if err := store.ReadDB().QueryRow(`SELECT last_used_at FROM api_tokens WHERE owner_id=?`, ownerID).Scan(&lastUsed); err != nil || lastUsed.Valid {
		t.Fatalf("AuthenticateToken wrote last use synchronously: %#v, %v", lastUsed, err)
	}
	if err := store.FlushOwnerActivity(context.Background()); err != nil {
		t.Fatalf("FlushOwnerActivity() error = %v", err)
	}
	if err := store.ReadDB().QueryRow(`SELECT last_used_at FROM api_tokens WHERE owner_id=?`, ownerID).Scan(&lastUsed); err != nil || !lastUsed.Valid {
		t.Fatalf("FlushOwnerActivity did not persist last use: %#v, %v", lastUsed, err)
	}
	revealed, err := store.RevealToken(context.Background(), key, ownerID, record.ID)
	if err != nil || revealed != token {
		t.Fatalf("RevealToken() = %q, %v", revealed, err)
	}
	if _, err := store.AuthenticateToken(context.Background(), "own_invalid"); err != ErrInvalidToken {
		t.Fatalf("invalid token error = %v, want ErrInvalidToken", err)
	}
	if _, err := store.RevealToken(context.Background(), []byte("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), ownerID, record.ID); err == nil {
		t.Fatal("RevealToken accepted a different encryption key")
	}
	rotated, err := store.RotatePrimaryToken(context.Background(), key, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReadDB().QueryRow(`SELECT token_prefix FROM api_tokens WHERE owner_id=?`, ownerID).Scan(&storedPrefix); err != nil || storedPrefix != rotated[:12] {
		t.Fatalf("rotated token prefix = %q, error = %v", storedPrefix, err)
	}
	if _, err := store.AuthenticateToken(context.Background(), token); err != ErrInvalidToken {
		t.Fatalf("old primary token remained valid after rotation: %v", err)
	}
	rotatedRecord, err := store.AuthenticateToken(context.Background(), rotated)
	if err != nil || rotatedRecord.OwnerID != ownerID || rotatedRecord.ID != record.ID {
		t.Fatalf("rotated token record = %#v, %v", rotatedRecord, err)
	}
	tokenCount, err := store.DeleteOwner(context.Background(), ownerID)
	if err != nil || tokenCount != 1 {
		t.Fatalf("DeleteOwner() = %d, %v", tokenCount, err)
	}
	if _, err := store.AuthenticateToken(context.Background(), rotated); err != ErrInvalidToken {
		t.Fatalf("token remained valid after owner deletion: %v", err)
	}
}

func TestBackfillOwnerTokenPrefixesDecryptsLegacyRows(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := []byte("0123456789abcdef0123456789abcdef")
	ownerID, token, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE api_tokens SET token_prefix='own_' WHERE owner_id=?`, ownerID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.BackfillOwnerTokenPrefixes(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := store.ReadDB().QueryRow(`SELECT token_prefix FROM api_tokens WHERE owner_id=?`, ownerID).Scan(&got); err != nil || got != token[:12] {
		t.Fatalf("backfilled prefix = %q, error = %v", got, err)
	}
}

func TestPurgeIdleOwnersDeletesTokens(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ownerID, token, err := store.CreateOwnerToken(context.Background(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour).Unix()
	if _, err := store.writeDB.Exec(`UPDATE owners SET last_seen_at=? WHERE id=?`, old, ownerID); err != nil {
		t.Fatal(err)
	}
	deleted, err := store.PurgeIdleOwners(context.Background(), time.Now().UTC().Add(-24*time.Hour))
	if err != nil || deleted != 1 {
		t.Fatalf("PurgeIdleOwners() = %d, %v; want 1, nil", deleted, err)
	}
	if _, err := store.AuthenticateToken(context.Background(), token); err == nil {
		t.Fatal("idle purge left an owner's primary token valid")
	}
}

func TestMigratesIntegerTokenIDsWithoutLosingRows(t *testing.T) {
	path := filepath.Join(databaseTestDir(t), "db", "server.db")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE owners (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), last_seen_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));
		CREATE TABLE api_tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE, kind TEXT NOT NULL CHECK (kind IN ('primary','linked')), name TEXT, token_hash TEXT NOT NULL UNIQUE, token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL, token_enc TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), rotated_at INTEGER, expires_at INTEGER, last_used_at INTEGER, revoked_at INTEGER, revoked_reason TEXT);
		INSERT INTO owners(id) VALUES ('legacy-owner');
		INSERT INTO api_tokens(owner_id,kind,token_hash,token_prefix,token_last4,token_enc) VALUES ('legacy-owner','primary','legacy-hash','own_','1234','ciphertext');`)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := OpenSQLite(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var idType string
	if err := store.ReadDB().QueryRow(`SELECT type FROM pragma_table_info('api_tokens') WHERE name='id'`).Scan(&idType); err != nil {
		t.Fatal(err)
	}
	if idType != "INTEGER" {
		t.Fatalf("legacy token ID column type = %q, want INTEGER", idType)
	}
	var publicID, owner, tokenHash string
	if err := store.ReadDB().QueryRow(`SELECT public_id,owner_id,token_hash FROM api_tokens WHERE token_hash='legacy-hash'`).Scan(&publicID, &owner, &tokenHash); err != nil {
		t.Fatal(err)
	}
	if len(publicID) != 36 || publicID[8] != '-' || publicID[14] != '7' || owner != "legacy-owner" || tokenHash != "legacy-hash" {
		t.Fatalf("migrated token = public_id %q owner %q hash %q", publicID, owner, tokenHash)
	}
	var migratedScope string
	if err := store.ReadDB().QueryRow(`SELECT scope FROM api_tokens WHERE token_hash='legacy-hash'`).Scan(&migratedScope); err != nil || migratedScope != "global" {
		t.Fatalf("migrated primary scope = %q, %v; want global", migratedScope, err)
	}
	var legacyID int64
	if err := store.ReadDB().QueryRow(`SELECT id FROM api_tokens WHERE public_id=?`, publicID).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	if legacyID != 1 {
		t.Fatalf("legacy internal token ID = %d, want 1", legacyID)
	}
	tokens, err := store.ListOwnerTokens(context.Background(), owner)
	if err != nil || len(tokens) != 1 || tokens[0].ID != publicID {
		t.Fatalf("list migrated owner tokens = %#v, %v", tokens, err)
	}
	if _, err := store.ReadDB().Exec(`INSERT INTO api_tokens(public_id,owner_id,kind,token_hash,token_prefix,token_last4,token_enc) VALUES (?,?,?,?,?,?,?)`, publicID, owner, "linked", "duplicate-public-id", "own_", "1234", "ciphertext"); err == nil {
		t.Fatal("duplicate public token ID was accepted")
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("repeat schema ensure: %v", err)
	}
}

func TestLinkedTokenLifecyclePrimitives(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := []byte("0123456789abcdef0123456789abcdef")
	ownerID, primary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	primaryRecord, err := store.CheckToken(context.Background(), primary)
	if err != nil || primaryRecord.Scope != "global" {
		t.Fatalf("primary token scope = %q, %v; want global", primaryRecord.Scope, err)
	}
	expires := time.Now().UTC().Add(7 * 24 * time.Hour)
	if _, _, err := store.CreateLinkedToken(context.Background(), key, ownerID, "invalid-scope", nil, 10, "global"); err != ErrInvalidTokenScope {
		t.Fatalf("global linked-token scope error = %v, want ErrInvalidTokenScope", err)
	}
	linked, linkedValue, err := store.CreateLinkedToken(context.Background(), key, ownerID, "automation", &expires, 1, "read")
	if err != nil {
		t.Fatal(err)
	}
	if linked.Kind != "linked" || linked.Name != "automation" || linked.Scope != "read" || linked.Status != "active" || linked.ExpiresAt == nil {
		t.Fatalf("linked token metadata = %#v", linked)
	}
	linkedRecord, err := store.CheckToken(context.Background(), linkedValue)
	if err != nil || linkedRecord.Scope != "read" {
		t.Fatalf("linked token scope = %q, %v; want read", linkedRecord.Scope, err)
	}
	if _, _, err := store.CreateLinkedToken(context.Background(), key, ownerID, "second", nil, 1); err != ErrTokenLimit {
		t.Fatalf("over-limit create error = %v, want ErrTokenLimit", err)
	}
	if _, _, err := store.CreateLinkedToken(context.Background(), key, ownerID, "automation", nil, 5); err != ErrDuplicateTokenName {
		t.Fatalf("duplicate name error = %v, want ErrDuplicateTokenName", err)
	}
	newName := "deployment"
	if err := store.UpdateLinkedToken(context.Background(), ownerID, linked.ID, &newName, nil, true); err != nil {
		t.Fatal(err)
	}
	rotated, err := store.RotateLinkedToken(context.Background(), key, ownerID, linked.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthenticateToken(context.Background(), linkedValue); err != ErrInvalidToken {
		t.Fatalf("old linked token remained valid after rotation: %v", err)
	}
	linkedRecord, err = store.AuthenticateToken(context.Background(), rotated)
	if err != nil || linkedRecord.OwnerID != ownerID || linkedRecord.Kind != "linked" {
		t.Fatalf("rotated linked token record = %#v, %v", linkedRecord, err)
	}
	if err := store.RevokeLinkedToken(context.Background(), ownerID, linked.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthenticateToken(context.Background(), rotated); err != ErrInvalidToken {
		t.Fatalf("revoked linked token remained valid: %v", err)
	}
	listed, err := store.ListOwnerTokens(context.Background(), ownerID)
	if err != nil || len(listed) != 2 || listed[1].Name != "deployment" || listed[1].Status != "revoked" {
		t.Fatalf("listed tokens = %#v, %v", listed, err)
	}
	if _, err := store.AuthenticateToken(context.Background(), primary); err != nil {
		t.Fatalf("linked token operations invalidated the primary token: %v", err)
	}
}

func TestMergeOwnersMovesTokensAndResolvesNameCollisionsAtomically(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	destination, destinationPrimary, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	source, sourcePrimary, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.CreateLinkedToken(ctx, key, destination, "automation", nil, 10); err != nil {
		t.Fatal(err)
	}
	sourceLinked, sourceLinkedValue, err := store.CreateLinkedToken(ctx, key, source, "automation", nil, 10, "read")
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.MergeOwners(ctx, source, destination, 10, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if result.TokensMoved != 2 || result.ResourcesMoved != 0 {
		t.Fatalf("merge result = %#v, want two tokens and zero wordlist resources", result)
	}
	if _, err := store.Owner(ctx, source); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("source owner remains after merge: %v", err)
	}
	for _, raw := range []string{sourcePrimary, sourceLinkedValue} {
		record, err := store.AuthenticateToken(ctx, raw)
		if err != nil || record.OwnerID != destination || record.Kind != "linked" {
			t.Fatalf("moved token record = %#v, %v", record, err)
		}
		if raw == sourcePrimary && record.Scope != "read-write" {
			t.Fatalf("moved primary scope = %q, want read-write", record.Scope)
		}
	}
	tokens, err := store.ListOwnerTokens(ctx, destination)
	if err != nil {
		t.Fatal(err)
	}
	var collisionResolved, linkedPrimary bool
	for _, token := range tokens {
		if token.ID == sourceLinked.ID && token.Name == "automation (2)" && token.Scope == "read" {
			collisionResolved = true
		}
		if token.Kind == "linked" && strings.HasPrefix(token.Name, "Linked from this browser (") {
			linkedPrimary = true
		}
	}
	if !collisionResolved || !linkedPrimary {
		t.Fatalf("merged token names/scopes did not preserve and resolve collisions: %#v", tokens)
	}
	if _, err := store.AuthenticateToken(ctx, destinationPrimary); err != nil {
		t.Fatalf("destination primary was invalidated: %v", err)
	}
}

func TestMergeOwnersRefusesLinkedTokenLimitWithoutChanges(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	destination, _, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.CreateLinkedToken(ctx, key, destination, "destination", nil, 10); err != nil {
		t.Fatal(err)
	}
	source, sourcePrimary, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.CreateLinkedToken(ctx, key, source, "source", nil, 10); err != nil {
		t.Fatal(err)
	}
	_, err = store.MergeOwners(ctx, source, destination, 2, time.Now().UTC())
	var limitErr OwnerMergeLimitError
	if !errors.As(err, &limitErr) || limitErr.Limit != 2 || limitErr.Count != 3 {
		t.Fatalf("merge over token cap error = %v, want count 3 of limit 2", err)
	}
	if _, err := store.AuthenticateToken(ctx, sourcePrimary); err != nil {
		t.Fatalf("source token changed after refused merge: %v", err)
	}
	if _, err := store.Owner(ctx, source); err != nil {
		t.Fatalf("source owner was deleted after refused merge: %v", err)
	}
}
