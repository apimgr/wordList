package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func closeCacheTestResource(t *testing.T, resource interface{ Close() error }) {
	t.Helper()
	t.Cleanup(func() {
		if err := resource.Close(); err != nil {
			t.Errorf("close cache test resource %T: %v", resource, err)
		}
	})
}

func TestMirrorJournalReplayAppliesBaseRowMatchAndPreservesConflict(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	for _, id := range []string{"apply", "conflict"} {
		if _, err := remote.writeDB.Exec(`INSERT INTO owners(id,created_at,last_seen_at) VALUES(?,?,?)`, id, 1, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := cache.store.writeDB.Exec(`INSERT INTO owners(id,created_at,last_seen_at) VALUES(?,?,?)`, id, 1, 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := remote.writeDB.Exec(`UPDATE owners SET last_seen_at=2 WHERE id='conflict'`); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"apply", "conflict"} {
		local, _ := json.Marshal(map[string]any{"id": id, "created_at": 1, "last_seen_at": 3})
		base, _ := json.Marshal(map[string]any{"id": id, "created_at": 1, "last_seen_at": 1})
		tx, err := cache.store.writeDB.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`UPDATE owners SET last_seen_at=3 WHERE id=?`, id); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if err := cache.AppendJournal(context.Background(), tx, "owners", id, "update", local, base, sql.NullString{}, time.Now()); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	var conflicts []string
	replayed, count, err := cache.ReplayJournal(context.Background(), remote, func(table, key, _, _ string) { conflicts = append(conflicts, table+":"+key) })
	if err != nil {
		t.Fatal(err)
	}
	if replayed != 1 || count != 1 || len(conflicts) != 1 || conflicts[0] != "owners:conflict" {
		t.Fatalf("replayed=%d conflicts=%d details=%v", replayed, count, conflicts)
	}
	var applied, kept int
	if err := remote.readDB.QueryRow(`SELECT last_seen_at FROM owners WHERE id='apply'`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if err := remote.readDB.QueryRow(`SELECT last_seen_at FROM owners WHERE id='conflict'`).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if applied != 3 || kept != 2 {
		t.Fatalf("remote values applied=%d conflict=%d; want 3 and 2", applied, kept)
	}
	var pending int
	if err := cache.store.readDB.QueryRow(`SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("journal entries remaining=%d", pending)
	}
}

func TestMirrorFallbackWriteCapturesBeforeImageAndJournalsAtomically(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	if err := remote.AttachCache(cache); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.writeDB.Exec(`INSERT INTO owners(id,created_at,last_seen_at) VALUES('owner-1',1,1)`); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	cache.SetDegraded(true)
	if err := remote.writeMirrorJournal(context.Background(), func(tx *sql.Tx) error {
		_, writeErr := tx.Exec(`UPDATE owners SET last_seen_at=2 WHERE id='owner-1'`)
		return writeErr
	}); err != nil {
		t.Fatal(err)
	}
	var local, remoteValue int
	if err := cache.store.readDB.QueryRow(`SELECT last_seen_at FROM owners WHERE id='owner-1'`).Scan(&local); err != nil {
		t.Fatal(err)
	}
	if err := remote.readDB.QueryRow(`SELECT last_seen_at FROM owners WHERE id='owner-1'`).Scan(&remoteValue); err != nil {
		t.Fatal(err)
	}
	var journalCount int
	if err := cache.store.readDB.QueryRow(`SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil {
		t.Fatal(err)
	}
	if local != 2 || remoteValue != 1 || journalCount != 1 {
		t.Fatalf("local=%d remote=%d journal=%d; want 2,1,1", local, remoteValue, journalCount)
	}
	replayed, conflicts, err := cache.ReplayJournal(context.Background(), remote, nil)
	if err != nil {
		t.Fatal(err)
	}
	if replayed != 1 || conflicts != 0 {
		t.Fatalf("replayed=%d conflicts=%d", replayed, conflicts)
	}
	if err := remote.readDB.QueryRow(`SELECT last_seen_at FROM owners WHERE id='owner-1'`).Scan(&remoteValue); err != nil {
		t.Fatal(err)
	}
	if remoteValue != 2 {
		t.Fatalf("remote value after replay=%d, want 2", remoteValue)
	}
}

func TestMirrorEncryptsAppSecretsAndDecryptsRoutedReads(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	if _, err := remote.writeDB.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('probe','private-value','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := cache.SetEncryptionKey(key); err != nil {
		t.Fatal(err)
	}
	if err := remote.AttachCache(cache); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := cache.store.readDB.QueryRow(`SELECT value FROM app_secrets WHERE name='probe'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == "private-value" || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("mirror secret is not encrypted: %q", stored)
	}
	value, err := remote.AppSecret(context.Background(), "probe")
	if err != nil {
		t.Fatal(err)
	}
	if value != "private-value" {
		t.Fatalf("routed app secret=%q, want plaintext value", value)
	}
}

func TestDegradedMirrorRejectsUnencryptedSecretWrites(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	if err := cache.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := remote.AttachCache(cache); err != nil {
		t.Fatal(err)
	}
	cache.SetDegraded(true)
	err = remote.SetAppSecret(context.Background(), "private", "plaintext")
	if !errors.Is(err, ErrSecretRotationWhileDegraded) {
		t.Fatalf("secret write error=%v", err)
	}
	if err := remote.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); !errors.Is(err, ErrSecretRotationWhileDegraded) {
		t.Fatalf("secret initialization during degraded operation = %v", err)
	}
	var count int
	if err := cache.store.readDB.QueryRow(`SELECT COUNT(*) FROM app_secrets`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("degraded mirror persisted %d plaintext secrets", count)
	}
}

func TestMirrorRecoveryGatesWritesUntilFullSyncCompletes(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	if err := remote.AttachCache(cache); err != nil {
		t.Fatal(err)
	}
	cache.mu.Lock()
	cache.syncing = true
	cache.mu.Unlock()
	err = remote.Write(context.Background(), func(tx *sql.Tx) error {
		_, writeErr := tx.Exec(`INSERT INTO owners(id) VALUES('blocked')`)
		return writeErr
	})
	if !errors.Is(err, ErrDatabaseSyncing) {
		t.Fatalf("write during mirror recovery = %v, want ErrDatabaseSyncing", err)
	}
}

func TestRoutedAppSecretCacheFailureFallsBackToRemotePlaintext(t *testing.T) {
	root := t.TempDir()
	cacheStore, err := OpenSQLite(filepath.Join(root, "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cacheStore)
	remoteStore, err := OpenSQLite(filepath.Join(root, "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remoteStore)
	if _, err := remoteStore.writeDB.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('probe','remote-value','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	row := &routedRow{
		primary:           cacheStore.readDB.QueryRow(`SELECT value FROM app_secrets WHERE name='missing'`),
		fallbackEncrypted: false,
		secretKey:         key,
		fallback: func() (*sql.Row, bool) {
			return remoteStore.readDB.QueryRow(`SELECT value FROM app_secrets WHERE name='probe'`), true
		},
	}
	var value string
	if err := row.Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "remote-value" {
		t.Fatalf("remote fallback secret = %q, want %q", value, "remote-value")
	}
}

func TestMirrorIncludesStandardTablesAndRoutesIPBlockReads(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	if err := cache.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := remote.AttachCache(cache); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.writeDB.Exec(`INSERT INTO ip_blocks(ip,reason,blocked_at,expires_at,offense_count,auto_blocked) VALUES('192.0.2.9','test',1,9999999999,1,1)`); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	ready, err := cache.HasSnapshot(context.Background())
	if err != nil || !ready {
		t.Fatalf("complete mirror snapshot = %t, error = %v", ready, err)
	}
	cache.SetDegraded(true)
	block, err := remote.ActiveIPBlock(context.Background(), "192.0.2.9", time.Unix(2, 0))
	if err != nil || block.Reason != "test" {
		t.Fatalf("degraded IP block lookup = %#v, error = %v", block, err)
	}
	for _, table := range []string{"ip_blocks", "webhook_deliveries", "token_view_nonces"} {
		var count int
		if err := cache.store.readDB.QueryRow(`SELECT COUNT(*) FROM cache_meta WHERE table_name=?`, table).Scan(&count); err != nil || count != 1 {
			t.Errorf("cache metadata for %s = %d, error = %v", table, count, err)
		}
	}
}

func TestInstallationSecretLoadsEncryptedMirrorDuringDegradedMode(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	if _, err := remote.writeDB.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('installation_secret','MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	if err := cache.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := remote.AttachCache(cache); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	cache.SetDegraded(true)
	secret, err := remote.InstallationSecret(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(secret) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("installation secret from degraded mirror = %q", secret)
	}
}

func TestMirrorJournalReplayPreservesLargeIntegerValues(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	if _, err := remote.writeDB.Exec(`INSERT INTO owners(id,created_at,last_seen_at) VALUES('owner-large',1,1)`); err != nil {
		t.Fatal(err)
	}
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	if err := cache.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := remote.AttachCache(cache); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	cache.SetDegraded(true)
	const expected int64 = 9007199254740993
	if err := remote.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE owners SET created_at=? WHERE id='owner-large'`, expected)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cache.ReplayJournal(context.Background(), remote, nil); err != nil {
		t.Fatal(err)
	}
	var actual int64
	if err := remote.readDB.QueryRow(`SELECT created_at FROM owners WHERE id='owner-large'`).Scan(&actual); err != nil {
		t.Fatal(err)
	}
	if actual != expected {
		t.Fatalf("replayed created_at = %d, want %d", actual, expected)
	}
}

func TestDegradedRateLimitUsesInProcessCounterOutsideMirror(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	if err := cache.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := remote.AttachCache(cache); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	cache.SetDegraded(true)
	count, _, err := remote.IncrementRateLimit(context.Background(), "client", 100, 60)
	if err != nil || count != 1 {
		t.Fatalf("degraded rate limit count = %d, error = %v", count, err)
	}
	var localCount int
	if err := cache.store.readDB.QueryRow(`SELECT COUNT(*) FROM rate_limits`).Scan(&localCount); err != nil {
		t.Fatal(err)
	}
	if localCount != 0 {
		t.Fatalf("rate-limit counters were mirrored locally: %d rows", localCount)
	}
}

func TestMirrorJournalReplaysUpsertAsUpdate(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	if err := cache.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := remote.AttachCache(cache); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0).UTC()
	if _, err := remote.AddTemporaryIPBlock(context.Background(), "192.0.2.10", "first", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	cache.SetDegraded(true)
	if _, err := remote.AddTemporaryIPBlock(context.Background(), "192.0.2.10", "second", now.Add(time.Second), now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if replayed, conflicts, err := cache.ReplayJournal(context.Background(), remote, nil); err != nil || replayed != 1 || conflicts != 0 {
		t.Fatalf("upsert replay = %d applied, %d conflicts, error %v", replayed, conflicts, err)
	}
	var offenseCount int
	if err := remote.readDB.QueryRow(`SELECT offense_count FROM ip_blocks WHERE ip='192.0.2.10'`).Scan(&offenseCount); err != nil {
		t.Fatal(err)
	}
	if offenseCount != 2 {
		t.Fatalf("replayed upsert offense count = %d, want 2", offenseCount)
	}
}

func TestCachedTableForQuery(t *testing.T) {
	tests := []struct{ query, table string }{
		{`SELECT id FROM api_tokens WHERE id=?`, "api_tokens"},
		{`SELECT credit FROM security_thanks ORDER BY disclosed_on DESC`, "security_thanks"},
		{`SELECT value FROM app_secrets WHERE name=?`, "app_secrets"},
		{`SELECT count FROM rate_limits WHERE key=?`, ""},
		{`SELECT id FROM audit_log`, "audit_log"},
		{`PRAGMA table_info(api_tokens)`, ""},
	}
	for _, test := range tests {
		if got := cachedTableForQuery(test.query); got != test.table {
			t.Errorf("cachedTableForQuery(%q) = %q, want %q", test.query, got, test.table)
		}
	}
}

func TestTableColumnsUsesSQLiteSchemaAndValidatesIdentifiers(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "schema.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, store)
	columns, err := listTableColumnNames(context.Background(), store.readDB, "api_tokens")
	if err != nil {
		t.Fatal(err)
	}
	if len(columns) == 0 || columns[0] != "id" {
		t.Fatalf("listTableColumnNames(api_tokens) = %v, want explicit schema columns beginning with id", columns)
	}
	if _, err := listTableColumnNames(context.Background(), store.readDB, "api_tokens; DROP TABLE owners"); err == nil {
		t.Fatal("listTableColumnNames accepted an invalid identifier")
	}
}

func TestReconcileCacheKeysRemovesOnlyMissingRows(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, store)
	if _, err := store.writeDB.Exec(`INSERT INTO owners(id) VALUES('keep'),('remove')`); err != nil {
		t.Fatal(err)
	}
	tx, err := store.writeDB.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := reconcileCacheKeys(context.Background(), tx, "owners", "id", map[string]struct{}{"keep": {}}); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := store.readDB.QueryRow(`SELECT COUNT(*) FROM owners`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("owners count = %d, want 1", count)
	}
	var id string
	if err := store.readDB.QueryRow(`SELECT id FROM owners`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if id != "keep" {
		t.Fatalf("remaining owner = %q, want keep", id)
	}
}

func TestCacheSyncUsesWatermarkAndReconcilesDeletedKeys(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	if _, err := remote.writeDB.Exec(`INSERT INTO security_reports(tracking_id,id_window,severity,component,body_enc,body_alg,token_hash,updated_at) VALUES('track-1',1,'low','component',x'01','aes','hash','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.writeDB.Exec(`UPDATE security_reports SET component='changed',updated_at='2026-01-02T00:00:00Z' WHERE tracking_id='track-1'`); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	var component string
	if err := cache.store.readDB.QueryRow(`SELECT component FROM security_reports WHERE tracking_id='track-1'`).Scan(&component); err != nil {
		t.Fatal(err)
	}
	if component != "changed" {
		t.Fatalf("cached component = %q, want changed", component)
	}
	if _, err := remote.writeDB.Exec(`DELETE FROM security_reports WHERE tracking_id='track-1'`); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := cache.store.readDB.QueryRow(`SELECT COUNT(*) FROM security_reports WHERE tracking_id='track-1'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("deleted row remains in cache: count=%d", count)
	}
}

func TestCaptureMutationSQLTargetsCachedKeys(t *testing.T) {
	tests := []struct{ query, operation, table string }{
		{`UPDATE srv_security_reports SET status=? WHERE tracking_id=?`, "update", "srv_security_reports"},
		{`DELETE FROM srv_captcha_challenges WHERE expires_at<=?`, "delete", "srv_captcha_challenges"},
		{`INSERT INTO srv_api_tokens(id,owner_id) VALUES(?,?)`, "insert", "srv_api_tokens"},
	}
	for _, test := range tests {
		operation, table := mutationTarget(test.query)
		if operation != test.operation || table != test.table {
			t.Errorf("mutationTarget(%q) = (%q,%q), want (%q,%q)", test.query, operation, table, test.operation, test.table)
		}
	}
	args := []driver.NamedValue{{Ordinal: 1, Value: "token-id"}, {Ordinal: 2, Value: "owner-id"}}
	if key, ok := insertKey(tests[2].query, "id", args); !ok || key != "token-id" {
		t.Fatalf("insertKey() = (%v,%t), want token-id,true", key, ok)
	}
	if got := countSQLParameters(`name='?' AND value=? -- ignored ?`); got != 1 {
		t.Fatalf("parameter count = %d, want 1", got)
	}
}

func TestStoreWriteUpdatesOnlyCapturedCachedRow(t *testing.T) {
	root := t.TempDir()
	remote, err := OpenSQLite(filepath.Join(root, "remote.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, remote)
	remote.remote = true
	cache, err := OpenSQLiteCache(filepath.Join(root, "cache", "cache.db"), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cache)
	if err := remote.AttachCache(cache); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.writeDB.Exec(`INSERT INTO security_reports(tracking_id,id_window,severity,component,body_enc,body_alg,token_hash,updated_at) VALUES('track-1',1,'low','first',x'01','aes','hash','2026-01-01T00:00:00Z'),('track-2',2,'low','untouched',x'02','aes','hash-2','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := cache.Sync(context.Background(), remote); err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE security_reports SET component=?,updated_at=? WHERE tracking_id=?`, "changed", "2026-01-02T00:00:00Z", "track-1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var component string
	if err := cache.store.readDB.QueryRow(`SELECT component FROM security_reports WHERE tracking_id='track-1'`).Scan(&component); err != nil {
		t.Fatal(err)
	}
	if component != "changed" {
		t.Fatalf("write-through component = %q, want changed", component)
	}
	if err := cache.store.readDB.QueryRow(`SELECT component FROM security_reports WHERE tracking_id='track-2'`).Scan(&component); err != nil {
		t.Fatal(err)
	}
	if component != "untouched" {
		t.Fatalf("unaffected cached component = %q, want untouched", component)
	}
}

func TestInvalidateMutationsDeletesOnlyAffectedKey(t *testing.T) {
	cacheStore, err := OpenSQLite(filepath.Join(t.TempDir(), "cache.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	closeCacheTestResource(t, cacheStore)
	cache := &SQLiteCache{store: cacheStore}
	if _, err := cacheStore.writeDB.Exec(`INSERT INTO owners(id) VALUES('keep'),('stale')`); err != nil {
		t.Fatal(err)
	}
	if err := cache.InvalidateMutations(context.Background(), []cacheMutation{{table: "owners", key: "id", value: "stale"}}); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := cacheStore.readDB.QueryRow(`SELECT COUNT(*) FROM owners WHERE id='keep'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("unaffected cached row count=%d, want 1", count)
	}
	if err := cacheStore.readDB.QueryRow(`SELECT COUNT(*) FROM owners WHERE id='stale'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("invalidated cached row count=%d, want 0", count)
	}
}
