package database

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/mode"
	"github.com/apimgr/wordList/src/paths"
)

var cacheTables = []struct{ name, key string }{
	{"app_secrets", "name"}, {"health_request_stats", "name"}, {"health_request_buckets", "hour"}, {"audit_log", "id"},
	{"rate_limits", "key"},
	{"ip_blocks", "ip"}, {"owners", "id"}, {"api_tokens", "id"}, {"scheduler_tasks", "id"},
	{"scheduler_history", "id"}, {"backups", "id"}, {"security_reports", "tracking_id"},
	{"security_thanks", "tracking_id"}, {"webhook_deliveries", "id"},
	{"captcha_challenges", "id"}, {"token_view_nonces", "nonce"},
}

var cacheIdentifierPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var cacheColumnTypePattern = regexp.MustCompile(`^(TEXT|INTEGER|INT|REAL|BLOB|NUMERIC|BOOLEAN|DATE|DATETIME|TIMESTAMP|VARCHAR(?:\([0-9]+\))?)$`)

const cacheSyncBatchSize = 500

// SQLiteCache is the durable local mirror for a remote Store.
type SQLiteCache struct {
	store              *Store
	path               string
	maxAge             time.Duration
	offlineMode        bool
	mu                 sync.RWMutex
	syncMu             sync.Mutex
	dirty              bool
	syncing            bool
	degraded           bool
	degradedSince      time.Time
	lastDegradedNotice time.Time
	degradedHandler    func(error)
	encryptionKey      []byte
	syncFailed         bool
	cancel             context.CancelFunc
	runWG              sync.WaitGroup
}

var ErrDatabaseSyncing = errors.New("database mirror synchronization is in progress")
var ErrSecretRotationWhileDegraded = errors.New("secret rotation is unavailable while the remote database is degraded")

// Status reports whether requests are currently using the local mirror.
func (cache *SQLiteCache) Status() (degraded, syncing bool) {
	if cache == nil {
		return false, false
	}
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	return cache.degraded, cache.syncing
}

// SetSyncing controls the temporary write gate during mirror reconciliation.
func (cache *SQLiteCache) SetSyncing(syncing bool) {
	if cache == nil {
		return
	}
	cache.mu.Lock()
	cache.syncing = syncing
	cache.mu.Unlock()
}

// SetDegraded changes the active read/write routing state after a remote probe.
func (cache *SQLiteCache) SetDegraded(degraded bool) {
	if cache == nil {
		return
	}
	cache.mu.Lock()
	cache.degraded = degraded
	if degraded && cache.degradedSince.IsZero() {
		cache.degradedSince = time.Now().UTC()
	}
	if !degraded {
		cache.lastDegradedNotice = time.Time{}
		cache.degradedSince = time.Time{}
	}
	cache.mu.Unlock()
}

func (cache *SQLiteCache) DegradedSince() time.Time {
	if cache == nil {
		return time.Time{}
	}
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	return cache.degradedSince
}

func (cache *SQLiteCache) SetDegradedHandler(handler func(error)) {
	if cache == nil {
		return
	}
	cache.mu.Lock()
	cache.degradedHandler = handler
	cache.mu.Unlock()
}

func (cache *SQLiteCache) SetEncryptionKey(key []byte) error {
	if cache == nil || len(key) != 32 {
		return errors.New("database mirror encryption key must contain 32 bytes")
	}
	cache.mu.Lock()
	cache.encryptionKey = append([]byte(nil), key...)
	cache.mu.Unlock()
	return nil
}

func (cache *SQLiteCache) SetDegradedError(err error) {
	if cache == nil {
		return
	}
	cache.mu.Lock()
	first := !cache.degraded
	cache.degraded = true
	if cache.degradedSince.IsZero() {
		cache.degradedSince = time.Now().UTC()
	}
	handler := cache.degradedHandler
	cache.mu.Unlock()
	if first && handler != nil {
		go handler(err)
	}
}

// ShouldReportDegraded limits repeated degraded-state alerts to one every fifteen minutes.
func (cache *SQLiteCache) ShouldReportDegraded(now time.Time) bool {
	if cache == nil {
		return false
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if !cache.degraded {
		return false
	}
	if !cache.lastDegradedNotice.IsZero() && now.Sub(cache.lastDegradedNotice) < 15*time.Minute {
		return false
	}
	cache.lastDegradedNotice = now
	return true
}

// Recover replays local writes, performs a full reconciliation, then opens the write gate.
func (cache *SQLiteCache) Recover(ctx context.Context, remote *Store, conflict func(table, key, localUpdatedAt, remoteUpdatedAt string)) (int, int, error) {
	if cache == nil {
		return 0, 0, errors.New("database mirror is unavailable")
	}
	totalReplayed, totalConflicts := 0, 0
	for {
		replayed, conflicts, err := cache.ReplayJournal(ctx, remote, conflict)
		totalReplayed += replayed
		totalConflicts += conflicts
		if err != nil {
			return totalReplayed, totalConflicts, err
		}
		cache.store.writeMu.Lock()
		cache.mu.Lock()
		cache.syncing = true
		cache.mu.Unlock()
		var pending int
		err = cache.store.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&pending)
		if err == nil && pending > 0 {
			cache.mu.Lock()
			cache.syncing = false
			cache.mu.Unlock()
			cache.store.writeMu.Unlock()
			continue
		}
		if err == nil {
			err = cache.SyncFull(ctx, remote)
		}
		cache.store.writeMu.Unlock()
		cache.mu.Lock()
		cache.syncing = false
		if err == nil {
			cache.degraded = false
			cache.degradedSince = time.Time{}
			cache.lastDegradedNotice = time.Time{}
		}
		cache.mu.Unlock()
		return totalReplayed, totalConflicts, err
	}
}

// OpenSQLiteCache opens the separate, owner-only SQLite mirror file.
func OpenSQLiteCache(path string, maxAge time.Duration, offlineMode bool) (*SQLiteCache, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("SQLite cache path is required")
	}
	directory := filepath.Dir(path)
	if info, err := os.Lstat(directory); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return nil, fmt.Errorf("create database cache directory: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("inspect database cache directory: %w", err)
	} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("database cache directory must be a real directory")
	} else if info.Mode().Perm() != 0700 {
		if filepath.Clean(directory) != filepath.Clean(filepath.Join(paths.DataDir(), "db")) {
			return nil, errors.New("database cache directory must have mode 0700")
		}
		if err := os.Chmod(directory, 0700); err != nil {
			return nil, fmt.Errorf("secure database cache directory: %w", err)
		}
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("database cache file must not be a symbolic link")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect database cache file: %w", err)
	}
	store, err := OpenSQLite(path, 5)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("secure database cache file: %w", err)
	}
	if _, err := store.writeDB.Exec(`CREATE TABLE IF NOT EXISTS cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT NOT NULL DEFAULT '')`); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("initialize database cache metadata: %w", err)
	}
	if _, err := store.writeDB.Exec(`CREATE TABLE IF NOT EXISTS mirror_journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, row_key TEXT NOT NULL, op TEXT NOT NULL CHECK(op IN ('insert','update','delete')), row_data TEXT NOT NULL, base_updated_at TEXT, base_row TEXT, written_at TEXT NOT NULL)`); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("initialize mirror write journal: %w", err)
	}
	for _, table := range []string{"rate_limits"} {
		if _, err := store.writeDB.Exec(`DELETE FROM ` + quoteCacheIdentifier(table)); err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("clear excluded cache table %s: %w", table, err)
		}
	}
	return &SQLiteCache{store: store, path: path, maxAge: maxAge, offlineMode: offlineMode}, nil
}

// JournalEntry is one durable local write waiting to be reconciled remotely.
type JournalEntry struct {
	Sequence      int64
	Table         string
	Key           string
	Operation     string
	RowData       json.RawMessage
	BaseUpdatedAt sql.NullString
	BaseRow       json.RawMessage
	WrittenAt     time.Time
}

// AppendJournal records a write in the same transaction that updates its mirror row.
func (cache *SQLiteCache) AppendJournal(ctx context.Context, tx *sql.Tx, table, key, operation string, rowData, baseRow []byte, baseUpdatedAt sql.NullString, writtenAt time.Time) error {
	if cache == nil || tx == nil || !cacheTableKeyAllowed(table, cacheTableKey(table)) || strings.TrimSpace(key) == "" || len(key) > 4096 {
		return errors.New("valid mirror cache, transaction, and row key are required")
	}
	if operation != "insert" && operation != "update" && operation != "delete" {
		return errors.New("unsupported mirror journal operation")
	}
	if operation != "delete" && !json.Valid(rowData) || len(baseRow) > 0 && !json.Valid(baseRow) {
		return errors.New("mirror journal rows must contain valid JSON")
	}
	if len(rowData) == 0 {
		rowData = []byte("null")
	}
	if len(baseRow) == 0 {
		baseRow = []byte("null")
	}
	if writtenAt.IsZero() {
		writtenAt = time.Now().UTC()
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES(?,?,?,?,?,?,?)`, table, key, operation, string(rowData), nullableStringBytes(baseUpdatedAt), string(baseRow), writtenAt.UTC().Format(time.RFC3339Nano))
	return err
}

func nullableStringBytes(value sql.NullString) any {
	if !value.Valid {
		return nil
	}
	return value.String
}

func cacheTableKeyAllowed(table, key string) bool {
	for _, candidate := range cacheTables {
		if candidate.name == table && candidate.key == key {
			return true
		}
	}
	return false
}

// ReplayJournal applies entries in sequence order and removes each only after its remote commit.
// Conflicts preserve the remote row and invoke the callback with metadata only.
func (cache *SQLiteCache) ReplayJournal(ctx context.Context, remote *Store, conflict func(table, key, localUpdatedAt, remoteUpdatedAt string)) (replayed, conflicts int, returnErr error) {
	if cache == nil || cache.store == nil || remote == nil || !remote.remote {
		return 0, 0, errors.New("remote store and mirror cache are required")
	}
	cache.syncMu.Lock()
	defer cache.syncMu.Unlock()
	for {
		entry, err := cache.nextJournalEntry(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			return replayed, conflicts, nil
		}
		if err != nil {
			return replayed, conflicts, err
		}
		conflictFound, remoteUpdatedAt, err := applyJournalEntry(ctx, remote, entry)
		if err != nil {
			return replayed, conflicts, err
		}
		if conflictFound {
			conflicts++
			localUpdatedAt := ""
			local, decodeErr := decodeJournalRow(entry.RowData)
			if decodeErr == nil {
				if value, ok := local["updated_at"]; ok && value != nil {
					localUpdatedAt = cacheValueString(value)
				}
			}
			if conflict != nil {
				cache.syncMu.Unlock()
				conflict(entry.Table, entry.Key, localUpdatedAt, remoteUpdatedAt)
				cache.syncMu.Lock()
			}
		} else {
			replayed++
		}
		if _, err := cache.store.writeDB.ExecContext(ctx, `DELETE FROM mirror_journal WHERE seq=?`, entry.Sequence); err != nil {
			return replayed, conflicts, fmt.Errorf("remove committed mirror journal entry %d: %w", entry.Sequence, err)
		}
	}
}

func (cache *SQLiteCache) nextJournalEntry(ctx context.Context) (JournalEntry, error) {
	var entry JournalEntry
	var rowData, baseRow, written string
	err := cache.store.readDB.QueryRowContext(ctx, `SELECT seq,table_name,row_key,op,row_data,base_updated_at,base_row,written_at FROM mirror_journal ORDER BY seq LIMIT 1`).Scan(&entry.Sequence, &entry.Table, &entry.Key, &entry.Operation, &rowData, &entry.BaseUpdatedAt, &baseRow, &written)
	if err != nil {
		return entry, err
	}
	entry.RowData, entry.BaseRow = json.RawMessage(rowData), json.RawMessage(baseRow)
	entry.WrittenAt, err = time.Parse(time.RFC3339Nano, written)
	return entry, err
}

func applyJournalEntry(ctx context.Context, remote *Store, entry JournalEntry) (applied bool, conflict string, returnErr error) {
	if !cacheTableKeyAllowed(entry.Table, cacheTableKey(entry.Table)) {
		return false, "", errors.New("invalid mirror journal table")
	}
	keyColumn := cacheTableKey(entry.Table)
	columns, types, err := remoteTableColumns(ctx, remote, entry.Table)
	if err != nil {
		return false, "", err
	}
	keyIndex, updatedIndex := columnIndex(columns, keyColumn), columnIndex(columns, "updated_at")
	if keyIndex < 0 {
		return false, "", errors.New("mirror journal key column is unavailable remotely")
	}
	tx, err := remote.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			returnErr = errors.Join(returnErr, fmt.Errorf("rollback mirror replay: %w", err))
		}
	}()
	selectSQL := `SELECT ` + quotedCacheColumns(columns) + ` FROM ` + quoteCacheIdentifier(entry.Table) + ` WHERE ` + quoteCacheIdentifier(keyColumn) + `=?`
	current := make([]any, len(columns))
	dest := make([]any, len(columns))
	for i := range current {
		dest[i] = &current[i]
	}
	queryErr := tx.QueryRowContext(ctx, selectSQL, entry.Key).Scan(dest...)
	found := queryErr == nil
	if queryErr != nil && !errors.Is(queryErr, sql.ErrNoRows) {
		return false, "", queryErr
	}
	remoteUpdatedAt := ""
	if found && updatedIndex >= 0 {
		remoteUpdatedAt = cacheValueString(current[updatedIndex])
	}
	base := make(map[string]any)
	if len(entry.BaseRow) > 0 && string(entry.BaseRow) != "null" {
		var decodeErr error
		base, decodeErr = decodeJournalRow(entry.BaseRow)
		if decodeErr != nil {
			return false, "", decodeErr
		}
	}
	canApply := false
	if entry.Operation == "insert" {
		canApply = !found
	} else if updatedIndex >= 0 && entry.BaseUpdatedAt.Valid {
		canApply = found && remoteUpdatedAt == entry.BaseUpdatedAt.String
	} else if found {
		canApply = equalJournalRow(columns, current, base)
	} else {
		canApply = entry.Operation == "delete"
	}
	if !canApply {
		if err := tx.Commit(); err != nil {
			return false, "", err
		}
		return true, remoteUpdatedAt, nil
	}
	if entry.Operation == "delete" {
		_, err = tx.ExecContext(ctx, `DELETE FROM `+quoteCacheIdentifier(entry.Table)+` WHERE `+quoteCacheIdentifier(keyColumn)+`=?`, entry.Key)
	} else {
		var row map[string]any
		if row, err = decodeJournalRow(entry.RowData); err == nil {
			values := make([]any, 0, len(columns))
			for i, column := range columns {
				value := row[column]
				if i < len(types) {
					columnType := strings.ToUpper(strings.TrimSpace(types[i].DatabaseTypeName()))
					if columnType == "BLOB" {
						if encoded, ok := value.(string); ok {
							value, err = base64.StdEncoding.DecodeString(encoded)
							if err != nil {
								break
							}
						}
					} else if number, ok := value.(json.Number); ok {
						switch {
						case strings.Contains(columnType, "INT"):
							value, err = number.Int64()
						case strings.Contains(columnType, "REAL"), strings.Contains(columnType, "FLOAT"), strings.Contains(columnType, "DOUBLE"):
							value, err = number.Float64()
						}
						if err != nil {
							break
						}
					}
				}
				values = append(values, value)
			}
			if err == nil {
				err = upsertCacheRow(ctx, tx, entry.Table, keyColumn, columns, values)
			}
		}
	}
	if err != nil {
		return false, "", err
	}
	if err = tx.Commit(); err != nil {
		return false, "", err
	}
	return false, "", nil
}

func cacheTableKey(table string) string {
	for _, candidate := range cacheTables {
		if candidate.name == table {
			return candidate.key
		}
	}
	return ""
}

func decodeJournalRow(encoded []byte) (map[string]any, error) {
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.UseNumber()
	row := make(map[string]any)
	if err := decoder.Decode(&row); err != nil {
		return nil, err
	}
	return row, nil
}

func equalJournalRow(columns []string, values []any, base map[string]any) bool {
	if len(base) == 0 {
		return false
	}
	for i, column := range columns {
		actual := values[i]
		expected, ok := base[column]
		if !ok {
			return false
		}
		if bytes, ok := actual.([]byte); ok {
			encoded, ok := expected.(string)
			if !ok {
				return false
			}
			decoded, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil || string(bytes) != string(decoded) {
				return false
			}
			continue
		}
		if cacheValueString(actual) != cacheValueString(expected) {
			return false
		}
	}
	return true
}

// OpenOfflineCache opens a previously synchronized cache as a read-only Store.
func OpenOfflineCache(path string, readers int, maxAge time.Duration, offlineMode bool) (*Store, error) {
	cache, err := OpenSQLiteCache(path, maxAge, offlineMode)
	if err != nil {
		return nil, err
	}
	cache.store.cache = cache
	cache.store.readOnly = true
	var publicIDColumns int
	if err := cache.store.readDB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('api_tokens') WHERE name='public_id'`).Scan(&publicIDColumns); err == nil && publicIDColumns > 0 {
		cache.store.tokenIDColumn = "public_id"
	}
	ready, err := cache.HasSnapshot(context.Background())
	if err != nil || !ready {
		_ = cache.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("database cache has no completed synchronization")
	}
	return cache.store, nil
}

// Close closes the local cache database.
func (cache *SQLiteCache) Close() error {
	if cache == nil || cache.store == nil {
		return nil
	}
	cache.mu.Lock()
	cancel := cache.cancel
	cache.cancel = nil
	cache.mu.Unlock()
	if cancel != nil {
		cancel()
		cache.runWG.Wait()
	}
	return cache.store.Close()
}

// Start runs periodic cache reconciliation until Close is called.
func (cache *SQLiteCache) Start(parent context.Context, remote *Store, interval time.Duration) {
	if cache == nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	cache.mu.Lock()
	cache.cancel = cancel
	cache.mu.Unlock()
	cache.runWG.Add(1)
	go func() { defer cache.runWG.Done(); cache.Run(ctx, remote, interval) }()
}

// MarkDirty makes every cached table bypass until a complete sync commits.
func (cache *SQLiteCache) MarkDirty() {
	if cache == nil {
		return
	}
	cache.mu.Lock()
	cache.dirty = true
	cache.mu.Unlock()
}

// HasSnapshot reports whether every cacheable table was committed in a sync batch.
func (cache *SQLiteCache) HasSnapshot(ctx context.Context) (bool, error) {
	if cache == nil || cache.store == nil {
		return false, nil
	}
	var count int
	if err := cache.store.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM cache_meta`).Scan(&count); err != nil {
		return false, err
	}
	return count == len(cacheTables), nil
}

func (cache *SQLiteCache) HasPendingJournal(ctx context.Context) (bool, error) {
	if cache == nil || cache.store == nil {
		return false, nil
	}
	var count int
	if err := cache.store.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (cache *SQLiteCache) JournalSince(ctx context.Context) (time.Time, error) {
	if cache == nil || cache.store == nil {
		return time.Time{}, nil
	}
	var written sql.NullString
	if err := cache.store.readDB.QueryRowContext(ctx, `SELECT MIN(written_at) FROM mirror_journal`).Scan(&written); err != nil {
		return time.Time{}, err
	}
	if !written.Valid {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, written.String)
}

// Sync reconciles each cached table and its freshness metadata atomically.
func (cache *SQLiteCache) Sync(ctx context.Context, remote *Store) error {
	return cache.sync(ctx, remote, false)
}

func (cache *SQLiteCache) SyncFull(ctx context.Context, remote *Store) error {
	return cache.sync(ctx, remote, true)
}

func (cache *SQLiteCache) sync(ctx context.Context, remote *Store, forceFull bool) error {
	if cache == nil || cache.store == nil || remote == nil || !remote.remote {
		return errors.New("remote store and SQLite cache are required")
	}
	cache.syncMu.Lock()
	defer cache.syncMu.Unlock()
	syncedAt := time.Now().UTC().Format(time.RFC3339Nano)
	for _, table := range cacheTables {
		tx, err := cache.store.writeDB.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin database cache transaction for %s: %w", table.name, err)
		}
		rollback := func(err error) error { _ = tx.Rollback(); return err }
		if !cacheIdentifierPattern.MatchString(table.name) || !cacheIdentifierPattern.MatchString(table.key) {
			return rollback(errors.New("invalid cache reconciliation identifier"))
		}
		watermark := ""
		var previousWatermark string
		metaErr := cache.store.readDB.QueryRowContext(ctx, `SELECT watermark FROM cache_meta WHERE table_name=?`, table.name).Scan(&previousWatermark)
		ready := metaErr == nil && !cache.dirtyState() && !forceFull
		columns, types, err := remoteTableColumns(ctx, remote, table.name)
		if err != nil {
			return rollback(err)
		}
		keyIndex, updatedAtIndex := columnIndex(columns, table.key), columnIndex(columns, "updated_at")
		if keyIndex < 0 {
			return rollback(fmt.Errorf("remote cache table %s is missing key column %s", table.name, table.key))
		}
		if err := ensureCacheColumns(ctx, tx, table.name, columns, types); err != nil {
			return rollback(err)
		}
		if updatedAtIndex >= 0 && ready {
			watermark = previousWatermark
			if err := syncChangedTable(ctx, tx, remote, table.name, table.key, columns, updatedAtIndex, previousWatermark, &watermark, cache.encryptionKeyCopy()); err != nil {
				return rollback(err)
			}
			if err := reconcileRemoteKeys(ctx, tx, remote, table.name, table.key); err != nil {
				return rollback(err)
			}
		} else {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteCacheIdentifier(table.name)); err != nil {
				return rollback(fmt.Errorf("clear cached table %s: %w", table.name, err))
			}
			if err := syncFullTable(ctx, tx, remote, table.name, table.key, columns, updatedAtIndex, &watermark, cache.encryptionKeyCopy()); err != nil {
				return rollback(err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO cache_meta(table_name,synced_at,watermark) VALUES(?,?,?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at,watermark=excluded.watermark`, table.name, syncedAt, watermark); err != nil {
			return rollback(fmt.Errorf("record cache freshness for %s: %w", table.name, err))
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit database cache transaction for %s: %w", table.name, err)
		}
	}
	cache.mu.Lock()
	cache.dirty = false
	cache.syncFailed = false
	cache.mu.Unlock()
	cache.store.tokenIDColumn = remote.tokenIDColumnName()
	return nil
}

func remoteTableColumns(ctx context.Context, remote *Store, table string) ([]string, []*sql.ColumnType, error) {
	columns, err := listTableColumnNames(ctx, remote.readDB, table)
	if err != nil {
		return nil, nil, fmt.Errorf("inspect remote cache table %s: %w", table, err)
	}
	quoted := make([]string, len(columns))
	for index, column := range columns {
		quoted[index] = quoteCacheIdentifier(column)
	}
	rows, err := remote.readDB.QueryContext(ctx, `SELECT `+strings.Join(quoted, ",")+` FROM `+quoteCacheIdentifier(table)+` LIMIT 0`)
	if err != nil {
		return nil, nil, fmt.Errorf("inspect remote cache table %s: %w", table, err)
	}
	selectedColumns, err := rows.Columns()
	if err != nil {
		_ = rows.Close()
		return nil, nil, err
	}
	types, _ := rows.ColumnTypes()
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	return selectedColumns, types, nil
}

type sqliteQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func listTableColumnNames(ctx context.Context, db sqliteQueryer, table string) (columns []string, returnErr error) {
	if !cacheIdentifierPattern.MatchString(table) {
		return nil, errors.New("invalid table identifier")
	}
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+quoteCacheIdentifier(table)+`)`)
	if err != nil {
		return nil, err
	}
	defer func() { returnErr = errors.Join(returnErr, rows.Close()) }()
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, err
		}
		if !cacheIdentifierPattern.MatchString(name) {
			return nil, errors.New("invalid table column identifier")
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(columns) == 0 {
		return nil, fmt.Errorf("table %s has no columns", table)
	}
	return columns, nil
}

func columnIndex(columns []string, name string) int {
	for i, column := range columns {
		if strings.EqualFold(column, name) {
			return i
		}
	}
	return -1
}

func ensureCacheColumns(ctx context.Context, tx *sql.Tx, table string, columns []string, types []*sql.ColumnType) error {
	localColumns := make(map[string]struct{})
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+quoteCacheIdentifier(table)+`)`)
	if err != nil {
		return fmt.Errorf("inspect cached table %s: %w", table, err)
	}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		localColumns[strings.ToLower(name)] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for index, column := range columns {
		if _, exists := localColumns[strings.ToLower(column)]; exists {
			continue
		}
		if !cacheIdentifierPattern.MatchString(column) {
			return errors.New("invalid remote cache column identifier")
		}
		columnType := "TEXT"
		if index < len(types) {
			if candidate := strings.ToUpper(strings.TrimSpace(types[index].DatabaseTypeName())); cacheColumnTypePattern.MatchString(candidate) {
				columnType = candidate
			}
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE `+quoteCacheIdentifier(table)+` ADD COLUMN `+quoteCacheIdentifier(column)+` `+columnType); err != nil {
			return fmt.Errorf("add cached column %s.%s: %w", table, column, err)
		}
	}
	return nil
}

func syncFullTable(ctx context.Context, tx *sql.Tx, remote *Store, table, key string, columns []string, updatedAtIndex int, watermark *string, encryptionKey []byte) error {
	var cursor any
	for {
		query := `SELECT ` + quotedCacheColumns(columns) + ` FROM ` + quoteCacheIdentifier(table)
		args := []any{}
		if cursor != nil {
			query += ` WHERE ` + quoteCacheIdentifier(key) + `>?`
			args = append(args, cursor)
		}
		query += ` ORDER BY ` + quoteCacheIdentifier(key) + ` LIMIT ?`
		args = append(args, cacheSyncBatchSize)
		rows, err := remote.readDB.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("read remote cache table %s: %w", table, err)
		}
		batch := make([][]any, 0, cacheSyncBatchSize)
		for rows.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(columns))
			for i := range values {
				destinations[i] = &values[i]
			}
			if err := rows.Scan(destinations...); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan remote cache table %s: %w", table, err)
			}
			batch = append(batch, values)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(batch) == 0 {
			break
		}
		for _, values := range batch {
			if err := encryptMirroredSecretRow(table, columns, values, encryptionKey); err != nil {
				return err
			}
			if updatedAtIndex >= 0 && values[updatedAtIndex] != nil {
				value := cacheValueString(values[updatedAtIndex])
				if value > *watermark {
					*watermark = value
				}
			}
			if err := upsertCacheRow(ctx, tx, table, key, columns, values); err != nil {
				return err
			}
		}
		cursor = batch[len(batch)-1][columnIndex(columns, key)]
		if len(batch) < cacheSyncBatchSize {
			break
		}
	}
	return nil
}

func syncChangedTable(ctx context.Context, tx *sql.Tx, remote *Store, table, key string, columns []string, updatedAtIndex int, watermark string, nextWatermark *string, encryptionKey []byte) error {
	var cursorTime string
	var cursorKey any
	for batchNumber := 0; ; batchNumber++ {
		query := `SELECT ` + quotedCacheColumns(columns) + ` FROM ` + quoteCacheIdentifier(table) + ` WHERE updated_at >= ?`
		args := []any{watermark}
		if batchNumber > 0 {
			query = `SELECT ` + quotedCacheColumns(columns) + ` FROM ` + quoteCacheIdentifier(table) + ` WHERE (updated_at>? OR (updated_at=? AND ` + quoteCacheIdentifier(key) + `>?))`
			args = []any{cursorTime, cursorTime, cursorKey}
		}
		query += ` ORDER BY updated_at,` + quoteCacheIdentifier(key) + ` LIMIT ?`
		args = append(args, cacheSyncBatchSize)
		rows, err := remote.readDB.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("read changed remote cache rows for %s: %w", table, err)
		}
		batch := make([][]any, 0, cacheSyncBatchSize)
		for rows.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(columns))
			for i := range values {
				destinations[i] = &values[i]
			}
			if err := rows.Scan(destinations...); err != nil {
				_ = rows.Close()
				return err
			}
			batch = append(batch, values)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(batch) == 0 {
			break
		}
		for _, values := range batch {
			if err := encryptMirroredSecretRow(table, columns, values, encryptionKey); err != nil {
				return err
			}
			value := cacheValueString(values[updatedAtIndex])
			if value > *nextWatermark {
				*nextWatermark = value
			}
			if err := upsertCacheRow(ctx, tx, table, key, columns, values); err != nil {
				return err
			}
		}
		last := batch[len(batch)-1]
		cursorTime = cacheValueString(last[updatedAtIndex])
		cursorKey = last[columnIndex(columns, key)]
		if len(batch) < cacheSyncBatchSize {
			break
		}
	}
	return nil
}

func quotedCacheColumns(columns []string) string {
	quoted := make([]string, len(columns))
	for index, column := range columns {
		quoted[index] = quoteCacheIdentifier(column)
	}
	return strings.Join(quoted, ",")
}

func upsertCacheRow(ctx context.Context, tx *sql.Tx, table, key string, columns []string, values []any) error {
	placeholders := make([]string, len(columns))
	quoted := make([]string, len(columns))
	updates := make([]string, 0, len(columns)-1)
	for i, column := range columns {
		if !cacheIdentifierPattern.MatchString(column) {
			return errors.New("invalid remote cache column identifier")
		}
		placeholders[i] = "?"
		quoted[i] = quoteCacheIdentifier(column)
		if !strings.EqualFold(column, key) {
			updates = append(updates, quoteCacheIdentifier(column)+"=excluded."+quoteCacheIdentifier(column))
		}
	}
	statement := `INSERT INTO ` + quoteCacheIdentifier(table) + ` (` + strings.Join(quoted, ",") + ") VALUES (" + strings.Join(placeholders, ",") + ") ON CONFLICT(" + quoteCacheIdentifier(key) + ") DO UPDATE SET " + strings.Join(updates, ",")
	if _, err := tx.ExecContext(ctx, statement, values...); err != nil {
		return fmt.Errorf("apply cached row in %s: %w", table, err)
	}
	return nil
}

func reconcileRemoteKeys(ctx context.Context, tx *sql.Tx, remote *Store, table, key string) error {
	var cursor any
	for {
		query := `SELECT ` + quoteCacheIdentifier(key) + ` FROM ` + quoteCacheIdentifier(table)
		args := []any{}
		if cursor != nil {
			query += ` WHERE ` + quoteCacheIdentifier(key) + `>?`
			args = append(args, cursor)
		}
		query += ` ORDER BY ` + quoteCacheIdentifier(key) + ` LIMIT ?`
		args = append(args, cacheSyncBatchSize)
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		keys := make([]any, 0, cacheSyncBatchSize)
		for rows.Next() {
			var value any
			if err := rows.Scan(&value); err != nil {
				_ = rows.Close()
				return err
			}
			keys = append(keys, value)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(keys) == 0 {
			break
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
		remoteRows, err := remote.readDB.QueryContext(ctx, `SELECT `+key+` FROM `+table+` WHERE `+key+` IN (`+placeholders+")", keys...)
		if err != nil {
			return fmt.Errorf("check remote keys for %s: %w", table, err)
		}
		present := make(map[string]struct{}, len(keys))
		for remoteRows.Next() {
			var value any
			if err := remoteRows.Scan(&value); err != nil {
				_ = remoteRows.Close()
				return err
			}
			present[cacheValueString(value)] = struct{}{}
		}
		if err := remoteRows.Err(); err != nil {
			_ = remoteRows.Close()
			return err
		}
		if err := remoteRows.Close(); err != nil {
			return err
		}
		for _, value := range keys {
			if _, ok := present[cacheValueString(value)]; !ok {
				if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteCacheIdentifier(table)+` WHERE `+quoteCacheIdentifier(key)+`=?`, value); err != nil {
					return fmt.Errorf("remove deleted cached row from %s: %w", table, err)
				}
			}
		}
		cursor = keys[len(keys)-1]
		if len(keys) < cacheSyncBatchSize {
			break
		}
	}
	return nil
}

// Run refreshes the cache until its context is cancelled.
func (cache *SQLiteCache) Run(ctx context.Context, remote *Store, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if degraded, _ := cache.Status(); degraded {
				continue
			}
			syncCtx, cancel := context.WithTimeout(ctx, interval)
			if err := cache.Sync(syncCtx, remote); err != nil {
				cache.mu.Lock()
				firstFailure := !cache.syncFailed
				cache.syncFailed = true
				cache.mu.Unlock()
				if isDatabaseConnectionFailure(err) {
					if ready, snapshotErr := cache.HasSnapshot(syncCtx); snapshotErr == nil && ready {
						cache.SetDegradedError(err)
					}
				}
				if firstFailure {
					log.Printf("WARN: database cache synchronization failed; stale cached reads are bypassed")
				}
			}
			cancel()
		}
	}
}

// ApplyMutations updates only rows changed by a committed remote write.
func (cache *SQLiteCache) ApplyMutations(ctx context.Context, remote *Store, mutations []cacheMutation) error {
	if cache == nil || cache.store == nil || remote == nil || !remote.remote {
		return errors.New("remote store and SQLite cache are required")
	}
	cache.syncMu.Lock()
	defer cache.syncMu.Unlock()
	rows := make(map[string]cacheMutation, len(mutations))
	for _, mutation := range mutations {
		if !cacheIdentifierPattern.MatchString(mutation.table) || !cacheIdentifierPattern.MatchString(mutation.key) {
			return errors.New("invalid captured cache mutation")
		}
		rows[mutation.table+"\x00"+cacheValueString(mutation.value)] = mutation
	}
	tx, err := cache.store.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin cache write-through transaction: %w", err)
	}
	rollback := func(err error) error { _ = tx.Rollback(); return err }
	watermarks := make(map[string]string)
	for _, mutation := range rows {
		var previousWatermark string
		if err := tx.QueryRowContext(ctx, `SELECT watermark FROM cache_meta WHERE table_name=?`, mutation.table).Scan(&previousWatermark); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return rollback(fmt.Errorf("read cache metadata for %s: %w", mutation.table, err))
		}
		columns, columnTypes, err := remoteTableColumns(ctx, remote, mutation.table)
		if err != nil {
			return rollback(err)
		}
		if err := ensureCacheColumns(ctx, tx, mutation.table, columns, columnTypes); err != nil {
			return rollback(err)
		}
		query := `SELECT ` + quotedCacheColumns(columns) + ` FROM ` + quoteCacheIdentifier(mutation.table) + ` WHERE ` + quoteCacheIdentifier(mutation.key) + `=?`
		remoteRows, err := remote.readDB.QueryContext(ctx, query, mutation.value)
		if err != nil {
			return rollback(fmt.Errorf("read affected remote row in %s: %w", mutation.table, err))
		}
		found := false
		for remoteRows.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(columns))
			for i := range values {
				destinations[i] = &values[i]
			}
			if err := remoteRows.Scan(destinations...); err != nil {
				_ = remoteRows.Close()
				return rollback(err)
			}
			found = true
			if err := encryptMirroredSecretRow(mutation.table, columns, values, cache.encryptionKeyCopy()); err != nil {
				_ = remoteRows.Close()
				return rollback(err)
			}
			updatedAt := columnIndex(columns, "updated_at")
			if updatedAt >= 0 && values[updatedAt] != nil {
				value := cacheValueString(values[updatedAt])
				if value > watermarks[mutation.table] {
					watermarks[mutation.table] = value
				}
			}
			if err := upsertCacheRow(ctx, tx, mutation.table, mutation.key, columns, values); err != nil {
				_ = remoteRows.Close()
				return rollback(err)
			}
		}
		if err := remoteRows.Err(); err != nil {
			_ = remoteRows.Close()
			return rollback(err)
		}
		if err := remoteRows.Close(); err != nil {
			return rollback(err)
		}
		if !found {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteCacheIdentifier(mutation.table)+` WHERE `+quoteCacheIdentifier(mutation.key)+`=?`, mutation.value); err != nil {
				return rollback(fmt.Errorf("invalidate deleted cached row in %s: %w", mutation.table, err))
			}
		}
	}
	for table, watermark := range watermarks {
		var previous string
		_ = tx.QueryRowContext(ctx, `SELECT watermark FROM cache_meta WHERE table_name=?`, table).Scan(&previous)
		if previous > watermark {
			watermark = previous
		}
		if _, err := tx.ExecContext(ctx, `UPDATE cache_meta SET watermark=? WHERE table_name=?`, watermark, table); err != nil {
			return rollback(fmt.Errorf("update cache watermark for %s: %w", table, err))
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit cache write-through transaction: %w", err)
	}
	return nil
}

// InvalidateMutations deletes only rows affected by a failed cache update.
func (cache *SQLiteCache) InvalidateMutations(ctx context.Context, mutations []cacheMutation) error {
	if cache == nil || cache.store == nil {
		return errors.New("database cache is unavailable")
	}
	cache.syncMu.Lock()
	defer cache.syncMu.Unlock()
	tx, err := cache.store.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	for _, mutation := range mutations {
		if !cacheIdentifierPattern.MatchString(mutation.table) || !cacheIdentifierPattern.MatchString(mutation.key) {
			_ = tx.Rollback()
			return errors.New("invalid captured cache mutation")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteCacheIdentifier(mutation.table)+` WHERE `+quoteCacheIdentifier(mutation.key)+`=?`, mutation.value); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func reconcileCacheKeys(ctx context.Context, tx *sql.Tx, table, key string, remoteKeys map[string]struct{}) error {
	if !cacheIdentifierPattern.MatchString(table) || !cacheIdentifierPattern.MatchString(key) {
		return errors.New("invalid cache reconciliation identifier")
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+quoteCacheIdentifier(key)+` FROM `+quoteCacheIdentifier(table))
	if err != nil {
		return fmt.Errorf("read cached keys for %s: %w", table, err)
	}
	var stale []any
	for rows.Next() {
		var value any
		if err := rows.Scan(&value); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan cached key for %s: %w", table, err)
		}
		if _, exists := remoteKeys[cacheValueString(value)]; !exists {
			stale = append(stale, value)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read cached keys for %s: %w", table, err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close cached keys for %s: %w", table, err)
	}
	for _, value := range stale {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+quoteCacheIdentifier(table)+` WHERE `+quoteCacheIdentifier(key)+`=?`, value); err != nil {
			return fmt.Errorf("remove deleted cached row from %s: %w", table, err)
		}
	}
	return nil
}

func (cache *SQLiteCache) dirtyState() bool {
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	return cache.dirty
}

func (cache *SQLiteCache) encryptionKeyCopy() []byte {
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	return append([]byte(nil), cache.encryptionKey...)
}

func encryptMirroredSecretRow(table string, columns []string, values []any, key []byte) error {
	if table != "app_secrets" {
		return nil
	}
	if len(key) != 32 {
		return errors.New("mirror cannot copy app_secrets without the encryption key")
	}
	index := columnIndex(columns, "value")
	if index < 0 {
		return errors.New("app_secrets mirror schema is missing value")
	}
	encrypted, err := encryptToken(key, cacheValueString(values[index]))
	if err != nil {
		return err
	}
	values[index] = "enc:v1:" + encrypted
	return nil
}

func (cache *SQLiteCache) fresh(ctx context.Context, table string) bool {
	if cache == nil || cache.store == nil || cache.dirtyState() {
		return false
	}
	var syncedAt string
	if err := cache.store.readDB.QueryRowContext(ctx, `SELECT synced_at FROM cache_meta WHERE table_name=?`, table).Scan(&syncedAt); err != nil {
		return false
	}
	parsed, err := time.Parse(time.RFC3339Nano, syncedAt)
	return err == nil && (cache.maxAge <= 0 || time.Since(parsed) <= cache.maxAge)
}

func (cache *SQLiteCache) readyFor(ctx context.Context, table string) bool {
	if cache == nil || cache.store == nil || cache.dirtyState() {
		return false
	}
	var exists int
	return cache.store.readDB.QueryRowContext(ctx, `SELECT 1 FROM cache_meta WHERE table_name=?`, table).Scan(&exists) == nil
}

func (s *Store) queryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	db, usingCache := s.readDBFor(ctx, query)
	rows, err := db.QueryContext(ctx, query, args...)
	if err == nil {
		return rows, err
	}
	if usingCache && s.remoteReadDB != nil && remoteAvailable(ctx, s.remoteReadDB) {
		return s.remoteReadDB.QueryContext(ctx, query, args...)
	}
	if !usingCache && s.cache != nil && isDatabaseConnectionFailure(err) {
		table := cachedTableForQuery(query)
		if table != "" && s.cache.readyFor(ctx, table) {
			s.cache.SetDegradedError(err)
			return s.cache.store.readDB.QueryContext(ctx, query, args...)
		}
	}
	if !usingCache && s.cacheFallbackAllowed(ctx, query) {
		if isDatabaseConnectionFailure(err) {
			s.cache.SetDegradedError(err)
		}
		return s.cache.store.readDB.QueryContext(ctx, query, args...)
	}
	return rows, err
}

type routedRow struct {
	primary                *sql.Row
	fallback               func() (*sql.Row, bool)
	onFailure              func(error)
	encryptedSecret        bool
	fallbackEncrypted      bool
	fallbackOnlyConnection bool
	secretKey              []byte
}

func (row *routedRow) Scan(destinations ...any) error {
	if row.encryptedSecret || row.fallbackEncrypted {
		if len(destinations) != 1 {
			return errors.New("unsupported app_secrets scan destination")
		}
		var encoded string
		err := row.primary.Scan(&encoded)
		if err == nil {
			if !row.encryptedSecret {
				return assignSecretValue(destinations[0], encoded)
			}
			return decryptMirroredSecret(destinations[0], encoded, row.secretKey)
		}
		if row.fallback == nil {
			return err
		}
		if row.fallbackOnlyConnection && !isDatabaseConnectionFailure(err) {
			return err
		}
		if row.onFailure != nil && isDatabaseConnectionFailure(err) {
			row.onFailure(err)
		}
		fallback, allowed := row.fallback()
		if !allowed {
			return err
		}
		if !row.fallbackEncrypted {
			return fallback.Scan(destinations...)
		}
		if err := fallback.Scan(&encoded); err != nil {
			return err
		}
		return decryptMirroredSecret(destinations[0], encoded, row.secretKey)
	}
	err := row.primary.Scan(destinations...)
	if err == nil || row.fallback == nil {
		return err
	}
	if row.fallbackOnlyConnection && !isDatabaseConnectionFailure(err) {
		return err
	}
	if row.onFailure != nil && isDatabaseConnectionFailure(err) {
		row.onFailure(err)
	}
	fallback, allowed := row.fallback()
	if !allowed {
		return err
	}
	return fallback.Scan(destinations...)
}

func assignSecretValue(destination any, value string) error {
	switch target := destination.(type) {
	case *string:
		*target = value
	case *sql.NullString:
		target.String, target.Valid = value, true
	case *[]byte:
		*target = []byte(value)
	default:
		return errors.New("unsupported app_secrets scan destination")
	}
	return nil
}

func decryptMirroredSecret(destination any, encoded string, key []byte) error {
	if !strings.HasPrefix(encoded, "enc:v1:") {
		return errors.New("database mirror secret is not encrypted")
	}
	plain, err := decryptToken(key, strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return err
	}
	return assignSecretValue(destination, plain)
}

func (s *Store) queryRowContext(ctx context.Context, query string, args ...any) *routedRow {
	db, usingCache := s.readDBFor(ctx, query)
	var fallback func() (*sql.Row, bool)
	fallbackOnlyConnection := false
	if usingCache && s.remoteReadDB != nil {
		fallback = func() (*sql.Row, bool) {
			if !remoteAvailable(ctx, s.remoteReadDB) {
				return nil, false
			}
			return s.remoteReadDB.QueryRowContext(ctx, query, args...), true
		}
	} else if !usingCache && s.cache != nil && cachedTableForQuery(query) != "" && s.cache.readyFor(ctx, cachedTableForQuery(query)) {
		fallbackOnlyConnection = true
		fallback = func() (*sql.Row, bool) {
			if !s.cache.readyFor(ctx, cachedTableForQuery(query)) {
				return nil, false
			}
			return s.cache.store.readDB.QueryRowContext(ctx, query, args...), true
		}
	}
	var onFailure func(error)
	if s.cache != nil {
		onFailure = s.cache.SetDegradedError
	}
	secretValueQuery := appSecretValueQuery(query)
	encryptedSecret := usingCache && s.cache != nil && secretValueQuery
	fallbackEncrypted := !usingCache && s.cache != nil && secretValueQuery
	var secretKey []byte
	if encryptedSecret || fallbackEncrypted {
		secretKey = s.cache.encryptionKeyCopy()
	}
	return &routedRow{primary: db.QueryRowContext(ctx, query, args...), fallback: fallback, onFailure: onFailure, encryptedSecret: encryptedSecret, fallbackEncrypted: fallbackEncrypted, fallbackOnlyConnection: fallbackOnlyConnection, secretKey: secretKey}
}

func appSecretValueQuery(query string) bool {
	lower := strings.ToLower(strings.TrimSpace(query))
	if !strings.HasPrefix(lower, "select ") {
		return false
	}
	from := strings.Index(lower, " from app_secrets")
	if from < 0 {
		return false
	}
	projection := strings.TrimSpace(lower[len("select "):from])
	return projection == "value" || projection == `"value"` || projection == "`value`"
}

func (s *Store) readDBFor(ctx context.Context, query string) (db *sql.DB, usingCache bool) {
	started := time.Now()
	table := cachedTableForQuery(query)
	defer func() {
		if mode.DebugCacheEnabled() && table != "" {
			slog.Debug("cache", "operation", "read", "key", table, "hit", usingCache, "duration_us", time.Since(started).Microseconds())
		}
	}()
	if s == nil {
		return nil, false
	}
	if s.cache == nil {
		return s.readDB, false
	}
	if table == "" {
		return s.readDB, false
	}
	if !s.remote {
		if s.cache.readyFor(ctx, table) {
			return s.cache.store.readDB, true
		}
		return s.readDB, false
	}
	if degraded, _ := s.cache.Status(); degraded && s.cache.readyFor(ctx, table) {
		return s.cache.store.readDB, true
	}
	if s.cache.fresh(ctx, table) && (s.cache.offlineMode || remoteAvailable(ctx, s.remoteReadDB)) {
		return s.cache.store.readDB, true
	}
	if s.cache.offlineMode && s.cache.readyFor(ctx, table) && !remoteAvailable(ctx, s.remoteReadDB) {
		s.cache.SetDegradedError(errors.New("remote database connectivity probe failed"))
		return s.cache.store.readDB, true
	}
	return s.remoteReadDB, false
}

func (s *Store) cacheFallbackAllowed(ctx context.Context, query string) bool {
	if s == nil || s.cache == nil || !s.cache.offlineMode || s.cache.dirtyState() {
		return false
	}
	table := cachedTableForQuery(query)
	if table == "" || !s.cache.readyFor(ctx, table) {
		return false
	}
	return s.remoteReadDB == nil || !remoteAvailable(ctx, s.remoteReadDB)
}

func remoteAvailable(ctx context.Context, db *sql.DB) bool {
	if db == nil {
		return false
	}
	checkCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return db.PingContext(checkCtx) == nil
}

func cachedTableForQuery(query string) string {
	labels := sqlTablePattern.FindStringSubmatch(query)
	if len(labels) != 2 {
		return ""
	}
	table := strings.ToLower(labels[1])
	if table == "rate_limits" {
		return ""
	}
	for _, candidate := range cacheTables {
		if table == candidate.name {
			return table
		}
	}
	return ""
}

func quoteCacheIdentifier(identifier string) string { return `"` + identifier + `"` }

func cacheValueString(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	case time.Time:
		return typed.UTC().Format(time.RFC3339Nano)
	default:
		return fmt.Sprint(value)
	}
}
