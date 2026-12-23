package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	writeDB            *sql.DB
	readDB             *sql.DB
	remoteReadDB       *sql.DB
	cache              *SQLiteCache
	readOnly           bool
	integrityAnomaly   atomic.Bool
	integrityMu        sync.RWMutex
	integrityDetail    *IntegrityAnomaly
	integrityHandlerMu sync.RWMutex
	integrityHandler   func()
	remote             bool
	dialect            string
	tokenIDColumn      string
	metricsMu          sync.RWMutex
	metrics            MetricsObserver
	decryptAuditMu     sync.RWMutex
	decryptAudit       func(table, rowID string)
	writeMu            sync.Mutex
	rateLimitBackendMu sync.RWMutex
	rateLimitMu        sync.Mutex
	rateLimitCache     RateLimitCounterCache
	rateLimitFallback  bool
	rateLimitWarned    bool
	rateLimitCounters  map[string]RateLimitCounter
	rateLimitFlushStop chan struct{}
	rateLimitFlushDone chan struct{}
	tokenLookupMu      sync.Mutex
	tokenLookupEnabled bool
	tokenLookupCache   OwnerTokenLookupCache
	tokenLookups       map[string]ownerTokenLookupEntry
	ownerActivityMu    sync.Mutex
	ownerActivity      map[string]ownerTokenActivity
	ownerLastSeen      map[string]time.Time
	captureMu          sync.Mutex
	captureActive      bool
	captureFailed      bool
	captureFailure     string
	captured           []cacheMutation
	pending            []pendingMutation
	completed          []pendingMutation
}

type cacheMutation struct {
	table, key string
	value      any
}
type pendingMutation struct {
	query, table, key string
	keys              []any
	baseRows          map[string]map[string]any
	related           []cacheMutation
	insert            bool
	args              []any
}

var ErrReadOnly = errors.New("database is in offline read-only mode")

var mutationHeader = regexp.MustCompile(`(?is)^\s*(INSERT(?:\s+OR\s+\w+)?\s+INTO|REPLACE\s+INTO|UPDATE|DELETE\s+FROM)\s+([a-z_][a-z0-9_]*)`)

var createStatements = []string{
	`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS health_request_stats (name TEXT PRIMARY KEY, value INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS health_request_buckets (hour INTEGER PRIMARY KEY, count INTEGER NOT NULL CHECK(count>=0))`,
	`CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 1, prev_count INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL DEFAULT (strftime('%s','now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')))`,
	`CREATE TABLE IF NOT EXISTS ip_blocks (ip TEXT PRIMARY KEY, reason TEXT NOT NULL, blocked_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, offense_count INTEGER NOT NULL DEFAULT 1, auto_blocked INTEGER NOT NULL DEFAULT 1)`,
	`CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL DEFAULT (strftime('%s','now')), level TEXT NOT NULL DEFAULT 'info', category TEXT NOT NULL, action TEXT NOT NULL, actor_ip TEXT, target_type TEXT, target_id TEXT, details TEXT, success INTEGER NOT NULL DEFAULT 1)`,
	`CREATE TABLE IF NOT EXISTS scheduler_tasks (id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run INTEGER, next_run INTEGER, last_status TEXT, last_error TEXT, run_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0, retry_count INTEGER NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS scheduler_history (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, started_at INTEGER NOT NULL, finished_at INTEGER, status TEXT NOT NULL, error TEXT, duration_ms INTEGER)`,
	`CREATE TABLE IF NOT EXISTS backups (id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL UNIQUE, filepath TEXT NOT NULL, size_bytes INTEGER NOT NULL, type TEXT NOT NULL DEFAULT 'auto', created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), checksum TEXT, notes TEXT)`,
	`CREATE TABLE IF NOT EXISTS owners (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), last_seen_at INTEGER NOT NULL DEFAULT (strftime('%s','now')))`,
	`CREATE TABLE IF NOT EXISTS api_tokens (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE, kind TEXT NOT NULL CHECK (kind IN ('primary','linked')), name TEXT, scope TEXT NOT NULL DEFAULT 'read-write' CHECK (scope IN ('read','read-write','global')), token_hash TEXT NOT NULL UNIQUE, token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL, token_enc TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), rotated_at INTEGER, expires_at INTEGER, last_used_at INTEGER, revoked_at INTEGER, revoked_reason TEXT)`,
	`CREATE TABLE IF NOT EXISTS security_reports (tracking_id VARCHAR(32) PRIMARY KEY, id_window BIGINT NOT NULL, severity VARCHAR(16) NOT NULL, component VARCHAR(255) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'received', body_enc BLOB NOT NULL, body_alg VARCHAR(16) NOT NULL, contact_enc BLOB, researcher_language VARCHAR(255) NOT NULL DEFAULT 'en', credit_pref VARCHAR(8) NOT NULL DEFAULT 'no', credit_name VARCHAR(100), researcher_comment TEXT NOT NULL DEFAULT '', disclosure_date DATE, cve_requested BOOLEAN NOT NULL DEFAULT FALSE, token_hash VARCHAR(64) NOT NULL, token_last_used DATE, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, closed_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS security_thanks (tracking_id VARCHAR(32) PRIMARY KEY, credit VARCHAR(120) NOT NULL, severity VARCHAR(16) NOT NULL, disclosed_on DATE NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS webhook_deliveries (id TEXT PRIMARY KEY, role TEXT NOT NULL, transport TEXT NOT NULL, event TEXT NOT NULL, payload BLOB NOT NULL, attempt INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL, created_at INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS captcha_challenges (id VARCHAR(32) PRIMARY KEY, answer_hash VARCHAR(64) NOT NULL, expires_at TIMESTAMP NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS token_view_nonces (nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)`,
}

var indexStatements = []string{
	`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_actor_ip ON audit_log(actor_ip)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log(target_type,target_id)`,
	`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_id)`,
	`CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at)`,
	`CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_api_tokens_owner ON api_tokens(owner_id)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_primary ON api_tokens(owner_id) WHERE kind='primary' AND revoked_at IS NULL`,
	`CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash)`,
	`CREATE INDEX IF NOT EXISTS idx_api_tokens_prefix ON api_tokens(token_prefix)`,
	`CREATE INDEX IF NOT EXISTS idx_api_tokens_active ON api_tokens(revoked_at) WHERE revoked_at IS NULL`,
	`CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status,created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due ON webhook_deliveries(next_attempt)`,
	`CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at)`,
}

// LoadHealthStats returns the lifetime HTTP count and the current rolling 24 hourly buckets.
func (s *Store) LoadHealthStats(ctx context.Context, now time.Time) (total int64, buckets map[int64]int64, returnErr error) {
	if s == nil || s.readDB == nil {
		return 0, nil, errors.New("health statistics store is unavailable")
	}
	err := s.queryRowContext(ctx, `SELECT value FROM health_request_stats WHERE name='requests_total'`).Scan(&total)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, nil, fmt.Errorf("load lifetime health request count: %w", err)
	}
	start := now.UTC().Truncate(time.Hour).Add(-23 * time.Hour).Unix()
	rows, err := s.queryContext(ctx, `SELECT hour,count FROM health_request_buckets WHERE hour>=? ORDER BY hour`, start)
	if err != nil {
		return 0, nil, fmt.Errorf("load rolling health request counts: %w", err)
	}
	buckets = make(map[int64]int64)
	defer func() {
		if err := rows.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close rolling health request rows: %w", err))
		}
	}()
	for rows.Next() {
		var hour, count int64
		if err := rows.Scan(&hour, &count); err != nil {
			return 0, nil, fmt.Errorf("read rolling health request count: %w", err)
		}
		buckets[hour] = count
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("read rolling health request counts: %w", err)
	}
	return total, buckets, nil
}

// SaveHealthStats atomically persists bounded request counters outside the request path.
func (s *Store) SaveHealthStats(ctx context.Context, total int64, buckets map[int64]int64, now time.Time) error {
	if s == nil || total < 0 {
		return errors.New("health statistics store and non-negative total are required")
	}
	start := now.UTC().Truncate(time.Hour).Add(-23 * time.Hour).Unix()
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO health_request_stats(name,value) VALUES('requests_total',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, total); err != nil {
			return fmt.Errorf("save lifetime health request count: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM health_request_buckets WHERE hour<?`, start); err != nil {
			return fmt.Errorf("expire old health request counts: %w", err)
		}
		for hour, count := range buckets {
			if hour < start || count < 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO health_request_buckets(hour,count) VALUES(?,?) ON CONFLICT(hour) DO UPDATE SET count=excluded.count`, hour, count); err != nil {
				return fmt.Errorf("save rolling health request count: %w", err)
			}
		}
		return nil
	})
}

func OpenSQLite(path string, readers int) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("SQLite database path is required")
	}
	windowsPath := len(path) >= 3 && ((path[0] >= 'a' && path[0] <= 'z') || (path[0] >= 'A' && path[0] <= 'Z')) && path[1] == ':' && (path[2] == '/' || path[2] == '\\')
	parsed, parseErr := url.Parse(path)
	if parseErr != nil || parsed.Scheme != "" && !windowsPath {
		return nil, errors.New("SQLite open helper accepts a file path, not a URL")
	}
	var err error
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve SQLite database path: %w", err)
	}
	path = filepath.Clean(path)
	if readers < 1 {
		readers = 25
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return nil, err
	}
	urlPath := filepath.ToSlash(path)
	if runtime.GOOS == "windows" {
		urlPath = "/" + urlPath
	}
	baseURL := (&url.URL{Scheme: "file", Path: urlPath}).String()
	baseURL += "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	store := &Store{tokenLookupEnabled: true}
	observer := func(operation, table string, duration time.Duration, queryErr error) {
		store.observeDBQuery(operation, table, duration, queryErr)
		store.updateConnectionMetrics()
	}
	writeDB, err := openObservedSQLite(baseURL+"&_txlock=immediate", observer, store.captureSQLMutation)
	if err != nil {
		return nil, err
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)
	readDB, err := openObservedSQLite(baseURL+"&_pragma=query_only(1)", observer)
	if err != nil {
		_ = writeDB.Close()
		return nil, err
	}
	readDB.SetMaxOpenConns(readers)
	readDB.SetMaxIdleConns(min(readers, 5))
	readDB.SetConnMaxIdleTime(time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := writeDB.PingContext(ctx); err != nil {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, fmt.Errorf("database ping failed: %w", err)
	}
	var journalMode string
	if err := writeDB.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil || !strings.EqualFold(journalMode, "wal") {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, fmt.Errorf("SQLite WAL mode unavailable for %s: %s (%v)", path, journalMode, err)
	}
	store.writeDB, store.readDB = writeDB, readDB
	if err := store.EnsureSchema(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) EnsureSchema(ctx context.Context) error {
	if err := s.Write(ctx, func(tx *sql.Tx) error {
		for _, statement := range createStatements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("ensure database schema: %w", err)
			}
		}
		if s.dialect == "mysql" {
			columns, err := tableColumns(ctx, tx, "api_tokens")
			if err != nil {
				return err
			}
			if !columns["active_primary_owner_id"] {
				_, err := tx.ExecContext(ctx, `ALTER TABLE api_tokens ADD COLUMN active_primary_owner_id VARCHAR(64) GENERATED ALWAYS AS (CASE WHEN kind='primary' AND revoked_at IS NULL THEN CAST(owner_id AS CHAR(64)) ELSE NULL END) STORED`)
				if err != nil && !strings.Contains(err.Error(), "1060") && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					return fmt.Errorf("ensure active primary token index column: %w", err)
				}
			}
		}
		if err := migrateSchedulerColumns(ctx, tx); err != nil {
			return err
		}
		if err := migrateRateLimits(ctx, tx); err != nil {
			return err
		}
		if err := migrateSchedulerRetries(ctx, tx); err != nil {
			return err
		}
		if err := migrateTokenIDs(ctx, tx, s.dialect); err != nil {
			return err
		}
		if err := migrateTokenScopes(ctx, tx); err != nil {
			return err
		}
		if err := migrateSecurityReportLanguage(ctx, tx); err != nil {
			return err
		}
		if err := validateSchema(ctx, tx, s); err != nil {
			return err
		}
		for _, statement := range indexStatements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				if s.dialect == "mysql" && (strings.Contains(err.Error(), "1061") || strings.Contains(strings.ToLower(err.Error()), "duplicate key name")) {
					continue
				}
				return fmt.Errorf("ensure database index: %w", err)
			}
		}
		return nil
	}); err != nil {
		var anomaly *IntegrityAnomaly
		if errors.As(err, &anomaly) {
			s.setIntegrityDetail(anomaly)
			s.notifyIntegrityAnomaly()
		}
		return err
	}
	rows, err := s.queryContext(ctx, `PRAGMA table_info(api_tokens)`)
	if err != nil {
		return fmt.Errorf("inspect api_tokens ID column: %w", err)
	}
	s.tokenIDColumn = "id"
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read api_tokens ID column: %w", err)
		}
		if name == "id" && strings.EqualFold(kind, "INTEGER") {
			s.tokenIDColumn = "public_id"
			break
		}
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close api_tokens schema rows: %w", err)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return nil
}

func (s *Store) tokenIDColumnName() string {
	if s != nil && s.tokenIDColumn == "public_id" {
		return "public_id"
	}
	return "id"
}

func (s *Store) ReadDB() *sql.DB { return s.readDB }

// DatabaseSyncing reports whether mirror reconciliation is temporarily rejecting writes.
func (s *Store) DatabaseSyncing() bool {
	if s == nil || s.cache == nil {
		return false
	}
	_, syncing := s.cache.Status()
	return syncing
}

// DatabaseDegraded reports whether reads and writes are routed through the local mirror.
func (s *Store) DatabaseDegraded() bool {
	if s == nil || s.cache == nil {
		return false
	}
	degraded, _ := s.cache.Status()
	return degraded
}

func (s *Store) SetDatabaseMirrorEncryptionKey(key []byte) error {
	if s == nil || s.cache == nil {
		return errors.New("database mirror is unavailable")
	}
	return s.cache.SetEncryptionKey(key)
}

// AttachCache configures the optional local read replica for a remote store.
func (s *Store) AttachCache(cache *SQLiteCache) error {
	if s == nil || !s.remote || cache == nil {
		return errors.New("a remote store and local cache are required")
	}
	s.remoteReadDB = s.readDB
	s.cache = cache
	return nil
}

// SetReadOnly prevents writes when a cached snapshot is serving offline reads.
func (s *Store) SetReadOnly(readOnly bool) {
	if s != nil {
		s.readOnly = readOnly
	}
}

// Probe verifies both database handles with bounded, read-only queries.
func (s *Store) Probe(ctx context.Context) error {
	if s == nil || s.writeDB == nil || s.readDB == nil {
		return errors.New("database handles are unavailable")
	}
	for _, handle := range []*sql.DB{s.writeDB, s.readDB} {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var value int
		err := handle.QueryRowContext(probeCtx, "SELECT 1").Scan(&value)
		cancel()
		if err != nil {
			s.updateConnectionMetrics()
			return fmt.Errorf("database probe failed: %w", err)
		}
		if value != 1 {
			return errors.New("database probe returned an unexpected result")
		}
	}
	s.updateConnectionMetrics()
	return nil
}

// InstallationSecret returns the persistent random secret used for instance-scoped security identifiers.
func (s *Store) InstallationSecret(ctx context.Context) ([]byte, error) {
	if !s.DatabaseDegraded() {
		if err := s.EnsureSecuritySecrets(ctx, false, time.Now().UTC()); err != nil {
			return nil, fmt.Errorf("initialize security secrets: %w", err)
		}
	}
	var stored string
	if err := s.queryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='installation_secret'`).Scan(&stored); err != nil {
		return nil, fmt.Errorf("load installation secret: %w", err)
	}
	secret, err := base64.RawStdEncoding.DecodeString(stored)
	if err != nil || len(secret) != 32 {
		return nil, errors.New("stored installation secret is invalid")
	}
	return secret, nil
}

// AppSecret loads a persisted application setting from the private SQLite table.
func (s *Store) AppSecret(ctx context.Context, name string) (string, error) {
	if s == nil || s.readDB == nil || name == "" {
		return "", errors.New("application secret name and store are required")
	}
	var value string
	err := s.queryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, name).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("load application setting: %w", err)
	}
	return value, nil
}

// SetAppSecret persists a private application setting without exposing it in logs.
func (s *Store) SetAppSecret(ctx context.Context, name, value string) error {
	if s == nil || name == "" {
		return errors.New("application secret name and store are required")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, name, value, time.Now().UTC().Format(time.RFC3339Nano))
		return err
	})
}

// DeleteAppSecret removes a server-managed setting without exposing its value.
func (s *Store) DeleteAppSecret(ctx context.Context, name string) error {
	if s == nil || name == "" {
		return errors.New("application secret name and store are required")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name=?`, name)
		return err
	})
}

func (s *Store) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	if s == nil || s.readOnly {
		return ErrReadOnly
	}
	if s.integrityAnomaly.Load() {
		return ErrIntegrityAnomaly
	}
	if s.cache != nil {
		degraded, syncing := s.cache.Status()
		if syncing {
			return ErrDatabaseSyncing
		}
		if s.remote && degraded {
			return s.writeMirrorJournal(ctx, fn)
		}
	}
	s.writeMu.Lock()
	var anomalyDetected bool
	defer func() {
		if anomalyDetected {
			s.notifyIntegrityAnomaly()
		}
	}()
	defer s.writeMu.Unlock()
	if s.integrityAnomaly.Load() {
		return ErrIntegrityAnomaly
	}
	timeout := 10 * time.Second
	if s.remote {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		s.startWriteCapture()
		err = s.writeOnce(ctx, fn)
		mutations, _, captureFailed := s.finishWriteCapture(err == nil)
		if anomaly := sqliteIntegrityAnomaly(err); anomaly != nil {
			s.setIntegrityDetail(anomaly)
			anomalyDetected = true
			s.updateConnectionMetrics()
			return anomaly
		}
		if !isBusy(err) {
			if err != nil && s.remote && s.cache != nil && isDatabaseConnectionFailure(err) {
				ready, snapshotErr := s.cache.HasSnapshot(ctx)
				if snapshotErr != nil || !ready {
					return err
				}
				s.cache.SetDegradedError(err)
				fallbackErr := s.writeMirrorJournal(ctx, fn)
				if fallbackErr == nil {
					s.updateConnectionMetrics()
					return nil
				}
				return errors.Join(err, fmt.Errorf("local database mirror write failed: %w", fallbackErr))
			}
			if err == nil && s.cache != nil {
				if captureFailed {
					writeCtx, writeCancel := context.WithTimeout(ctx, 10*time.Second)
					if syncErr := s.cache.Sync(writeCtx, s); syncErr != nil {
						s.cache.MarkDirty()
					}
					writeCancel()
				} else if len(mutations) > 0 {
					writeCtx, writeCancel := context.WithTimeout(ctx, 10*time.Second)
					if updateErr := s.cache.ApplyMutations(writeCtx, s, mutations); updateErr != nil {
						if invalidateErr := s.cache.InvalidateMutations(writeCtx, mutations); invalidateErr != nil {
							s.cache.MarkDirty()
						}
						log.Printf("WARN: database cache row update failed after successful remote write; affected cached rows were invalidated where possible")
					}
					writeCancel()
				}
			}
			s.updateConnectionMetrics()
			return err
		}
		s.recordBusy()
		wait := time.Duration(25<<attempt)*time.Millisecond + time.Duration(rand.Intn(25))*time.Millisecond
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			s.updateConnectionMetrics()
			return ctx.Err()
		}
	}
	s.updateConnectionMetrics()
	return err
}

func isDatabaseConnectionFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) {
		return true
	}
	var networkError net.Error
	if errors.As(err, &networkError) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{"connection", "connect", "transport", "unavailable", "timed out", "timeout", "no such host", "network is unreachable", "broken pipe", "unexpected eof", "server closed the connection", "dial tcp"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func (s *Store) writeMirrorJournal(ctx context.Context, fn func(*sql.Tx) error) error {
	cache := s.cache
	if cache == nil || cache.store == nil {
		return errors.New("local mirror is unavailable")
	}
	mirror := cache.store
	cache.mu.RLock()
	syncing := cache.syncing
	cache.mu.RUnlock()
	if syncing {
		return ErrDatabaseSyncing
	}
	mirror.writeMu.Lock()
	defer mirror.writeMu.Unlock()
	cache.mu.RLock()
	syncing = cache.syncing
	degraded := cache.degraded
	cache.mu.RUnlock()
	if syncing || !degraded {
		return ErrDatabaseSyncing
	}
	previousRemote := mirror.remote
	mirror.remote = true
	defer func() { mirror.remote = previousRemote }()
	mirror.startWriteCapture()
	tx, err := mirror.writeDB.BeginTx(ctx, nil)
	if err != nil {
		_, _, _ = mirror.finishWriteCapture(false)
		return err
	}
	rollback := func(cause error) error { _ = tx.Rollback(); _, _, _ = mirror.finishWriteCapture(false); return cause }
	if err = fn(tx); err != nil {
		return rollback(err)
	}
	mutations, pendingWrites, captureFailed := mirror.finishWriteCapture(true)
	if captureFailed || len(mutations) == 0 {
		return rollback(fmt.Errorf("mirror could not capture every changed row (mutations=%d pending=%d capture_failed=%t reason=%s)", len(mutations), len(pendingWrites), captureFailed, mirror.captureFailure))
	}
	for _, mutation := range mutations {
		if mutation.table == "app_secrets" {
			return rollback(ErrSecretRotationWhileDegraded)
		}
		var pending *pendingMutation
		for i := range pendingWrites {
			if pendingWrites[i].table == mutation.table {
				for _, key := range pendingWrites[i].keys {
					if cacheValueString(key) == cacheValueString(mutation.value) {
						pending = &pendingWrites[i]
						break
					}
				}
				if pending != nil {
					break
				}
			}
		}
		if pending == nil {
			ownerCascade := mutation.table == "api_tokens"
			for i := range pendingWrites {
				if pendingWrites[i].table == "owners" {
					operation, _ := mutationTarget(pendingWrites[i].query)
					if operation == "delete" {
						ownerCascade = true
						break
					}
				}
			}
			if ownerCascade {
				continue
			}
			return rollback(fmt.Errorf("mirror write is missing its before-image for table %s", mutation.table))
		}
		rowData := map[string]any{}
		base := pending.baseRows[cacheValueString(mutation.value)]
		operation, _ := mutationTarget(pending.query)
		if operation == "insert" && !pending.insert {
			operation = "update"
		}
		var raw []byte
		if operation != "delete" {
			columns, err := listTableColumnNames(ctx, tx, mutation.table)
			if err != nil {
				return rollback(err)
			}
			values := make([]any, len(columns))
			destinations := make([]any, len(columns))
			for i := range values {
				destinations[i] = &values[i]
			}
			if err := tx.QueryRowContext(ctx, `SELECT `+quotedCacheColumns(columns)+` FROM `+quoteCacheIdentifier(mutation.table)+` WHERE `+quoteCacheIdentifier(mutation.key)+`=?`, mutation.value).Scan(destinations...); err != nil {
				return rollback(err)
			}
			for i, column := range columns {
				rowData[column] = values[i]
			}
			raw, err = json.Marshal(rowData)
			if err != nil {
				return rollback(err)
			}
		}
		baseRaw, err := json.Marshal(base)
		if err != nil {
			return rollback(err)
		}
		baseUpdated := sql.NullString{}
		if value, ok := base["updated_at"]; ok && value != nil {
			baseUpdated = sql.NullString{String: cacheValueString(value), Valid: true}
		}
		if err := cache.AppendJournal(ctx, tx, mutation.table, cacheValueString(mutation.value), operation, raw, baseRaw, baseUpdated, time.Now().UTC()); err != nil {
			return rollback(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (s *Store) startWriteCapture() {
	s.captureMu.Lock()
	s.captureActive = true
	s.captureFailed = false
	s.captureFailure = ""
	s.captured = nil
	s.pending = nil
	s.completed = nil
	s.captureMu.Unlock()
}

func (s *Store) finishWriteCapture(committed bool) ([]cacheMutation, []pendingMutation, bool) {
	s.captureMu.Lock()
	defer s.captureMu.Unlock()
	s.captureActive = false
	mutations, pending, failed := s.captured, s.completed, s.captureFailed
	s.captured, s.pending, s.completed = nil, nil, nil
	if !committed {
		return nil, nil, false
	}
	return mutations, pending, failed
}

func (s *Store) captureSQLMutation(conn driver.Conn, query string, args []driver.NamedValue, result driver.Result, execErr error, before bool) {
	if s == nil || !s.remote {
		return
	}
	s.captureMu.Lock()
	defer s.captureMu.Unlock()
	if !s.captureActive {
		return
	}
	operation, rawTable := mutationTarget(query)
	if operation == "" {
		return
	}
	table := strings.TrimPrefix(strings.ToLower(rawTable), "srv_")
	keyColumn := ""
	for _, candidate := range cacheTables {
		if candidate.name == table {
			keyColumn = candidate.key
			break
		}
	}
	if keyColumn == "" {
		return
	}
	if before {
		pending := pendingMutation{query: query, table: table, key: keyColumn, insert: operation == "insert", args: namedValues(args)}
		switch operation {
		case "update", "delete":
			keys, err := selectMutationKeys(conn, query, args, rawTable, keyColumn, operation)
			if err != nil {
				s.captureFailed = true
				s.captureFailure = "could not read changed row keys"
			} else {
				pending.keys = keys
				pending.baseRows = make(map[string]map[string]any, len(keys))
				for _, key := range keys {
					columns, columnErr := queryDriverTableColumns(conn, rawTable)
					if columnErr != nil {
						s.captureFailed = true
						s.captureFailure = "could not inspect changed table columns"
						continue
					}
					query := `SELECT ` + quotedCacheColumns(columns) + ` FROM ` + quoteCacheIdentifier(rawTable) + ` WHERE ` + quoteCacheIdentifier(keyColumn) + `=?`
					row, readErr := queryDriverRow(conn, query, []driver.NamedValue{{Ordinal: 1, Value: key}})
					if readErr != nil {
						s.captureFailed = true
						s.captureFailure = "could not read changed row before-image"
					} else {
						pending.baseRows[cacheValueString(key)] = row
					}
				}
			}
		case "insert":
			if key, found := insertKey(query, keyColumn, args); found {
				columns, columnErr := queryDriverTableColumns(conn, rawTable)
				if columnErr != nil {
					s.captureFailed = true
					s.captureFailure = "could not inspect inserted table columns"
					break
				}
				selectQuery := `SELECT ` + quotedCacheColumns(columns) + ` FROM ` + quoteCacheIdentifier(rawTable) + ` WHERE ` + quoteCacheIdentifier(keyColumn) + `=?`
				row, readErr := queryDriverRow(conn, selectQuery, []driver.NamedValue{{Ordinal: 1, Value: key}})
				if readErr != nil && !errors.Is(readErr, sql.ErrNoRows) && !errors.Is(readErr, io.EOF) {
					s.captureFailed = true
					s.captureFailure = "could not read inserted row before-image"
				} else if len(row) > 0 {
					pending.insert = false
					pending.keys = []any{key}
					pending.baseRows = map[string]map[string]any{cacheValueString(key): row}
				}
			}
		}
		if operation == "delete" && table == "owners" {
			for _, ownerID := range pending.keys {
				tokenKeys, err := selectRowsByForeignKey(conn, "srv_api_tokens", "owner_id", ownerID, "id")
				if err != nil {
					s.captureFailed = true
					s.captureFailure = "could not read deleted owner token keys"
				} else {
					for _, tokenID := range tokenKeys {
						pending.related = append(pending.related, cacheMutation{table: "api_tokens", key: "id", value: tokenID})
					}
				}
			}
		}
		s.pending = append(s.pending, pending)
		return
	}
	index := -1
	for i := len(s.pending) - 1; i >= 0; i-- {
		if s.pending[i].query == query {
			index = i
			break
		}
	}
	if index < 0 {
		s.captureFailed = true
		s.captureFailure = "mutation completion did not match a pending statement"
		return
	}
	pending := s.pending[index]
	s.pending = append(s.pending[:index], s.pending[index+1:]...)
	if execErr != nil {
		return
	}
	if pending.insert {
		key, found := insertKey(query, pending.key, args)
		if !found && result != nil {
			if lastID, err := result.LastInsertId(); err == nil && lastID > 0 {
				key, found = lastID, true
			}
		}
		if !found {
			if lastIDs, err := queryDriverKeys(conn, `SELECT last_insert_rowid()`, nil); err == nil && len(lastIDs) == 1 {
				key, found = lastIDs[0], true
			}
		}
		if !found {
			s.captureFailed = true
			s.captureFailure = "inserted row key could not be determined"
			return
		}
		pending.keys = []any{key}
	}
	s.completed = append(s.completed, pending)
	s.captured = append(s.captured, pending.related...)
	for _, key := range pending.keys {
		s.captured = append(s.captured, cacheMutation{table: table, key: keyColumn, value: key})
	}
}

func queryDriverRow(conn driver.Conn, query string, args []driver.NamedValue) (result map[string]any, returnErr error) {
	querier, ok := conn.(driver.QueryerContext)
	if !ok {
		return nil, errors.New("database connection cannot read mutation before-image")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := querier.QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	defer func() { returnErr = errors.Join(returnErr, rows.Close()) }()
	names := rows.Columns()
	values := make([]driver.Value, len(names))
	if err := rows.Next(values); err != nil {
		return nil, err
	}
	result = make(map[string]any, len(names))
	for i, name := range names {
		result[name] = values[i]
	}
	return result, nil
}

func queryDriverTableColumns(conn driver.Conn, table string) (columns []string, returnErr error) {
	table = strings.TrimPrefix(table, "srv_")
	if !cacheIdentifierPattern.MatchString(table) {
		return nil, errors.New("invalid database mutation table")
	}
	querier, ok := conn.(driver.QueryerContext)
	if !ok {
		return nil, errors.New("database connection cannot inspect mutation columns")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := querier.QueryContext(ctx, `PRAGMA table_info(`+quoteCacheIdentifier(table)+`)`, nil)
	if err != nil {
		return nil, err
	}
	defer func() { returnErr = errors.Join(returnErr, rows.Close()) }()
	values := make([]driver.Value, len(rows.Columns()))
	for {
		if err := rows.Next(values); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if len(values) < 2 {
			return nil, errors.New("database mutation schema row is incomplete")
		}
		name, ok := values[1].(string)
		if !ok || !cacheIdentifierPattern.MatchString(name) {
			return nil, errors.New("database mutation schema has an invalid column")
		}
		columns = append(columns, name)
	}
	if len(columns) == 0 {
		return nil, errors.New("database mutation table has no columns")
	}
	return columns, nil
}

func mutationTarget(query string) (string, string) {
	matches := mutationHeader.FindStringSubmatch(query)
	if len(matches) != 3 {
		return "", ""
	}
	statement := strings.ToLower(strings.TrimSpace(matches[1]))
	switch {
	case strings.HasPrefix(statement, "insert"), strings.HasPrefix(statement, "replace"):
		return "insert", strings.Trim(matches[2], "\"`[]")
	case statement == "update":
		return "update", strings.Trim(matches[2], "\"`[]")
	case statement == "delete from":
		return "delete", strings.Trim(matches[2], "\"`[]")
	default:
		return "", ""
	}
}

func namedValues(values []driver.NamedValue) []any {
	result := make([]any, len(values))
	for i, value := range values {
		result[i] = value.Value
	}
	return result
}

func insertKey(query, keyColumn string, args []driver.NamedValue) (any, bool) {
	lower := strings.ToLower(query)
	tableEnd := strings.Index(lower, "(")
	if tableEnd < 0 {
		return nil, false
	}
	columnsEnd := strings.Index(lower[tableEnd+1:], ")")
	if columnsEnd < 0 {
		return nil, false
	}
	columns := strings.Split(query[tableEnd+1:tableEnd+1+columnsEnd], ",")
	for index, column := range columns {
		if strings.EqualFold(strings.TrimSpace(strings.Trim(column, "\"`[]")), keyColumn) && index < len(args) {
			return args[index].Value, true
		}
	}
	return nil, false
}

func selectMutationKeys(conn driver.Conn, query string, args []driver.NamedValue, table, keyColumn, operation string) ([]any, error) {
	lower := strings.ToLower(query)
	whereIndex := strings.Index(lower, " where ")
	statement := `SELECT ` + keyColumn + ` FROM ` + table
	whereArgs := args
	if whereIndex >= 0 {
		where := strings.TrimSpace(query[whereIndex+7:])
		if returning := strings.Index(strings.ToLower(where), " returning "); returning >= 0 {
			where = strings.TrimSpace(where[:returning])
		}
		statement += " WHERE " + where
		if operation == "update" {
			setIndex := strings.Index(lower, " set ")
			if setIndex < 0 || setIndex > whereIndex {
				return nil, errors.New("unrecognized update statement")
			}
			setParams := countSQLParameters(query[setIndex+5 : whereIndex])
			if setParams > len(args) {
				return nil, errors.New("invalid update parameter count")
			}
			whereArgs = args[setParams:]
		}
	} else if operation == "update" && strings.Contains(lower, " set ") {
		return nil, errors.New("unbounded update cannot be captured")
	}
	return queryDriverKeys(conn, statement, whereArgs)
}

func selectRowsByForeignKey(conn driver.Conn, table, foreignKey string, value any, key string) ([]any, error) {
	return queryDriverKeys(conn, `SELECT `+key+` FROM `+table+` WHERE `+foreignKey+`=?`, []driver.NamedValue{{Ordinal: 1, Value: value}})
}

func queryDriverKeys(conn driver.Conn, query string, args []driver.NamedValue) (keys []any, returnErr error) {
	querier, ok := conn.(driver.QueryerContext)
	if !ok {
		return nil, errors.New("database connection cannot query mutation keys")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := querier.QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	keys = []any{}
	defer func() {
		if err := rows.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close mutation key rows: %w", err))
		}
	}()
	for {
		values := make([]driver.Value, 1)
		err := rows.Next(values)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		keys = append(keys, values[0])
	}
	return keys, nil
}

func countSQLParameters(query string) int {
	count := 0
	var quote byte
	for i := 0; i < len(query); i++ {
		if quote != 0 {
			if query[i] == quote {
				if i+1 < len(query) && query[i+1] == quote {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		if query[i] == '-' && i+1 < len(query) && query[i+1] == '-' {
			for i < len(query) && query[i] != '\n' {
				i++
			}
			continue
		}
		if query[i] == '/' && i+1 < len(query) && query[i+1] == '*' {
			i += 2
			for i+1 < len(query) && (query[i] != '*' || query[i+1] != '/') {
				i++
			}
			i++
			continue
		}
		switch query[i] {
		case '\'', '"', '`':
			quote = query[i]
		case '?':
			count++
		}
	}
	return count
}

func (s *Store) writeOnce(ctx context.Context, fn func(*sql.Tx) error) (result error) {
	started := time.Now()
	tx, err := s.writeDB.BeginTx(ctx, nil)
	wait := time.Since(started)
	s.observeWriteWait(wait)
	if wait > time.Second {
		log.Printf("WARN db.busy wait_ms=%d caller=database.Write", wait.Milliseconds())
	}
	if err != nil {
		return err
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			result = errors.Join(result, fmt.Errorf("rollback transaction: %w", rollbackErr))
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func isBusy(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "SQLITE_BUSY") || strings.Contains(err.Error(), "SQLITE_LOCKED") || strings.Contains(err.Error(), "database is locked") || strings.Contains(err.Error(), "40001") || strings.Contains(err.Error(), "1213") || strings.Contains(err.Error(), "1205"))
}

func (s *Store) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rateLimitErr := s.stopRateLimitSnapshotFlush()
	activityErr := s.FlushOwnerActivity(ctx)
	var checkpointErr error
	if !s.remote {
		_, checkpointErr = s.writeDB.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	}
	readErr := s.readDB.Close()
	writeErr := s.writeDB.Close()
	return errors.Join(rateLimitErr, activityErr, checkpointErr, readErr, writeErr)
}
