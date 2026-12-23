package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

var standardDataTables = []string{
	"health_request_stats", "health_request_buckets", "rate_limits", "audit_log",
	"scheduler_tasks", "scheduler_history", "backups", "owners", "api_tokens",
	"ip_blocks", "security_reports", "security_thanks", "webhook_deliveries",
	"captcha_challenges", "token_view_nonces",
}

// HasStoredData reports whether the remote database contains application or
// generated-secret rows.
func (store *Store) HasStoredData(ctx context.Context) (bool, error) {
	state, err := store.InspectRestoreState(ctx)
	return state.HasData, err
}

type RestoreState struct {
	HasData            bool
	InstallationSecret string
	PGPFingerprint     string
}

// InspectRestoreState reads whole-database emptiness and live restore key
// material from one serialized remote transaction.
func (store *Store) InspectRestoreState(ctx context.Context) (RestoreState, error) {
	var state RestoreState
	if store == nil || !store.remote {
		return state, errors.New("remote database is required")
	}
	store.writeMu.Lock()
	defer store.writeMu.Unlock()
	tx, err := store.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return state, err
	}
	rollback := func(err error) (RestoreState, error) { _ = tx.Rollback(); return state, err }
	for _, table := range append([]string{"app_secrets"}, standardDataTables...) {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil {
			return rollback(fmt.Errorf("inspect remote table %s: %w", table, err))
		}
		if count > 0 {
			state.HasData = true
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT name,value FROM app_secrets WHERE name IN ('installation_secret','pgp.fingerprint')`)
	if err != nil {
		return rollback(fmt.Errorf("read remote restore key material: %w", err))
	}
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			_ = rows.Close()
			return rollback(err)
		}
		switch name {
		case "installation_secret":
			state.InstallationSecret = value
		case "pgp.fingerprint":
			state.PGPFingerprint = value
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return rollback(err)
	}
	if err := rows.Close(); err != nil {
		return rollback(err)
	}
	if err := tx.Commit(); err != nil {
		return RestoreState{}, err
	}
	return state, nil
}

// RestoreAppSecretsIfAbsent preserves existing remote secrets and imports a
// backup's secrets only when the remote table has no rows.
func (store *Store) RestoreAppSecretsIfAbsent(ctx context.Context, values map[string]string) (bool, error) {
	if store == nil || !store.remote {
		return false, errors.New("remote database is required")
	}
	imported := false
	err := store.Write(ctx, func(tx *sql.Tx) error {
		for _, table := range append([]string{"app_secrets"}, standardDataTables...) {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil {
				return fmt.Errorf("inspect remote table %s before restoring secrets: %w", table, err)
			}
			if count != 0 {
				return nil
			}
		}
		for name, value := range values {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now')) ON CONFLICT(name) DO NOTHING`, name, value); err != nil {
				return err
			}
		}
		imported = true
		return nil
	})
	return err == nil && imported, err
}

// SeedFromSQLite copies a restored SQLite database into an empty remote
// database. Live remote data is never overwritten.
func (store *Store) SeedFromSQLite(ctx context.Context, path string) (seeded bool, returnErr error) {
	if store == nil || !store.remote {
		return false, errors.New("remote database is required")
	}
	if ctx == nil {
		return false, errors.New("remote database seed requires a context")
	}
	if err := lockStoreWrite(ctx, &store.writeMu); err != nil {
		return false, fmt.Errorf("wait to seed remote database: %w", err)
	}
	defer store.writeMu.Unlock()
	if store.readOnly {
		return false, ErrReadOnly
	}
	if store.integrityAnomaly.Load() {
		return false, ErrIntegrityAnomaly
	}
	source, err := sql.Open("sqlite", path)
	if err != nil {
		return false, err
	}
	defer func() {
		if err := source.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close restored SQLite source: %w", err))
		}
	}()
	tx, err := store.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	rollback := func(err error) (bool, error) { _ = tx.Rollback(); return false, err }
	for _, table := range append([]string{"app_secrets"}, standardDataTables...) {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil {
			return rollback(fmt.Errorf("inspect remote table %s before restore seeding: %w", table, err))
		}
		if count != 0 {
			_ = tx.Rollback()
			return false, nil
		}
	}
	for _, table := range append([]string{"app_secrets"}, standardDataTables...) {
		columns, err := listTableColumnNames(ctx, source, table)
		if err != nil {
			return rollback(fmt.Errorf("inspect restored table %s: %w", table, err))
		}
		rows, err := source.QueryContext(ctx, `SELECT `+quotedCacheColumns(columns)+` FROM `+quoteCacheIdentifier(table))
		if err != nil {
			return rollback(fmt.Errorf("read restored table %s: %w", table, err))
		}
		quoted := make([]string, len(columns))
		placeholders := make([]string, len(columns))
		for i, column := range columns {
			if !cacheIdentifierPattern.MatchString(column) {
				_ = rows.Close()
				return rollback(fmt.Errorf("invalid restored column in %s", table))
			}
			quoted[i], placeholders[i] = quoteCacheIdentifier(column), "?"
		}
		statement := `INSERT INTO ` + table + ` (` + strings.Join(quoted, ",") + ") VALUES (" + strings.Join(placeholders, ",") + ") ON CONFLICT DO NOTHING"
		for rows.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(columns))
			for i := range values {
				destinations[i] = &values[i]
			}
			if err := rows.Scan(destinations...); err != nil {
				_ = rows.Close()
				return rollback(fmt.Errorf("scan restored table %s: %w", table, err))
			}
			if _, err := tx.ExecContext(ctx, statement, values...); err != nil {
				_ = rows.Close()
				return rollback(fmt.Errorf("seed remote table %s: %w", table, err))
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return rollback(fmt.Errorf("read restored table %s: %w", table, err))
		}
		if err := rows.Close(); err != nil {
			return rollback(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit remote restore seed: %w", err)
	}
	return true, nil
}
