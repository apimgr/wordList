package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// v1.0.0 - Migrate scheduler columns to their canonical names and required fields.
func migrateSchedulerColumns(ctx context.Context, tx *sql.Tx) error {
	taskColumns, err := tableColumns(ctx, tx, "scheduler_tasks")
	if err != nil {
		return err
	}
	if taskColumns["task_id"] && !taskColumns["id"] {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scheduler_tasks RENAME COLUMN task_id TO id`); err != nil {
			return fmt.Errorf("rename scheduler_tasks.task_id to id: %w", err)
		}
	}
	if taskColumns["task_name"] && !taskColumns["name"] {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scheduler_tasks RENAME COLUMN task_name TO name`); err != nil {
			return fmt.Errorf("rename scheduler_tasks.task_name to name: %w", err)
		}
	}
	taskColumns, err = tableColumns(ctx, tx, "scheduler_tasks")
	if err != nil {
		return err
	}
	for _, column := range []struct{ name, definition string }{
		{"locked_by", "TEXT"},
		{"locked_at", "INTEGER"},
	} {
		if taskColumns[column.name] {
			continue
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scheduler_tasks ADD COLUMN `+column.name+` `+column.definition); err != nil {
			return fmt.Errorf("add scheduler_tasks.%s: %w", column.name, err)
		}
	}

	historyColumns, err := tableColumns(ctx, tx, "scheduler_history")
	if err != nil {
		return err
	}
	if historyColumns["ran_at"] && !historyColumns["started_at"] {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scheduler_history RENAME COLUMN ran_at TO started_at`); err != nil {
			return fmt.Errorf("rename scheduler_history.ran_at to started_at: %w", err)
		}
	}
	historyColumns, err = tableColumns(ctx, tx, "scheduler_history")
	if err != nil {
		return err
	}
	if !historyColumns["finished_at"] {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE scheduler_history ADD COLUMN finished_at INTEGER`); err != nil {
			return fmt.Errorf("add scheduler_history.finished_at: %w", err)
		}
	}
	return nil
}

func tableColumns(ctx context.Context, tx *sql.Tx, table string) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return nil, fmt.Errorf("inspect %s columns: %w", table, err)
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return columns, nil
}

// v1.0.0 - Persist the canonical locale used for security-report emails.
func migrateSecurityReportLanguage(ctx context.Context, tx *sql.Tx) error {
	columns, err := tableColumns(ctx, tx, "security_reports")
	if err != nil {
		return err
	}
	if columns["researcher_language"] {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE security_reports ADD COLUMN researcher_language VARCHAR(255) NOT NULL DEFAULT 'en'`); err != nil {
		return fmt.Errorf("add security_reports.researcher_language: %w", err)
	}
	return nil
}

// v1.0.0 - Add the previous counter required by sliding-window rate limits.
func migrateRateLimits(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(rate_limits)`)
	if err != nil {
		return err
	}
	prevCountExists := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "prev_count" {
			prevCountExists = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if prevCountExists {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE rate_limits ADD COLUMN prev_count INTEGER NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("migrate sliding-window rate limits: %w", err)
	}
	return nil
}

// v1.0.0 - Persist scheduler retry attempts across restarts.
func migrateSchedulerRetries(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(scheduler_tasks)`)
	if err != nil {
		return err
	}
	retryCountExists := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "retry_count" {
			retryCountExists = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if retryCountExists {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE scheduler_tasks ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("migrate scheduler retry state: %w", err)
	}
	return nil
}

func migrateTokenIDs(ctx context.Context, tx *sql.Tx, dialect string) error {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(api_tokens)`)
	if err != nil {
		return err
	}
	idType := ""
	publicIDExists := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "id" {
			idType = strings.ToUpper(kind)
		}
		if name == "public_id" {
			publicIDExists = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if idType != "INTEGER" {
		return nil
	}
	if !publicIDExists {
		// v1.0.0 - Add the public UUID while preserving a legacy integer key.
		if _, err := tx.ExecContext(ctx, `ALTER TABLE api_tokens ADD COLUMN public_id TEXT`); err != nil {
			return fmt.Errorf("migrate api_tokens public_id: %w", err)
		}
	}
	rows, err = tx.QueryContext(ctx, `SELECT id FROM api_tokens WHERE public_id IS NULL OR public_id='' ORDER BY id`)
	if err != nil {
		return err
	}
	var oldIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		oldIDs = append(oldIDs, id)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, oldID := range oldIDs {
		id, err := randomUUID()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET public_id=? WHERE id=? AND (public_id IS NULL OR public_id='')`, id, oldID); err != nil {
			return fmt.Errorf("migrate api_tokens row %d public_id: %w", oldID, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_public_id ON api_tokens(public_id)`); err != nil && (dialect != "mysql" || (!strings.Contains(err.Error(), "1061") && !strings.Contains(strings.ToLower(err.Error()), "duplicate key name"))) {
		return fmt.Errorf("create api_tokens public_id index: %w", err)
	}
	return nil
}

// v1.0.0 - Add API token scopes and mark primary tokens global.
func migrateTokenScopes(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(api_tokens)`)
	if err != nil {
		return err
	}
	scopeExists := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "scope" {
			scopeExists = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !scopeExists {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE api_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'read-write' CHECK (scope IN ('read','read-write','global'))`); err != nil {
			return fmt.Errorf("migrate api token scopes: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET scope='global' WHERE kind='primary' AND scope<>'global'`); err != nil {
		return fmt.Errorf("migrate primary token scope: %w", err)
	}
	return nil
}
