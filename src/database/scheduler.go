package database

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

type SchedulerTaskState struct {
	ID         string
	Schedule   string
	Found      bool
	Enabled    bool
	LastRun    time.Time
	NextRun    time.Time
	LastStatus string
	LastError  string
	RunCount   int64
	FailCount  int64
	RetryCount int
	LockedBy   string
	LockedAt   time.Time
}

type SchedulerHistoryEntry struct {
	StartedAt  time.Time
	FinishedAt time.Time
	Status     string
	Error      string
	Duration   time.Duration
}

func (s *Store) SchedulerTasks() ([]SchedulerTaskState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := s.queryContext(ctx, `SELECT id,schedule,enabled,last_run,next_run,COALESCE(last_status,''),COALESCE(last_error,''),run_count,fail_count,retry_count,COALESCE(locked_by,''),locked_at FROM scheduler_tasks ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var tasks []SchedulerTaskState
	for rows.Next() {
		var state SchedulerTaskState
		var enabled int
		var lastRun, nextRun, lockedAt sql.NullInt64
		if err := rows.Scan(&state.ID, &state.Schedule, &enabled, &lastRun, &nextRun, &state.LastStatus, &state.LastError, &state.RunCount, &state.FailCount, &state.RetryCount, &state.LockedBy, &lockedAt); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		state.Found = true
		state.Enabled = enabled != 0
		if lastRun.Valid {
			state.LastRun = time.Unix(lastRun.Int64, 0).UTC()
		}
		if nextRun.Valid {
			state.NextRun = time.Unix(nextRun.Int64, 0).UTC()
		}
		if lockedAt.Valid {
			state.LockedAt = time.Unix(lockedAt.Int64, 0).UTC()
		}
		tasks = append(tasks, state)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return tasks, nil
}

func (s *Store) LoadSchedulerTask(id string) (SchedulerTaskState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var state SchedulerTaskState
	var enabled int
	var lastRun, nextRun sql.NullInt64
	var lockedAt sql.NullInt64
	err := s.queryRowContext(ctx, `SELECT schedule,enabled,last_run,next_run,COALESCE(last_status,''),COALESCE(last_error,''),run_count,fail_count,retry_count,COALESCE(locked_by,''),locked_at FROM scheduler_tasks WHERE id=?`, id).Scan(&state.Schedule, &enabled, &lastRun, &nextRun, &state.LastStatus, &state.LastError, &state.RunCount, &state.FailCount, &state.RetryCount, &state.LockedBy, &lockedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	state.Found = true
	state.Enabled = enabled != 0
	if lastRun.Valid {
		state.LastRun = time.Unix(lastRun.Int64, 0).UTC()
	}
	if nextRun.Valid {
		state.NextRun = time.Unix(nextRun.Int64, 0).UTC()
	}
	if lockedAt.Valid {
		state.LockedAt = time.Unix(lockedAt.Int64, 0).UTC()
	}
	return state, nil
}

func (s *Store) SchedulerHistory(id string, limit int) ([]SchedulerHistoryEntry, error) {
	if limit < 1 || limit > 1000 {
		limit = 50
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := s.queryContext(ctx, `SELECT started_at,finished_at,status,COALESCE(error,''),COALESCE(duration_ms,0) FROM scheduler_history WHERE task_id=? ORDER BY started_at DESC,id DESC LIMIT ?`, id, limit)
	if err != nil {
		return nil, err
	}
	entries := make([]SchedulerHistoryEntry, 0)
	for rows.Next() {
		var entry SchedulerHistoryEntry
		var started int64
		var finished sql.NullInt64
		var duration int64
		if err := rows.Scan(&started, &finished, &entry.Status, &entry.Error, &duration); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		entry.StartedAt = time.Unix(started, 0).UTC()
		if finished.Valid {
			entry.FinishedAt = time.Unix(finished.Int64, 0).UTC()
		}
		entry.Duration = time.Duration(duration) * time.Millisecond
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *Store) SaveSchedulerTask(id string, interval time.Duration, enabled bool, nextRun time.Time) error {
	return s.SaveSchedulerTaskSchedule(id, "@every "+interval.String(), enabled, nextRun)
}

func (s *Store) SaveSchedulerTaskSchedule(id, schedule string, enabled bool, nextRun time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	value := 0
	if enabled {
		value = 1
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO scheduler_tasks(id,name,enabled,schedule,next_run) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,enabled=excluded.enabled,schedule=excluded.schedule,next_run=excluded.next_run`, id, id, value, schedule, nextRun.UTC().Unix())
		return err
	})
}

func (s *Store) AcquireSchedulerTaskLock(id, holder string, now time.Time, lease time.Duration) (bool, error) {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(holder) == "" {
		return false, errors.New("scheduler task ID and lock holder are required")
	}
	if lease < time.Minute {
		lease = time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	acquired := false
	now = now.UTC().Truncate(time.Second)
	cutoff := now.Add(-lease).Unix()
	err := s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status=CASE WHEN last_status='running' THEN 'interrupted' ELSE last_status END,locked_by=?,locked_at=? WHERE id=? AND (locked_by IS NULL OR locked_by=? OR (locked_at IS NOT NULL AND locked_at<?))`, holder, now.Unix(), id, holder, cutoff)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed == 0 {
			return err
		}
		acquired = true
		if _, err := tx.ExecContext(ctx, `UPDATE scheduler_history SET finished_at=?,status='interrupted' WHERE task_id=? AND status='running'`, now.Unix(), id); err != nil {
			return err
		}
		return nil
	})
	return acquired, err
}

func (s *Store) RecoverSchedulerTask(id, nodeID, staleHolder string, now time.Time, lease time.Duration) (bool, error) {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(nodeID) == "" {
		return false, errors.New("scheduler task ID and node ID are required")
	}
	if lease < time.Minute {
		lease = time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	now = now.UTC().Truncate(time.Second)
	cutoff := now.Add(-lease).Unix()
	recovered := false
	err := s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status='interrupted',locked_by=NULL,locked_at=NULL WHERE id=? AND last_status='running' AND (locked_by IS NULL OR locked_by=? OR (locked_at IS NOT NULL AND locked_at<?) OR (?<>'' AND locked_by=?))`, id, nodeID, cutoff, staleHolder, staleHolder)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed == 0 {
			return err
		}
		recovered = true
		_, err = tx.ExecContext(ctx, `UPDATE scheduler_history SET finished_at=?,status='interrupted' WHERE task_id=? AND status='running'`, now.Unix(), id)
		return err
	})
	return recovered, err
}

func (s *Store) NormalizeSchedulerTaskStatus(id, nodeID, staleHolder string, now time.Time, lease time.Duration) (bool, error) {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(nodeID) == "" {
		return false, errors.New("scheduler task ID and node ID are required")
	}
	if lease < time.Minute {
		lease = time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	now = now.UTC().Truncate(time.Second)
	cutoff := now.Add(-lease).Unix()
	changed := false
	err := s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status='interrupted' WHERE id=? AND last_status IS NOT NULL AND last_status NOT IN ('success','failed','running','skipped','interrupted','retrying','pending','queued') AND (locked_by IS NULL OR locked_by=? OR (locked_at IS NOT NULL AND locked_at<?) OR (?<>'' AND locked_by=?))`, id, nodeID, cutoff, staleHolder, staleHolder)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		changed = count > 0
		return err
	})
	return changed, err
}

func (s *Store) ReleaseSchedulerTaskLock(id, holder string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET locked_by=NULL,locked_at=NULL WHERE id=? AND locked_by=?`, id, holder)
		return err
	})
}

func (s *Store) StartSchedulerTask(id, holder string, started time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status='running',last_error=NULL WHERE id=? AND locked_by=?`, id, holder)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return errors.New("scheduler task lock was not acquired")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO scheduler_history(task_id,started_at,status) VALUES(?,?,'running')`, id, started.UTC().Unix())
		return err
	})
}

func (s *Store) FinishSchedulerTask(id, holder string, started, finished time.Time, taskErr error, status string, retryCount int, nextRun time.Time, runCount, failCount int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var lastError any
	if taskErr != nil {
		lastError = taskErr.Error()
	}
	duration := finished.Sub(started).Milliseconds()
	return s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_run=?,next_run=?,last_status=?,last_error=CASE WHEN ?='interrupted' THEN last_error ELSE ? END,run_count=?,fail_count=?,retry_count=?,locked_by=NULL,locked_at=NULL WHERE id=? AND last_status='running' AND locked_by=?`, finished.UTC().Unix(), nextRun.UTC().Unix(), status, status, lastError, runCount, failCount, retryCount, id, holder)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return errors.New("scheduler task lock was lost before finish")
		}
		_, err = tx.ExecContext(ctx, `UPDATE scheduler_history SET finished_at=?,status=?,error=?,duration_ms=? WHERE id=(SELECT id FROM scheduler_history WHERE task_id=? AND started_at=? AND status='running' ORDER BY id DESC LIMIT 1)`, finished.UTC().Unix(), status, lastError, duration, id, started.UTC().Unix())
		return err
	})
}

func (s *Store) InterruptSchedulerTask(id, holder string, at time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status='interrupted',locked_by=NULL,locked_at=NULL WHERE id=? AND last_status='running' AND locked_by=?`, id, holder)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil || updated == 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE scheduler_history SET finished_at=?,status='interrupted' WHERE id=(SELECT id FROM scheduler_history WHERE task_id=? AND status='running' ORDER BY id DESC LIMIT 1)`, at.UTC().Unix(), id)
		return err
	})
}
