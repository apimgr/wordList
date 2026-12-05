package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestSchedulerLockWithUnknownHolderAndMissingTimestampIsNotStolen(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "scheduler-null-lock.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := store.SaveSchedulerTaskSchedule("owned", "@hourly", true, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE scheduler_tasks SET locked_by='remote-node',locked_at=NULL,last_status='running' WHERE id='owned'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	acquired, err := store.AcquireSchedulerTaskLock("owned", "local-node", now, time.Hour)
	if err != nil || acquired {
		t.Fatalf("acquire unknown holder with null timestamp = %t, %v; want false, nil", acquired, err)
	}
	recovered, err := store.RecoverSchedulerTask("owned", "local-node", "", now, time.Hour)
	if err != nil || recovered {
		t.Fatalf("recover unknown holder with null timestamp = %t, %v; want false, nil", recovered, err)
	}
	normalized, err := store.NormalizeSchedulerTaskStatus("owned", "local-node", "", now, time.Hour)
	if err != nil || normalized {
		t.Fatalf("normalize unknown holder with null timestamp = %t, %v; want false, nil", normalized, err)
	}
	state, err := store.LoadSchedulerTask("owned")
	if err != nil {
		t.Fatal(err)
	}
	if state.LockedBy != "remote-node" || state.LastStatus != "running" {
		t.Fatalf("live holder state changed: %#v", state)
	}
}

func TestSchedulerTaskLockExcludesLiveHolderAndRecoversExpiredLease(t *testing.T) {
	databasePath := filepath.Join(databaseTestDir(t), "db", "server.db")
	first, err := OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	second, err := OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	if err := first.SaveSchedulerTaskSchedule("daily", "0 2 * * *", true, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	acquired, err := first.AcquireSchedulerTaskLock("daily", "node-a", now, 10*time.Minute)
	if err != nil || !acquired {
		t.Fatalf("first lock acquisition = %v, %v; want true, nil", acquired, err)
	}
	if err := first.StartSchedulerTask("daily", "node-a", now); err != nil {
		t.Fatal(err)
	}
	acquired, err = second.AcquireSchedulerTaskLock("daily", "node-b", now.Add(time.Minute), 10*time.Minute)
	if err != nil || acquired {
		t.Fatalf("live lock acquisition = %v, %v; want false, nil", acquired, err)
	}
	staleAt := now.Add(11 * time.Minute)
	acquired, err = second.AcquireSchedulerTaskLock("daily", "node-b", staleAt, 10*time.Minute)
	if err != nil || !acquired {
		t.Fatalf("expired lock acquisition = %v, %v; want true, nil", acquired, err)
	}
	state, err := second.LoadSchedulerTask("daily")
	if err != nil {
		t.Fatal(err)
	}
	if state.LockedBy != "node-b" || state.LastStatus != "interrupted" {
		t.Fatalf("recovered task state = %#v; want node-b holding an interrupted task", state)
	}
	history, err := second.SchedulerHistory("daily", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].Status != "interrupted" || !history[0].FinishedAt.Equal(staleAt) {
		t.Fatalf("recovered history = %#v; want one interrupted run at %s", history, staleAt)
	}
}

func TestRecoverSchedulerTaskReclaimsDeadCLIHolderBeforeLeaseExpiry(t *testing.T) {
	databasePath := filepath.Join(databaseTestDir(t), "db", "server.db")
	store, err := OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := store.SaveSchedulerTaskSchedule("manual", "@daily", true, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	acquired, err := store.AcquireSchedulerTaskLock("manual", "cli:8421", now, 20*time.Minute)
	if err != nil || !acquired {
		t.Fatalf("acquire CLI lock: acquired=%t error=%v", acquired, err)
	}
	if err := store.StartSchedulerTask("manual", "cli:8421", now); err != nil {
		t.Fatal(err)
	}
	recovered, err := store.RecoverSchedulerTask("manual", "node-a", "cli:8421", now.Add(time.Minute), 20*time.Minute)
	if err != nil || !recovered {
		t.Fatalf("recover dead CLI holder: recovered=%t error=%v", recovered, err)
	}
	state, err := store.LoadSchedulerTask("manual")
	if err != nil {
		t.Fatal(err)
	}
	if state.LastStatus != "interrupted" || state.LockedBy != "" {
		t.Fatalf("recovered CLI task state = %#v", state)
	}
}

func TestFinishSchedulerTaskReleasesOnlyOwnedLock(t *testing.T) {
	databasePath := filepath.Join(databaseTestDir(t), "db", "server.db")
	store, err := OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Now().UTC().Truncate(time.Second)
	if err := store.SaveSchedulerTaskSchedule("cleanup", "@every 1h", true, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	acquired, err := store.AcquireSchedulerTaskLock("cleanup", "node-a", now, time.Hour)
	if err != nil || !acquired {
		t.Fatalf("lock acquisition = %v, %v; want true, nil", acquired, err)
	}
	if err := store.StartSchedulerTask("cleanup", "node-a", now); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishSchedulerTask("cleanup", "node-b", now, now.Add(time.Second), nil, "success", 0, now.Add(time.Hour), 1, 0); err == nil {
		t.Fatal("foreign holder finish unexpectedly succeeded")
	}
	state, err := store.LoadSchedulerTask("cleanup")
	if err != nil {
		t.Fatal(err)
	}
	if state.LockedBy != "node-a" || state.LastStatus != "running" {
		t.Fatalf("foreign lock was modified: %#v", state)
	}
	if err := store.FinishSchedulerTask("cleanup", "node-a", now, now.Add(time.Second), nil, "success", 0, now.Add(time.Hour), 1, 0); err != nil {
		t.Fatal(err)
	}
	state, err = store.LoadSchedulerTask("cleanup")
	if err != nil {
		t.Fatal(err)
	}
	if state.LockedBy != "" || state.LastStatus != "success" || state.RunCount != 1 {
		t.Fatalf("finished task state = %#v; want released successful task", state)
	}
}
