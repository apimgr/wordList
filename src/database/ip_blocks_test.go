package database

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestTemporaryIPBlockPersistsExtendsAndExpires(t *testing.T) {
	databasePath := filepath.Join(databaseTestDir(t), "server.db")
	store, err := OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	firstExpiry := now.Add(time.Hour)
	block, err := store.AddTemporaryIPBlock(ctx, "192.0.2.5", "request flood", now, firstExpiry)
	if err != nil {
		t.Fatal(err)
	}
	if block.Type != "temporary" || block.OffenseCount != 1 || !block.AutoBlocked || block.ExpiresAt == nil || !block.ExpiresAt.Equal(firstExpiry) {
		t.Fatalf("first temporary IP block = %#v", block)
	}
	secondExpiry := now.Add(2 * time.Hour)
	block, err = store.AddTemporaryIPBlock(ctx, "192.0.2.5", "request flood", now.Add(time.Minute), secondExpiry)
	if err != nil {
		t.Fatal(err)
	}
	if block.OffenseCount != 2 || block.ExpiresAt == nil || !block.ExpiresAt.Equal(secondExpiry) {
		t.Fatalf("repeated offense did not extend the block: %#v", block)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	active, err := store.ActiveIPBlock(ctx, "192.0.2.5", now.Add(time.Hour))
	if err != nil || active.OffenseCount != 2 {
		t.Fatalf("active block = %#v, err=%v", active, err)
	}
	if _, err := store.ActiveIPBlock(ctx, "192.0.2.5", secondExpiry); !errors.Is(err, ErrIPBlockNotFound) {
		t.Fatalf("expired block lookup error = %v", err)
	}
	deleted, err := store.DeleteIPBlocks(ctx, []string{"192.0.2.5"})
	if err != nil || deleted != 1 {
		t.Fatalf("delete expired block = %d, err=%v", deleted, err)
	}
}

func TestTemporaryIPBlockConcurrentOffensesPersistAcrossRestart(t *testing.T) {
	databasePath := filepath.Join(databaseTestDir(t), "concurrent-server.db")
	store, err := OpenSQLite(databasePath, 4)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const offenses = 24
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	var workers sync.WaitGroup
	errCh := make(chan error, offenses)
	for index := 0; index < offenses; index++ {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			_, addErr := store.AddTemporaryIPBlock(ctx, "192.0.2.24", "request flood", now.Add(time.Duration(index)*time.Second), now.Add(time.Hour+time.Duration(index)*time.Second))
			errCh <- addErr
		}(index)
	}
	workers.Wait()
	close(errCh)
	for addErr := range errCh {
		if addErr != nil {
			t.Fatal(addErr)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenSQLite(databasePath, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	block, err := store.ActiveIPBlock(ctx, "192.0.2.24", now.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if block.OffenseCount != offenses || block.ExpiresAt == nil || !block.ExpiresAt.Equal(now.Add(time.Hour+time.Duration(offenses-1)*time.Second)) {
		t.Fatalf("concurrent block state after restart = %#v; want %d offenses and latest expiry", block, offenses)
	}
}
