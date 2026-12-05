package database

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestTokenViewNonceCanOnlyBeConsumedOnceAndExpires(t *testing.T) {
	databasePath := filepath.Join(databaseTestDir(t), "db", "server.db")
	store, err := OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Minute)
	consumed, err := store.ConsumeTokenViewNonce(context.Background(), "nonce-one", expires, now)
	if err != nil || !consumed {
		t.Fatalf("first nonce consumption = %v, %v", consumed, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	consumed, err = store.ConsumeTokenViewNonce(context.Background(), "nonce-one", expires, now)
	if err != nil || consumed {
		t.Fatalf("nonce was reusable after reopening the database: %v, %v", consumed, err)
	}
	consumed, err = store.ConsumeTokenViewNonce(context.Background(), "nonce-expired", now, now)
	if err != nil || consumed {
		t.Fatalf("expired nonce consumption = %v, %v", consumed, err)
	}
	if err := store.PurgeExpiredTokenViewNonces(context.Background(), expires); err != nil {
		t.Fatalf("purge expired token-view nonce: %v", err)
	}
	var remaining int
	if err := store.ReadDB().QueryRow(`SELECT count(*) FROM token_view_nonces`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("expired nonce rows = %d, want 0", remaining)
	}
}

func TestConcurrentTokenViewNonceConsumptionIsExclusiveAcrossStores(t *testing.T) {
	databasePath := filepath.Join(databaseTestDir(t), "db", "server.db")
	first, err := OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	second, err := OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	if err := first.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Minute)
	start := make(chan struct{})
	results := make(chan bool, 2)
	errors := make(chan error, 2)
	var group sync.WaitGroup
	for _, store := range []*Store{first, second} {
		group.Add(1)
		go func(store *Store) {
			defer group.Done()
			<-start
			consumed, err := store.ConsumeTokenViewNonce(context.Background(), "shared-nonce", expires, now)
			results <- consumed
			errors <- err
		}(store)
	}
	close(start)
	group.Wait()
	close(results)
	close(errors)
	consumedCount := 0
	for consumed := range results {
		if consumed {
			consumedCount++
		}
	}
	for err := range errors {
		if err != nil {
			t.Fatalf("concurrent nonce consumption error: %v", err)
		}
	}
	if consumedCount != 1 {
		t.Fatalf("concurrent successful nonce consumptions = %d, want exactly one", consumedCount)
	}
}
