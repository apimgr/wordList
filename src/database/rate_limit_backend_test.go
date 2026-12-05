package database

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

type testRateLimitCache struct {
	mu       sync.Mutex
	counters map[string]RateLimitCounter
	fail     bool
}

func newTestRateLimitCache() *testRateLimitCache {
	return &testRateLimitCache{counters: make(map[string]RateLimitCounter)}
}

func (c *testRateLimitCache) Increment(_ context.Context, key string, now, window int64) (RateLimitCounter, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		return RateLimitCounter{}, errors.New("cache unavailable")
	}
	counter := advanceRateLimitCounter(c.counters[key], now, window, true)
	c.counters[key] = counter
	return counter, nil
}

func (c *testRateLimitCache) Read(_ context.Context, key string) (RateLimitCounter, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		return RateLimitCounter{}, false, errors.New("cache unavailable")
	}
	counter, found := c.counters[key]
	return counter, found, nil
}

func (c *testRateLimitCache) Ping(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		return errors.New("cache unavailable")
	}
	return nil
}

func (c *testRateLimitCache) Close() error { return nil }

func TestRateLimitCacheFailureFallsBackAndRestoresSnapshot(t *testing.T) {
	ctx := context.Background()
	databasePath := filepath.Join(databaseTestDir(t), "db", "server.db")
	store, err := OpenSQLite(databasePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, now := range []int64{1000, 1001} {
		if _, _, err := store.IncrementRateLimit(ctx, "read:seed", now, 60); err != nil {
			t.Fatal(err)
		}
	}
	cache := newTestRateLimitCache()
	if err := store.AttachRateLimitCounterCache(cache); err != nil {
		t.Fatal(err)
	}
	cache.mu.Lock()
	cache.fail = true
	cache.mu.Unlock()
	count, start, err := store.IncrementRateLimit(ctx, "read:seed", 1010, 60)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 || start != 1000 {
		t.Fatalf("fallback count/start = %d/%d, want 3/1000", count, start)
	}
	if !store.RateLimitCacheFallback() {
		t.Fatal("external cache failure did not activate the memory fallback")
	}
	if err := store.FlushRateLimitSnapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenSQLite(databasePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	count, start, err = reopened.RateLimitCount(ctx, "read:seed", 1010, 60)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 || start != 1000 {
		t.Fatalf("restored count/start = %d/%d, want 3/1000", count, start)
	}
}

func TestRateLimitCacheCountersAreSnapshotted(t *testing.T) {
	ctx := context.Background()
	databasePath := filepath.Join(databaseTestDir(t), "db", "server.db")
	store, err := OpenSQLite(databasePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AttachRateLimitCounterCache(newTestRateLimitCache()); err != nil {
		t.Fatal(err)
	}
	for _, now := range []int64{2000, 2010} {
		if _, _, err := store.IncrementRateLimit(ctx, "write:external", now, 60); err != nil {
			t.Fatal(err)
		}
	}
	if store.RateLimitCacheFallback() {
		t.Fatal("healthy external cache unexpectedly activated fallback")
	}
	if err := store.FlushRateLimitSnapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenSQLite(databasePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	count, start, err := reopened.RateLimitCount(ctx, "write:external", 2010, 60)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 || start != 2000 {
		t.Fatalf("snapshotted count/start = %d/%d, want 2/2000", count, start)
	}
}

func TestRateLimitCounterCapacityPrunesOnlyStaleEntries(t *testing.T) {
	now := int64(200 * 24 * 60 * 60)
	counters := map[string]RateLimitCounter{
		"active": {Count: 2, WindowStart: now - 60, UpdatedAt: now - 24*60*60},
		"stale":  {Count: 1, WindowStart: now - 48*60*60, UpdatedAt: now - 48*60*60},
	}
	if err := ensureRateLimitCounterCapacity(counters, "new", now, 2); err != nil {
		t.Fatalf("capacity check with one stale counter failed: %v", err)
	}
	if _, exists := counters["stale"]; exists {
		t.Fatal("counter at the 48-hour retention limit was not pruned")
	}
	if _, exists := counters["active"]; !exists {
		t.Fatal("active counter was evicted while making room")
	}
	counters["new"] = RateLimitCounter{Count: 1, WindowStart: now, UpdatedAt: now}
	if err := ensureRateLimitCounterCapacity(counters, "another", now, 2); !errors.Is(err, ErrRateLimitCounterCapacity) {
		t.Fatalf("full active map error = %v, want capacity error", err)
	}
	if _, exists := counters["active"]; !exists {
		t.Fatal("active counter was evicted when the map was full")
	}
}
