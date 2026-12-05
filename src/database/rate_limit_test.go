package database

import (
	"context"
	"path/filepath"
	"testing"
)

func TestIncrementRateLimitMaintainsWeightedSlidingWindow(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	for index, now := range []int64{1000, 1010, 1030} {
		count, start, err := store.IncrementRateLimit(ctx, "read:test", now, 60)
		if err != nil {
			t.Fatal(err)
		}
		if count != int64(index+1) || start != 1000 {
			t.Fatalf("count/start at %d = %d/%d", now, count, start)
		}
	}
	count, start, err := store.IncrementRateLimit(ctx, "read:test", 1090, 60)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 || start != 1060 {
		t.Fatalf("weighted count/start after rollover = %d/%d, want 2/1060", count, start)
	}
	count, start, err = store.IncrementRateLimit(ctx, "read:test", 1120, 60)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 || start != 1120 {
		t.Fatalf("count/start after expired prior window = %d/%d, want 2/1120", count, start)
	}
}
