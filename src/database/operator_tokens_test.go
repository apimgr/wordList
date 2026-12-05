package database

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestOperatorOwnerTokenListingAndPrefixResolution(t *testing.T) {
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "operator-tokens.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ownerID, token, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	linked, _, err := store.CreateLinkedToken(ctx, key, ownerID, "reporting", nil, 25, "read")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := store.ListOperatorOwnerTokens(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("operator token count = %d, want 2", len(entries))
	}
	for _, entry := range entries {
		if len(entry.DisplayPrefix) != 8 || entry.OwnerID != ownerID || entry.ID == "" || entry.Status != "active" {
			t.Fatalf("operator token metadata = %#v", entry)
		}
		if entry.DisplayPrefix == token || entry.DisplayPrefix == linked.ID {
			t.Fatalf("operator token listing exposed a full token: %#v", entry)
		}
	}
	resolved, err := store.ResolveOwnerTokenPrefix(ctx, key, entries[0].DisplayPrefix)
	if err != nil || resolved.OwnerID != ownerID {
		t.Fatalf("ResolveOwnerTokenPrefix() = %#v, %v", resolved, err)
	}
	if _, err := store.ResolveOwnerTokenPrefix(ctx, key, "own_"); !errors.Is(err, ErrOwnerTokenPrefixNotFound) {
		t.Fatalf("short prefix error = %v", err)
	}
	if owner, err := store.Owner(ctx, ownerID); err != nil || owner.ID != ownerID || owner.CreatedAt.IsZero() || owner.LastSeenAt.IsZero() {
		t.Fatalf("Owner() = %#v, %v", owner, err)
	}
	owners, active, err := store.OwnerTokenCounts(ctx, time.Now())
	if err != nil || owners != 1 || active != 2 {
		t.Fatalf("OwnerTokenCounts() = %d, %d, %v", owners, active, err)
	}
}
