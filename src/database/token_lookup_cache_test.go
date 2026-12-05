package database

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/mode"
)

type memoryOwnerTokenCache struct {
	mu      sync.Mutex
	entries map[string]ownerTokenLookupEntry
}

func newMemoryOwnerTokenCache() *memoryOwnerTokenCache {
	return &memoryOwnerTokenCache{entries: make(map[string]ownerTokenLookupEntry)}
}

func (cache *memoryOwnerTokenCache) GetOwnerToken(_ context.Context, hash string) (OwnerTokenLookupEntry, bool, error) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	entry, found := cache.entries[hash]
	if found && !entry.expiresAt.After(time.Now().UTC()) {
		delete(cache.entries, hash)
		found = false
	}
	return entry.value, found, nil
}

func (cache *memoryOwnerTokenCache) SetOwnerToken(_ context.Context, entry OwnerTokenLookupEntry, ttl time.Duration) error {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.entries[entry.Hash] = ownerTokenLookupEntry{value: entry, expiresAt: time.Now().UTC().Add(ttl)}
	return nil
}

func (cache *memoryOwnerTokenCache) InvalidateOwnerTokens(_ context.Context, ownerID string) error {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for hash, entry := range cache.entries {
		if entry.value.Record.OwnerID == ownerID {
			delete(cache.entries, hash)
		}
	}
	return nil
}

func TestOwnerTokenLookupCacheUsesHashedKeysAndInvalidatesOnMutation(t *testing.T) {
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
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
	cache := newMemoryOwnerTokenCache()
	if err := first.AttachOwnerTokenLookupCache(cache); err != nil {
		t.Fatal(err)
	}
	if err := second.AttachOwnerTokenLookupCache(cache); err != nil {
		t.Fatal(err)
	}
	ownerID, token, err := first.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if record, err := first.CheckToken(ctx, token); err != nil || record.OwnerID != ownerID {
		t.Fatalf("first token check = %#v, %v", record, err)
	}
	hash := sha256.Sum256([]byte(token))
	hashText := hex.EncodeToString(hash[:])
	cache.mu.Lock()
	entry, exists := cache.entries[hashText]
	cache.mu.Unlock()
	if !exists || entry.value.Record.OwnerID != ownerID || entry.value.Hash != hashText {
		t.Fatal("cache did not store the SHA-256 token lookup result")
	}
	if ttl := time.Until(entry.expiresAt); ttl <= 0 || ttl > ownerTokenLookupTTL {
		t.Fatalf("owner-token cache TTL = %s, want a positive duration no greater than %s", ttl, ownerTokenLookupTTL)
	}
	if record, err := second.CheckToken(ctx, token); err != nil || record.OwnerID != ownerID {
		t.Fatalf("shared cached token check = %#v, %v", record, err)
	}
	rotated, err := first.RotatePrimaryToken(ctx, key, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.CheckToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("old token remained valid after cache invalidation: %v", err)
	}
	if record, err := second.CheckToken(ctx, rotated); err != nil || record.OwnerID != ownerID {
		t.Fatalf("rotated token check = %#v, %v", record, err)
	}
	linked, linkedToken, err := first.CreateLinkedToken(ctx, key, ownerID, "cached-linked", nil, 25)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.CheckToken(ctx, linkedToken); err != nil {
		t.Fatal(err)
	}
	linkedHash := sha256.Sum256([]byte(linkedToken))
	linkedHashText := hex.EncodeToString(linkedHash[:])
	cache.mu.Lock()
	invalidEntry := cache.entries[linkedHashText]
	invalidEntry.value.Record.Scope = "global"
	cache.entries[linkedHashText] = invalidEntry
	cache.mu.Unlock()
	if record, err := second.CheckToken(ctx, linkedToken); err != nil || record.Scope != "read-write" {
		t.Fatalf("malformed linked-token cache scope = %q, %v; want database scope read-write", record.Scope, err)
	}
	if err := first.RevokeLinkedToken(ctx, ownerID, linked.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := second.CheckToken(ctx, linkedToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked linked token remained valid after cache invalidation: %v", err)
	}
	if _, err := first.DeleteOwner(ctx, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := second.CheckToken(ctx, rotated); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("deleted owner's token remained valid after cache invalidation: %v", err)
	}
}

func TestOwnerTokenCacheDebugLogDoesNotRevealHashOrToken(t *testing.T) {
	if err := mode.InitializeWithConfig("production", "", true, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mode.InitializeWithConfig("production", "", false, true); err != nil {
			t.Errorf("restore production mode: %v", err)
		}
	})
	var output bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.AttachOwnerTokenLookupCache(newMemoryOwnerTokenCache()); err != nil {
		t.Fatal(err)
	}
	_, token, err := store.CreateOwnerToken(context.Background(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckToken(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(token))
	for _, sensitive := range []string{token, hex.EncodeToString(hash[:])} {
		if strings.Contains(output.String(), sensitive) {
			t.Fatalf("owner-token cache log exposed a credential identifier: %q", output.String())
		}
	}
	if !strings.Contains(output.String(), "key_type=owner_token_hash") || !strings.Contains(output.String(), "hit=false") {
		t.Fatalf("owner-token cache log omitted safe lookup diagnostics: %q", output.String())
	}
}

func TestOwnerTokenLookupCacheRejectsExpiredEntries(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cache := newMemoryOwnerTokenCache()
	if err := store.AttachOwnerTokenLookupCache(cache); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ownerID, _, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	linked, token, err := store.CreateLinkedToken(ctx, []byte("0123456789abcdef0123456789abcdef"), ownerID, "lookup-cache", nil, 25)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(-time.Second)
	if err := store.UpdateLinkedToken(ctx, ownerID, linked.ID, nil, &expires, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired cached token was accepted: %v", err)
	}
}

func TestOwnerTokenLookupCacheRefreshesLastUsedMetadata(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cache := newMemoryOwnerTokenCache()
	if err := store.AttachOwnerTokenLookupCache(cache); err != nil {
		t.Fatal(err)
	}
	_, token, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	record, err := store.AuthenticateToken(ctx, token)
	if err != nil || record.LastUsed == nil {
		t.Fatalf("authenticated token LastUsed = %v, %v; want a timestamp", record.LastUsed, err)
	}
	hash := sha256.Sum256([]byte(token))
	hashText := hex.EncodeToString(hash[:])
	cached, found, err := cache.GetOwnerToken(ctx, hashText)
	if err != nil || !found || cached.Record.LastUsed == nil || !cached.Record.LastUsed.Equal(*record.LastUsed) {
		t.Fatalf("cached LastUsed = %v, found %v, err %v; want %v", cached.Record.LastUsed, found, err, record.LastUsed)
	}
}

func TestOwnerTokenLookupCacheUsesAndInvalidatesLocalMemory(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := []byte("0123456789abcdef0123456789abcdef")
	ownerID, token, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	if len(store.tokenLookups) != 1 {
		t.Fatalf("local token lookup entries = %d, want 1", len(store.tokenLookups))
	}
	rotated, err := store.RotatePrimaryToken(ctx, key, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	if len(store.tokenLookups) != 0 {
		t.Fatalf("local token lookup entries after rotation = %d, want 0", len(store.tokenLookups))
	}
	if _, err := store.CheckToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("old local-cache token remained valid after rotation: %v", err)
	}
	if _, err := store.CheckToken(ctx, rotated); err != nil {
		t.Fatalf("rotated token lookup failed: %v", err)
	}
}

func TestIdleOwnerPurgeInvalidatesOwnerTokenCache(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ownerID, token, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour).Unix()
	if _, err := store.writeDB.Exec(`UPDATE owners SET last_seen_at=? WHERE id=?`, old, ownerID); err != nil {
		t.Fatal(err)
	}
	deleted, err := store.PurgeIdleOwners(ctx, time.Now().UTC().Add(-24*time.Hour))
	if err != nil || deleted != 1 {
		t.Fatalf("PurgeIdleOwners() = %d, %v; want 1, nil", deleted, err)
	}
	if _, err := store.CheckToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("purged owner's cached token remained valid: %v", err)
	}
}

func TestIdleOwnerPurgeFlushesBufferedActivityFirst(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ownerID, token, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour).Unix()
	if _, err := store.writeDB.Exec(`UPDATE owners SET last_seen_at=? WHERE id=?`, old, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthenticateToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	deleted, err := store.PurgeIdleOwners(ctx, time.Now().UTC().Add(-24*time.Hour))
	if err != nil || deleted != 0 {
		t.Fatalf("PurgeIdleOwners() = %d, %v; want 0, nil after recent activity", deleted, err)
	}
	if _, err := store.CheckToken(ctx, token); err != nil {
		t.Fatalf("recently used owner's token was purged: %v", err)
	}
}

func TestDisabledOwnerTokenCacheUsesDatabase(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.SetOwnerTokenLookupEnabled(false)
	_, token, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CheckToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	if len(store.tokenLookups) != 0 {
		t.Fatalf("disabled owner-token lookup cache entries = %d, want 0", len(store.tokenLookups))
	}
}
