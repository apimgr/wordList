package database

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"time"

	"github.com/apimgr/wordList/src/mode"
)

const (
	ownerTokenLookupTTL  = 30 * time.Second
	maxOwnerTokenLookups = 10_000
)

// OwnerTokenLookupEntry stores only token metadata and its SHA-256 lookup key.
type OwnerTokenLookupEntry struct {
	Hash   string     `json:"hash"`
	Record OwnerToken `json:"record"`
}

// OwnerTokenLookupCache is the optional shared cache for validated owner tokens.
type OwnerTokenLookupCache interface {
	// GetOwnerToken returns the cached record associated with a SHA-256 token hash.
	GetOwnerToken(context.Context, string) (OwnerTokenLookupEntry, bool, error)
	// SetOwnerToken stores a hashed owner-token lookup for the supplied TTL.
	SetOwnerToken(context.Context, OwnerTokenLookupEntry, time.Duration) error
	// InvalidateOwnerTokens removes every cached lookup belonging to an owner.
	InvalidateOwnerTokens(context.Context, string) error
}

type ownerTokenLookupEntry struct {
	value     OwnerTokenLookupEntry
	expiresAt time.Time
}

// AttachOwnerTokenLookupCache enables cross-process token lookup caching.
func (s *Store) AttachOwnerTokenLookupCache(cache OwnerTokenLookupCache) error {
	if s == nil || s.readDB == nil || s.writeDB == nil {
		return errors.New("owner-token database is unavailable")
	}
	if cache == nil {
		return errors.New("owner-token lookup cache is nil")
	}
	s.tokenLookupMu.Lock()
	defer s.tokenLookupMu.Unlock()
	if s.tokenLookupCache != nil {
		return errors.New("owner-token lookup cache is already attached")
	}
	s.tokenLookupCache = cache
	s.tokenLookupEnabled = true
	return nil
}

// SetOwnerTokenLookupEnabled controls the local cache used by the memory cache type.
func (s *Store) SetOwnerTokenLookupEnabled(enabled bool) {
	if s == nil {
		return
	}
	s.tokenLookupMu.Lock()
	s.tokenLookupEnabled = enabled
	if !enabled {
		s.tokenLookups = nil
	}
	s.tokenLookupMu.Unlock()
}

func (s *Store) ownerTokenLookup(ctx context.Context, hash string) (OwnerToken, bool) {
	started := time.Now()
	hit := false
	defer func() {
		if mode.DebugCacheEnabled() {
			slog.Debug("cache", "operation", "get", "key_type", "owner_token_hash", "hit", hit, "duration_us", time.Since(started).Microseconds())
		}
	}()
	now := time.Now().UTC()
	s.tokenLookupMu.Lock()
	if !s.tokenLookupEnabled {
		s.tokenLookupMu.Unlock()
		return OwnerToken{}, false
	}
	cache := s.tokenLookupCache
	if cache != nil {
		s.tokenLookupMu.Unlock()
		entry, found, err := cache.GetOwnerToken(ctx, hash)
		if err != nil || !found || subtle.ConstantTimeCompare([]byte(entry.Hash), []byte(hash)) != 1 || !ownerTokenLookupActive(entry.Record, now) {
			return OwnerToken{}, false
		}
		s.rememberOwnerTokenLookupLocal(hash, entry, now)
		hit = true
		return entry.Record, true
	}
	if entry, ok := s.tokenLookups[hash]; ok {
		if entry.expiresAt.After(now) && subtle.ConstantTimeCompare([]byte(entry.value.Hash), []byte(hash)) == 1 && ownerTokenLookupActive(entry.value.Record, now) {
			s.tokenLookupMu.Unlock()
			hit = true
			return entry.value.Record, true
		}
		delete(s.tokenLookups, hash)
	}
	s.tokenLookupMu.Unlock()
	return OwnerToken{}, false
}

func (s *Store) rememberOwnerTokenLookup(ctx context.Context, hash string, entry OwnerTokenLookupEntry, now time.Time) {
	if s == nil || hash == "" || entry.Record.OwnerID == "" || !ownerTokenLookupActive(entry.Record, now) {
		return
	}
	entry.Hash = hash
	s.tokenLookupMu.Lock()
	if !s.tokenLookupEnabled {
		s.tokenLookupMu.Unlock()
		return
	}
	cache := s.tokenLookupCache
	s.tokenLookupMu.Unlock()
	s.rememberOwnerTokenLookupLocal(hash, entry, now)
	if cache != nil {
		_ = cache.SetOwnerToken(ctx, entry, ownerTokenLookupTTL)
	}
}

func (s *Store) rememberOwnerTokenLookupLocal(hash string, entry OwnerTokenLookupEntry, now time.Time) {
	if s == nil || hash == "" || entry.Record.OwnerID == "" || !ownerTokenLookupActive(entry.Record, now) {
		return
	}
	entry.Hash = hash
	s.tokenLookupMu.Lock()
	if !s.tokenLookupEnabled {
		s.tokenLookupMu.Unlock()
		return
	}
	if s.tokenLookups == nil {
		s.tokenLookups = make(map[string]ownerTokenLookupEntry)
	}
	for key, cached := range s.tokenLookups {
		if !cached.expiresAt.After(now) {
			delete(s.tokenLookups, key)
		}
	}
	if _, exists := s.tokenLookups[hash]; exists || len(s.tokenLookups) < maxOwnerTokenLookups {
		s.tokenLookups[hash] = ownerTokenLookupEntry{value: entry, expiresAt: now.Add(ownerTokenLookupTTL)}
	}
	s.tokenLookupMu.Unlock()
}

func (s *Store) invalidateOwnerTokenLookups(ctx context.Context, ownerID string) {
	if s == nil || ownerID == "" {
		return
	}
	s.tokenLookupMu.Lock()
	for key, entry := range s.tokenLookups {
		if entry.value.Record.OwnerID == ownerID {
			delete(s.tokenLookups, key)
		}
	}
	cache := s.tokenLookupCache
	s.tokenLookupMu.Unlock()
	if cache != nil {
		_ = cache.InvalidateOwnerTokens(ctx, ownerID)
	}
	s.discardOwnerTokenActivity(ownerID)
}

func ownerTokenLookupActive(record OwnerToken, now time.Time) bool {
	if record.ID == "" || record.OwnerID == "" || record.Prefix != "own_" || (record.ExpiresAt != nil && !record.ExpiresAt.After(now)) {
		return false
	}
	switch record.Kind {
	case "primary":
		return record.Scope == "global"
	case "linked":
		return record.Scope == "read" || record.Scope == "read-write"
	default:
		return false
	}
}
