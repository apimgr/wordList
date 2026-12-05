package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrOwnerTokenPrefixNotFound = errors.New("owner token prefix was not found")
var ErrOwnerTokenPrefixAmbiguous = errors.New("owner token prefix is ambiguous")

type OperatorOwnerToken struct {
	OwnerToken
	OwnerCreatedAt time.Time
	OwnerLastSeen  time.Time
	DisplayPrefix  string
}

type OwnerRecord struct {
	ID         string
	CreatedAt  time.Time
	LastSeenAt time.Time
}

// ListOperatorOwnerTokens returns token metadata and a short display prefix.
// Raw token values are decrypted only in memory and are never returned.
func (s *Store) ListOperatorOwnerTokens(ctx context.Context, encryptionKey []byte) (result []OperatorOwnerToken, returnErr error) {
	if len(encryptionKey) != 32 {
		return nil, errors.New("token encryption key must be 32 bytes")
	}
	statement := fmt.Sprintf(`SELECT t.%s,t.owner_id,t.kind,COALESCE(t.name,''),t.scope,t.token_last4,t.token_enc,t.created_at,t.expires_at,t.last_used_at,t.revoked_at,o.created_at,o.last_seen_at FROM api_tokens t JOIN owners o ON o.id=t.owner_id ORDER BY t.owner_id,CASE t.kind WHEN 'primary' THEN 0 ELSE 1 END,t.created_at,t.%s`, s.tokenIDColumnName(), s.tokenIDColumnName())
	rows, err := s.queryContext(ctx, statement)
	if err != nil {
		return nil, fmt.Errorf("list operator token metadata: %w", err)
	}
	defer func() {
		if err := rows.Close(); returnErr == nil {
			returnErr = err
		}
	}()
	result = make([]OperatorOwnerToken, 0)
	now := time.Now().UTC()
	for rows.Next() {
		var entry OperatorOwnerToken
		var encrypted string
		var createdAt, ownerCreatedAt, ownerLastSeen int64
		var expiresAt, lastUsedAt, revokedAt sql.NullInt64
		if err := rows.Scan(&entry.ID, &entry.OwnerID, &entry.Kind, &entry.Name, &entry.Scope, &entry.Last4, &encrypted, &createdAt, &expiresAt, &lastUsedAt, &revokedAt, &ownerCreatedAt, &ownerLastSeen); err != nil {
			return nil, fmt.Errorf("read operator token metadata: %w", err)
		}
		entry.CreatedAt = time.Unix(createdAt, 0).UTC()
		entry.OwnerCreatedAt = time.Unix(ownerCreatedAt, 0).UTC()
		entry.OwnerLastSeen = time.Unix(ownerLastSeen, 0).UTC()
		if expiresAt.Valid {
			value := time.Unix(expiresAt.Int64, 0).UTC()
			entry.ExpiresAt = &value
		}
		if lastUsedAt.Valid {
			value := time.Unix(lastUsedAt.Int64, 0).UTC()
			entry.LastUsed = &value
		}
		switch {
		case revokedAt.Valid:
			entry.Status = "revoked"
		case entry.ExpiresAt != nil && !entry.ExpiresAt.After(now):
			entry.Status = "expired"
		default:
			entry.Status = "active"
		}
		token, err := decryptToken(encryptionKey, encrypted)
		if err != nil {
			return nil, fmt.Errorf("derive token display prefix: %w", err)
		}
		if len(token) < 8 {
			return nil, errors.New("stored owner token is too short")
		}
		entry.DisplayPrefix = token[:8]
		result = append(result, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read operator token metadata: %w", err)
	}
	return result, nil
}

// ResolveOwnerTokenPrefix finds an owner by a displayed token prefix without returning a token value.
func (s *Store) ResolveOwnerTokenPrefix(ctx context.Context, encryptionKey []byte, prefix string) (OperatorOwnerToken, error) {
	prefix = strings.TrimSpace(prefix)
	if len(prefix) < 8 {
		return OperatorOwnerToken{}, ErrOwnerTokenPrefixNotFound
	}
	entries, err := s.ListOperatorOwnerTokens(ctx, encryptionKey)
	if err != nil {
		return OperatorOwnerToken{}, err
	}
	var matched OperatorOwnerToken
	for _, entry := range entries {
		if entry.DisplayPrefix == prefix {
			if matched.ID != "" {
				return OperatorOwnerToken{}, ErrOwnerTokenPrefixAmbiguous
			}
			matched = entry
		}
	}
	if matched.ID == "" {
		return OperatorOwnerToken{}, ErrOwnerTokenPrefixNotFound
	}
	return matched, nil
}

func (s *Store) Owner(ctx context.Context, ownerID string) (OwnerRecord, error) {
	var owner OwnerRecord
	var createdAt, lastSeenAt int64
	err := s.queryRowContext(ctx, `SELECT id,created_at,last_seen_at FROM owners WHERE id=?`, ownerID).Scan(&owner.ID, &createdAt, &lastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OwnerRecord{}, ErrInvalidToken
	}
	if err != nil {
		return OwnerRecord{}, fmt.Errorf("load owner metadata: %w", err)
	}
	owner.CreatedAt = time.Unix(createdAt, 0).UTC()
	owner.LastSeenAt = time.Unix(lastSeenAt, 0).UTC()
	return owner, nil
}

func (s *Store) OwnerTokenCounts(ctx context.Context, now time.Time) (int64, int64, error) {
	var owners, activeTokens int64
	if err := s.queryRowContext(ctx, `SELECT count(*) FROM owners`).Scan(&owners); err != nil {
		return 0, 0, fmt.Errorf("count owners: %w", err)
	}
	if err := s.queryRowContext(ctx, `SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, now.UTC().Unix()).Scan(&activeTokens); err != nil {
		return 0, 0, fmt.Errorf("count active owner tokens: %w", err)
	}
	return owners, activeTokens, nil
}
