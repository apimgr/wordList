package database

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrInvalidToken = errors.New("invalid or expired token")
var ErrTokenLimit = errors.New("active linked-token limit reached")
var ErrDuplicateTokenName = errors.New("token name already exists")
var ErrInvalidTokenName = errors.New("token name must contain 1 to 64 characters")
var ErrInvalidTokenScope = errors.New("linked token scope must be read or read-write")

type OwnerMergeLimitError struct {
	Limit int
	Count int
}

type OwnerMergeResult struct {
	TokensMoved    int
	ResourcesMoved int
}

func (e OwnerMergeLimitError) Error() string {
	return fmt.Sprintf("owner merge would exceed the linked-token limit (%d of %d)", e.Count, e.Limit)
}

type OwnerToken struct {
	OwnerID   string
	ID        string
	Kind      string
	Name      string
	Scope     string
	Prefix    string
	Last4     string
	CreatedAt time.Time
	ExpiresAt *time.Time
	LastUsed  *time.Time
	Status    string
}

// CreateOwnerToken creates an anonymous owner and its recoverable primary token.
func (s *Store) CreateOwnerToken(ctx context.Context, encryptionKey []byte) (string, string, error) {
	if len(encryptionKey) != 32 {
		return "", "", errors.New("token encryption key must be 32 bytes")
	}
	ownerID, err := randomHex(16)
	if err != nil {
		return "", "", err
	}
	tokenID, err := randomUUID()
	if err != nil {
		return "", "", err
	}
	token, err := randomBearerToken("own_")
	if err != nil {
		return "", "", err
	}
	encoded, err := encryptToken(encryptionKey, token)
	if err != nil {
		return "", "", err
	}
	hash := sha256.Sum256([]byte(token))
	err = s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES (?)`, ownerID); err != nil {
			return err
		}
		statement := fmt.Sprintf(`INSERT INTO api_tokens(%s,owner_id,kind,scope,token_hash,token_prefix,token_last4,token_enc) VALUES (?,?,'primary','global',?,?,?,?)`, s.tokenIDColumnName())
		_, err := tx.ExecContext(ctx, statement, tokenID, ownerID, hex.EncodeToString(hash[:]), token[:12], token[len(token)-4:], encoded)
		return err
	})
	if err != nil {
		return "", "", err
	}
	return ownerID, token, nil
}

// AuthenticateToken validates a bearer value and updates last-use timestamps at most once a minute.
func (s *Store) AuthenticateToken(ctx context.Context, token string) (OwnerToken, error) {
	return s.validateToken(ctx, token, true)
}

// CheckToken validates a bearer value without recording token or owner activity.
func (s *Store) CheckToken(ctx context.Context, token string) (OwnerToken, error) {
	return s.validateToken(ctx, token, false)
}

// HasOwnerTokenPrefix reports whether an active token has the supplied stored prefix.
func (s *Store) HasOwnerTokenPrefix(ctx context.Context, prefix string) (bool, error) {
	if s == nil || s.readDB == nil || len(prefix) != 8 {
		return false, errors.New("invalid owner-token prefix")
	}
	var count int
	err := s.queryRowContext(ctx, `SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL AND substr(token_prefix,1,8)=?`, prefix).Scan(&count)
	return count > 0, err
}

// BackfillOwnerTokenPrefixes replaces legacy token-kind prefixes with the
// required first twelve characters while keeping token material encrypted.
func (s *Store) BackfillOwnerTokenPrefixes(ctx context.Context, encryptionKey []byte) (returnErr error) {
	if s == nil || s.readDB == nil || len(encryptionKey) != 32 {
		return errors.New("token prefix migration requires an available store and encryption key")
	}
	type row struct{ id, encoded, storedHash, prefix string }
	statement := fmt.Sprintf(`SELECT %s,token_enc,token_hash,token_prefix FROM api_tokens WHERE length(token_prefix)<12`, s.tokenIDColumnName())
	rows, err := s.queryContext(ctx, statement)
	if err != nil {
		return err
	}
	defer func() {
		if rows != nil {
			if closeErr := rows.Close(); closeErr != nil && returnErr == nil {
				returnErr = closeErr
			}
		}
	}()
	var pending []row
	for rows.Next() {
		var item row
		if err := rows.Scan(&item.id, &item.encoded, &item.storedHash, &item.prefix); err != nil {
			return err
		}
		pending = append(pending, item)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		rows = nil
		return err
	}
	rows = nil
	for _, item := range pending {
		plain, replacement, err := s.decryptAtRestWithGrace(ctx, encryptionKey, item.encoded)
		if err != nil {
			return fmt.Errorf("recover legacy token prefix for row %s: %w", item.id, err)
		}
		hash := sha256.Sum256([]byte(plain))
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(hash[:])), []byte(item.storedHash)) != 1 || !validBearerToken(plain, "own_") {
			return fmt.Errorf("legacy token prefix row %s failed integrity validation", item.id)
		}
		statement := fmt.Sprintf(`UPDATE api_tokens SET token_prefix=?,token_enc=? WHERE %s=? AND token_prefix=?`, s.tokenIDColumnName())
		if err := s.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, statement, plain[:12], replacement, item.id, item.prefix)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) validateToken(ctx context.Context, token string, touch bool) (OwnerToken, error) {
	if !validBearerToken(token, "own_") {
		return OwnerToken{}, ErrInvalidToken
	}
	hash := sha256.Sum256([]byte(token))
	hashText := hex.EncodeToString(hash[:])
	record, cached := s.ownerTokenLookup(ctx, hashText)
	if !cached {
		var storedHash string
		var createdAt int64
		var expires, lastUsed sql.NullInt64
		statement := fmt.Sprintf(`SELECT %s,owner_id,kind,COALESCE(name,''),scope,token_hash,substr(token_prefix,1,4),token_last4,created_at,expires_at,last_used_at FROM api_tokens WHERE token_hash=? AND revoked_at IS NULL`, s.tokenIDColumnName())
		err := s.queryRowContext(ctx, statement, hashText).Scan(&record.ID, &record.OwnerID, &record.Kind, &record.Name, &record.Scope, &storedHash, &record.Prefix, &record.Last4, &createdAt, &expires, &lastUsed)
		if err != nil || subtle.ConstantTimeCompare([]byte(storedHash), []byte(hashText)) != 1 {
			return OwnerToken{}, ErrInvalidToken
		}
		record.CreatedAt = time.Unix(createdAt, 0).UTC()
		if expires.Valid {
			until := time.Unix(expires.Int64, 0).UTC()
			record.ExpiresAt = &until
		}
		if lastUsed.Valid {
			used := time.Unix(lastUsed.Int64, 0).UTC()
			record.LastUsed = &used
		}
		if !ownerTokenLookupActive(record, time.Now().UTC()) {
			return OwnerToken{}, ErrInvalidToken
		}
		s.rememberOwnerTokenLookup(ctx, hashText, OwnerTokenLookupEntry{Hash: hashText, Record: record}, time.Now().UTC())
	} else if !ownerTokenLookupActive(record, time.Now().UTC()) {
		return OwnerToken{}, ErrInvalidToken
	}
	if touch {
		now := time.Now().UTC()
		if queued := s.recordOwnerActivity(&record, now); queued {
			s.rememberOwnerTokenLookup(ctx, hashText, OwnerTokenLookupEntry{Hash: hashText, Record: record}, now)
		}
	}
	return record, nil
}

// RevealToken decrypts one token for an authenticated owner action.
func (s *Store) RevealToken(ctx context.Context, encryptionKey []byte, ownerID, tokenID string) (string, error) {
	if len(encryptionKey) != 32 {
		return "", errors.New("token encryption key must be 32 bytes")
	}
	var encoded string
	statement := fmt.Sprintf(`SELECT token_enc FROM api_tokens WHERE %s=? AND owner_id=? AND revoked_at IS NULL`, s.tokenIDColumnName())
	if err := s.queryRowContext(ctx, statement, tokenID, ownerID).Scan(&encoded); err != nil {
		return "", ErrInvalidToken
	}
	plaintext, replacement, err := s.decryptAtRestWithGrace(ctx, encryptionKey, encoded)
	if err != nil {
		s.recordDecryptFailure("api_tokens", tokenID)
		return "", fmt.Errorf("decrypt api_tokens row %s: %w", tokenID, err)
	}
	if replacement != encoded {
		statement := fmt.Sprintf(`UPDATE api_tokens SET token_enc=? WHERE %s=? AND owner_id=?`, s.tokenIDColumnName())
		if err := s.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, statement, replacement, tokenID, ownerID)
			return err
		}); err != nil {
			return "", fmt.Errorf("reencrypt api_tokens row %s after grace-key read: %w", tokenID, err)
		}
	}
	return plaintext, nil
}

// RotatePrimaryToken replaces the value in place while preserving the owner and token row.
func (s *Store) RotatePrimaryToken(ctx context.Context, encryptionKey []byte, ownerID string) (string, error) {
	if len(encryptionKey) != 32 {
		return "", errors.New("token encryption key must be 32 bytes")
	}
	token, err := randomBearerToken("own_")
	if err != nil {
		return "", err
	}
	encoded, err := encryptToken(encryptionKey, token)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256([]byte(token))
	err = s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE api_tokens SET token_hash=?,token_prefix=?,token_last4=?,token_enc=?,rotated_at=?,last_used_at=NULL WHERE owner_id=? AND kind='primary' AND revoked_at IS NULL`, hex.EncodeToString(hash[:]), token[:12], token[len(token)-4:], encoded, time.Now().UTC().Unix(), ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrInvalidToken
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	s.invalidateOwnerTokenLookups(ctx, ownerID)
	return token, nil
}

// DeleteOwner removes an owner and all its primary and linked tokens atomically.
func (s *Store) DeleteOwner(ctx context.Context, ownerID string) (int, error) {
	var tokenCount int
	err := s.Write(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM api_tokens WHERE owner_id=?`, ownerID).Scan(&tokenCount); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM owners WHERE id=?`, ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrInvalidToken
		}
		return nil
	})
	if err == nil {
		s.invalidateOwnerTokenLookups(ctx, ownerID)
	}
	return tokenCount, err
}

// MergeOwners moves one owner's token identity into an existing destination owner atomically.
// Wordlist resources are public and have no owner_id; consequently ResourcesMoved is zero.
func (s *Store) MergeOwners(ctx context.Context, sourceOwnerID, destinationOwnerID string, maxLinked int, now time.Time) (OwnerMergeResult, error) {
	if sourceOwnerID == "" || destinationOwnerID == "" || sourceOwnerID == destinationOwnerID {
		return OwnerMergeResult{}, errors.New("owner merge requires distinct owner IDs")
	}
	if maxLinked <= 0 {
		maxLinked = 25
	}
	if err := s.FlushOwnerActivity(ctx); err != nil {
		return OwnerMergeResult{}, fmt.Errorf("flush owner activity before merge: %w", err)
	}
	column := s.tokenIDColumnName()
	var tokensMoved int
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM owners WHERE id IN (?,?)`, sourceOwnerID, destinationOwnerID).Scan(&exists); err != nil {
			return err
		}
		if exists != 2 {
			return ErrInvalidToken
		}
		var linkedCount int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM api_tokens WHERE owner_id=? AND kind='linked' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, destinationOwnerID, now.UTC().Unix()).Scan(&linkedCount); err != nil {
			return err
		}
		var sourceActive int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM api_tokens WHERE owner_id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, sourceOwnerID, now.UTC().Unix()).Scan(&sourceActive); err != nil {
			return err
		}
		if linkedCount+sourceActive > maxLinked {
			return OwnerMergeLimitError{Limit: maxLinked, Count: linkedCount + sourceActive}
		}
		names := make(map[string]struct{})
		rows, err := tx.QueryContext(ctx, `SELECT COALESCE(name,'') FROM api_tokens WHERE owner_id=? AND kind='linked'`, destinationOwnerID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				_ = rows.Close()
				return err
			}
			names[name] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		type tokenRow struct {
			id, kind, name string
			expires        sql.NullInt64
		}
		rows, err = tx.QueryContext(ctx, fmt.Sprintf(`SELECT %s,kind,COALESCE(name,''),expires_at FROM api_tokens WHERE owner_id=? ORDER BY CASE kind WHEN 'primary' THEN 0 ELSE 1 END,created_at,%s`, column, column), sourceOwnerID)
		if err != nil {
			return err
		}
		var tokens []tokenRow
		for rows.Next() {
			var token tokenRow
			if err := rows.Scan(&token.id, &token.kind, &token.name, &token.expires); err != nil {
				_ = rows.Close()
				return err
			}
			tokens = append(tokens, token)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		tokensMoved = len(tokens)
		for _, token := range tokens {
			name := token.name
			if token.kind == "primary" {
				name = "Linked from this browser (" + now.UTC().Format("2006-01-02") + ")"
			}
			name = uniqueMergedTokenName(name, names)
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE api_tokens SET owner_id=?,kind='linked',scope=CASE WHEN kind='primary' THEN 'read-write' ELSE scope END,name=?,expires_at=CASE WHEN kind='primary' THEN NULL ELSE expires_at END WHERE %s=? AND owner_id=?`, column), destinationOwnerID, name, token.id, sourceOwnerID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE owners SET last_seen_at=MAX(last_seen_at,(SELECT last_seen_at FROM owners WHERE id=?)) WHERE id=?`, sourceOwnerID, destinationOwnerID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM owners WHERE id=?`, sourceOwnerID)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted != 1 {
			return ErrInvalidToken
		}
		return nil
	})
	if err == nil {
		s.discardOwnerTokenActivity(sourceOwnerID)
		s.invalidateOwnerTokenLookups(ctx, sourceOwnerID)
		s.invalidateOwnerTokenLookups(ctx, destinationOwnerID)
	}
	if err != nil {
		return OwnerMergeResult{}, err
	}
	return OwnerMergeResult{TokensMoved: tokensMoved}, nil
}

func uniqueMergedTokenName(name string, used map[string]struct{}) string {
	if _, exists := used[name]; !exists {
		used[name] = struct{}{}
		return name
	}
	for suffix := 2; ; suffix++ {
		ending := fmt.Sprintf(" (%d)", suffix)
		baseRunes := []rune(name)
		endingRunes := []rune(ending)
		if len(baseRunes)+len(endingRunes) > 64 {
			baseRunes = baseRunes[:64-len(endingRunes)]
		}
		candidate := string(baseRunes) + ending
		if _, exists := used[candidate]; !exists {
			used[candidate] = struct{}{}
			return candidate
		}
	}
}

// ListOwnerTokens returns token metadata only; it never decrypts token values.
func (s *Store) ListOwnerTokens(ctx context.Context, ownerID string) (result []OwnerToken, returnErr error) {
	statement := fmt.Sprintf(`SELECT %s,owner_id,kind,COALESCE(name,''),scope,token_prefix,token_last4,created_at,expires_at,last_used_at,revoked_at FROM api_tokens WHERE owner_id=? ORDER BY CASE kind WHEN 'primary' THEN 0 ELSE 1 END,created_at,%s`, s.tokenIDColumnName(), s.tokenIDColumnName())
	rows, err := s.queryContext(ctx, statement, ownerID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil && returnErr == nil {
			returnErr = fmt.Errorf("close owner token rows: %w", err)
		}
	}()
	result = make([]OwnerToken, 0)
	now := time.Now().UTC()
	for rows.Next() {
		var record OwnerToken
		var createdAt int64
		var expires, lastUsed, revoked sql.NullInt64
		if err := rows.Scan(&record.ID, &record.OwnerID, &record.Kind, &record.Name, &record.Scope, &record.Prefix, &record.Last4, &createdAt, &expires, &lastUsed, &revoked); err != nil {
			return nil, err
		}
		record.CreatedAt = time.Unix(createdAt, 0).UTC()
		switch {
		case revoked.Valid:
			record.Status = "revoked"
		case expires.Valid && !time.Unix(expires.Int64, 0).UTC().After(now):
			record.Status = "expired"
		default:
			record.Status = "active"
		}
		if expires.Valid {
			until := time.Unix(expires.Int64, 0).UTC()
			record.ExpiresAt = &until
		}
		if lastUsed.Valid {
			used := time.Unix(lastUsed.Int64, 0).UTC()
			record.LastUsed = &used
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

// CreateLinkedToken creates a named token subject to the owner's active-token limit.
func (s *Store) CreateLinkedToken(ctx context.Context, encryptionKey []byte, ownerID, name string, expiresAt *time.Time, maxActive int, scopes ...string) (OwnerToken, string, error) {
	scope := "read-write"
	if len(scopes) > 1 {
		return OwnerToken{}, "", ErrInvalidTokenScope
	}
	if len(scopes) == 1 {
		scope = strings.TrimSpace(scopes[0])
	}
	if scope != "read" && scope != "read-write" {
		return OwnerToken{}, "", ErrInvalidTokenScope
	}
	name = strings.TrimSpace(name)
	if !validLinkedTokenName(name) {
		return OwnerToken{}, "", ErrInvalidTokenName
	}
	if len(encryptionKey) != 32 {
		return OwnerToken{}, "", errors.New("token encryption key must be 32 bytes")
	}
	if maxActive <= 0 {
		maxActive = 25
	}
	token, err := randomBearerToken("own_")
	if err != nil {
		return OwnerToken{}, "", err
	}
	id, err := randomUUID()
	if err != nil {
		return OwnerToken{}, "", err
	}
	encoded, err := encryptToken(encryptionKey, token)
	if err != nil {
		return OwnerToken{}, "", err
	}
	hash := sha256.Sum256([]byte(token))
	now := time.Now().UTC()
	err = s.Write(ctx, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM api_tokens WHERE owner_id=? AND kind='linked' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, ownerID, now.Unix()).Scan(&count); err != nil {
			return err
		}
		if count >= maxActive {
			return ErrTokenLimit
		}
		var duplicates int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM api_tokens WHERE owner_id=? AND name=?`, ownerID, name).Scan(&duplicates); err != nil {
			return err
		}
		if duplicates != 0 {
			return ErrDuplicateTokenName
		}
		var expiry any
		if expiresAt != nil {
			expiry = expiresAt.UTC().Unix()
		}
		statement := fmt.Sprintf(`INSERT INTO api_tokens(%s,owner_id,kind,name,scope,token_hash,token_prefix,token_last4,token_enc,expires_at) VALUES (?,?,'linked',?,?,?,?,?,?,?)`, s.tokenIDColumnName())
		_, err := tx.ExecContext(ctx, statement, id, ownerID, name, scope, hex.EncodeToString(hash[:]), token[:12], token[len(token)-4:], encoded, expiry)
		return err
	})
	if err != nil {
		return OwnerToken{}, "", err
	}
	return OwnerToken{ID: id, OwnerID: ownerID, Kind: "linked", Name: name, Scope: scope, Prefix: token[:12], Last4: token[len(token)-4:], CreatedAt: now, ExpiresAt: expiresAt, Status: "active"}, token, nil
}

// RotateLinkedToken replaces one linked token without changing its identity, name, or expiry.
func (s *Store) RotateLinkedToken(ctx context.Context, encryptionKey []byte, ownerID, tokenID string) (string, error) {
	if len(encryptionKey) != 32 {
		return "", errors.New("token encryption key must be 32 bytes")
	}
	token, err := randomBearerToken("own_")
	if err != nil {
		return "", err
	}
	encoded, err := encryptToken(encryptionKey, token)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256([]byte(token))
	err = s.Write(ctx, func(tx *sql.Tx) error {
		statement := fmt.Sprintf(`UPDATE api_tokens SET token_hash=?,token_prefix=?,token_last4=?,token_enc=?,rotated_at=?,last_used_at=NULL WHERE %s=? AND owner_id=? AND kind='linked' AND revoked_at IS NULL`, s.tokenIDColumnName())
		result, err := tx.ExecContext(ctx, statement, hex.EncodeToString(hash[:]), token[:12], token[len(token)-4:], encoded, time.Now().UTC().Unix(), tokenID, ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrInvalidToken
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	s.invalidateOwnerTokenLookups(ctx, ownerID)
	return token, nil
}

// UpdateLinkedToken changes a token's name and/or expiry without revealing it.
func (s *Store) UpdateLinkedToken(ctx context.Context, ownerID, tokenID string, name *string, expiresAt *time.Time, setExpiry bool) error {
	if name != nil {
		*name = strings.TrimSpace(*name)
		if !validLinkedTokenName(*name) {
			return ErrInvalidTokenName
		}
	}
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var oldName string
		statement := fmt.Sprintf(`SELECT name FROM api_tokens WHERE %s=? AND owner_id=? AND kind='linked' AND revoked_at IS NULL`, s.tokenIDColumnName())
		if err := tx.QueryRowContext(ctx, statement, tokenID, ownerID).Scan(&oldName); err != nil {
			return ErrInvalidToken
		}
		if name != nil && *name != oldName {
			var duplicates int
			statement := fmt.Sprintf(`SELECT count(*) FROM api_tokens WHERE owner_id=? AND name=? AND %s<>?`, s.tokenIDColumnName())
			if err := tx.QueryRowContext(ctx, statement, ownerID, *name, tokenID).Scan(&duplicates); err != nil {
				return err
			}
			if duplicates != 0 {
				return ErrDuplicateTokenName
			}
		}
		if name != nil && setExpiry {
			var expiry any
			if expiresAt != nil {
				expiry = expiresAt.UTC().Unix()
			}
			statement := fmt.Sprintf(`UPDATE api_tokens SET name=?,expires_at=? WHERE %s=? AND owner_id=?`, s.tokenIDColumnName())
			_, err := tx.ExecContext(ctx, statement, *name, expiry, tokenID, ownerID)
			return err
		}
		if name != nil {
			statement := fmt.Sprintf(`UPDATE api_tokens SET name=? WHERE %s=? AND owner_id=?`, s.tokenIDColumnName())
			_, err := tx.ExecContext(ctx, statement, *name, tokenID, ownerID)
			return err
		}
		if setExpiry {
			var expiry any
			if expiresAt != nil {
				expiry = expiresAt.UTC().Unix()
			}
			statement := fmt.Sprintf(`UPDATE api_tokens SET expires_at=? WHERE %s=? AND owner_id=?`, s.tokenIDColumnName())
			_, err := tx.ExecContext(ctx, statement, expiry, tokenID, ownerID)
			return err
		}
		return nil
	})
	if err == nil {
		s.invalidateOwnerTokenLookups(ctx, ownerID)
	}
	return err
}

// RevokeLinkedToken permanently revokes one linked token without deleting its row.
func (s *Store) RevokeLinkedToken(ctx context.Context, ownerID, tokenID string) error {
	err := s.Write(ctx, func(tx *sql.Tx) error {
		statement := fmt.Sprintf(`UPDATE api_tokens SET revoked_at=?,revoked_reason='owner' WHERE %s=? AND owner_id=? AND kind='linked' AND revoked_at IS NULL`, s.tokenIDColumnName())
		result, err := tx.ExecContext(ctx, statement, time.Now().UTC().Unix(), tokenID, ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrInvalidToken
		}
		return nil
	})
	if err == nil {
		s.invalidateOwnerTokenLookups(ctx, ownerID)
	}
	return err
}

// PurgeIdleOwners removes owners that have not used a token since the cutoff.
// This project does not persist owner-owned resources, so every owner has zero resources.
func (s *Store) PurgeIdleOwners(ctx context.Context, cutoff time.Time) (int64, error) {
	if err := s.FlushOwnerActivity(ctx); err != nil {
		return 0, err
	}
	var deleted int64
	var ownerIDs []string
	err := s.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM owners WHERE last_seen_at<?`, cutoff.UTC().Unix())
		if err != nil {
			return err
		}
		for rows.Next() {
			var ownerID string
			if err := rows.Scan(&ownerID); err != nil {
				_ = rows.Close()
				return err
			}
			ownerIDs = append(ownerIDs, ownerID)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM owners WHERE last_seen_at<?`, cutoff.UTC().Unix())
		if err != nil {
			return err
		}
		deleted, err = result.RowsAffected()
		return err
	})
	if err == nil {
		for _, ownerID := range ownerIDs {
			s.invalidateOwnerTokenLookups(ctx, ownerID)
		}
	}
	return deleted, err
}

func validLinkedTokenName(name string) bool {
	if name == "" || utf8.RuneCountInString(name) > 64 {
		return false
	}
	for _, char := range name {
		if char < 0x20 || char == 0x7f {
			return false
		}
	}
	return true
}

func randomBearerToken(prefix string) (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	var value strings.Builder
	value.WriteString(prefix)
	for value.Len() < len(prefix)+32 {
		var random [64]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", err
		}
		for _, b := range random {
			if b >= 248 {
				continue
			}
			value.WriteByte(alphabet[int(b)%len(alphabet)])
			if value.Len() == len(prefix)+32 {
				break
			}
		}
	}
	return value.String(), nil
}

func randomHex(bytes int) (string, error) {
	value := make([]byte, bytes)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func randomUUID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	// UUID v7 stores the current Unix millisecond timestamp in its first 48 bits.
	millis := uint64(time.Now().UnixMilli())
	value[0] = byte(millis >> 40)
	value[1] = byte(millis >> 32)
	value[2] = byte(millis >> 24)
	value[3] = byte(millis >> 16)
	value[4] = byte(millis >> 8)
	value[5] = byte(millis)
	value[6] = (value[6] & 0x0f) | 0x70
	value[8] = (value[8] & 0x3f) | 0x80
	hexValue := hex.EncodeToString(value)
	return hexValue[:8] + "-" + hexValue[8:12] + "-" + hexValue[12:16] + "-" + hexValue[16:20] + "-" + hexValue[20:], nil
}

func validBearerToken(token, prefix string) bool {
	if len(token) != len(prefix)+32 || !strings.HasPrefix(token, prefix) {
		return false
	}
	for _, char := range token[len(prefix):] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", char) {
			return false
		}
	}
	return true
}

func encryptToken(key []byte, token string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(token), nil)
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

func decryptToken(key []byte, encoded string) (string, error) {
	sealed, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode encrypted token: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < aead.NonceSize() {
		return "", errors.New("encrypted token is truncated")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("encrypted token authentication failed")
	}
	return string(plaintext), nil
}
