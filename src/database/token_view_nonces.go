package database

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ConsumeTokenViewNonce allows only one request to consume a signed reveal nonce.
func (s *Store) ConsumeTokenViewNonce(ctx context.Context, nonce string, expiresAt, now time.Time) (bool, error) {
	if s == nil || s.writeDB == nil || nonce == "" {
		return false, errors.New("token view nonce store is unavailable")
	}
	expires := expiresAt.UTC().Unix()
	current := now.UTC().Unix()
	if expires <= current {
		return false, nil
	}
	var inserted bool
	err := s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO token_view_nonces(nonce,expires_at) SELECT ?,? WHERE ?>?`, nonce, expires, expires, current)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		inserted = count == 1
		return nil
	})
	return inserted, err
}

// PurgeExpiredTokenViewNonces removes consumed reveal nonces after their validity window.
func (s *Store) PurgeExpiredTokenViewNonces(ctx context.Context, now time.Time) error {
	if s == nil || s.writeDB == nil {
		return errors.New("token view nonce store is unavailable")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM token_view_nonces WHERE expires_at<=?`, now.UTC().Unix())
		return err
	})
}
