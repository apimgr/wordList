package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const encryptionKeyRotationGrace = 30 * 24 * time.Hour

// PrepareEncryptionKeyRotation atomically stores the prior AES key wrapped by
// the replacement key and its grace deadline. Repeating it is safe only when
// the existing marker describes the same rotation.
func (s *Store) PrepareEncryptionKeyRotation(ctx context.Context, previous, current []byte, rotatedAt time.Time) error {
	if s.DatabaseDegraded() {
		return ErrSecretRotationWhileDegraded
	}
	if len(previous) != 32 || len(current) != 32 {
		return errors.New("encryption keys must be 32 bytes")
	}
	wrapped, err := encryptToken(current, string(previous))
	if err != nil {
		return fmt.Errorf("wrap previous encryption key: %w", err)
	}
	until := rotatedAt.UTC().Add(encryptionKeyRotationGrace).Format(time.RFC3339Nano)
	return s.Write(ctx, func(tx *sql.Tx) error {
		var existing string
		err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='encryption_key_previous'`).Scan(&existing)
		if err == nil {
			unwrapped, decryptErr := decryptToken(current, existing)
			if decryptErr == nil && unwrapped == string(previous) {
				return nil
			}
			return errors.New("an encryption-key rotation is already pending")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES('encryption_key_previous',?,?)`, wrapped, rotatedAt.UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES('encryption_key_previous_until',?,?)`, until, rotatedAt.UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES('encryption_key_rotation_audit_pending',?,?)`, rotatedAt.UTC().Format(time.RFC3339Nano), rotatedAt.UTC().Format(time.RFC3339Nano))
		return err
	})
}

// EncryptionKeyRotationAuditPending reports whether a completed or recoverable
// rotation still needs its required audit event.
func (s *Store) EncryptionKeyRotationAuditPending(ctx context.Context) (bool, error) {
	value, err := s.AppSecret(ctx, "encryption_key_rotation_audit_pending")
	return value != "", err
}

// ClearEncryptionKeyRotationAuditPending clears the marker after audit append.
func (s *Store) ClearEncryptionKeyRotationAuditPending(ctx context.Context) error {
	return s.DeleteAppSecret(ctx, "encryption_key_rotation_audit_pending")
}

// DiscardOrphanedPreviousEncryptionKey removes a previous-key marker that
// cannot be unwrapped by the persisted active key after its stage file is gone.
func (s *Store) DiscardOrphanedPreviousEncryptionKey(ctx context.Context, current []byte) (bool, error) {
	if len(current) != 32 {
		return false, errors.New("current encryption key must be 32 bytes")
	}
	wrapped, err := s.AppSecret(ctx, "encryption_key_previous")
	if err != nil || wrapped == "" {
		return false, err
	}
	if _, err := decryptToken(current, wrapped); err == nil {
		return false, nil
	}
	if err := s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until','encryption_key_rotation_audit_pending')`)
		return err
	}); err != nil {
		return false, err
	}
	return true, nil
}

// PreviousEncryptionKey returns the wrapped previous key only during grace.
func (s *Store) PreviousEncryptionKey(ctx context.Context, current []byte, now time.Time) ([]byte, error) {
	if len(current) != 32 {
		return nil, errors.New("current encryption key must be 32 bytes")
	}
	wrapped, err := s.AppSecret(ctx, "encryption_key_previous")
	if err != nil || wrapped == "" {
		return nil, err
	}
	until, err := s.AppSecret(ctx, "encryption_key_previous_until")
	if err != nil {
		return nil, err
	}
	deadline, err := time.Parse(time.RFC3339Nano, until)
	if err != nil || !deadline.After(now.UTC()) {
		return nil, errors.New("previous encryption key grace period has expired")
	}
	decoded, err := decryptToken(current, wrapped)
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("previous encryption key cannot be unwrapped")
	}
	return []byte(decoded), nil
}

// DeleteExpiredPreviousEncryptionKey retires the wrapped key and its deadline
// after the grace period, using one transaction so no orphan marker remains.
func (s *Store) DeleteExpiredPreviousEncryptionKey(ctx context.Context, now time.Time) (bool, error) {
	deleted := false
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var until string
		err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='encryption_key_previous_until'`).Scan(&until)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		deadline, err := time.Parse(time.RFC3339Nano, until)
		if err != nil {
			return errors.New("previous encryption key retirement timestamp is invalid")
		}
		if deadline.After(now.UTC()) {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN ('encryption_key_previous','encryption_key_previous_until')`); err != nil {
			return err
		}
		deleted = true
		return nil
	})
	return deleted, err
}

// ReencryptAtRest migrates token ciphertext and AES-encrypted report bodies
// and contacts in bounded batches. It may be retried after interruption.
func (s *Store) ReencryptAtRest(ctx context.Context, current, previous []byte) error {
	if len(current) != 32 || len(previous) != 32 {
		return errors.New("current and previous encryption keys must be 32 bytes")
	}
	if err := s.reencryptTokenRows(ctx, current, previous); err != nil {
		return err
	}
	return s.reencryptSecurityReportRows(ctx, current, previous)
}

type encryptedValueRow struct {
	id    string
	value string
}

func (s *Store) reencryptTokenRows(ctx context.Context, current, previous []byte) error {
	column := s.tokenIDColumnName()
	cursor := ""
	for {
		rows := make([]encryptedValueRow, 0, 100)
		if err := s.Write(ctx, func(tx *sql.Tx) error {
			result, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT %s,token_enc FROM api_tokens WHERE %s>? ORDER BY %s LIMIT 100`, column, column, column), cursor)
			if err != nil {
				return err
			}
			for result.Next() {
				var row encryptedValueRow
				if err := result.Scan(&row.id, &row.value); err != nil {
					_ = result.Close()
					return err
				}
				rows = append(rows, row)
			}
			if err := result.Err(); err != nil {
				_ = result.Close()
				return err
			}
			return result.Close()
		}); err != nil {
			return fmt.Errorf("read token encryption batch: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}
		var failedRow string
		err := s.Write(ctx, func(tx *sql.Tx) error {
			for _, row := range rows {
				replacement, changed, err := reencryptCiphertext(row.value, current, previous)
				if err != nil {
					failedRow = row.id
					return fmt.Errorf("decrypt api_tokens row %s during key rotation: %w", row.id, err)
				}
				if changed {
					if _, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE api_tokens SET token_enc=? WHERE %s=?`, column), replacement, row.id); err != nil {
						return err
					}
				}
				cursor = row.id
			}
			return nil
		})
		if err != nil {
			if failedRow != "" {
				s.recordDecryptFailure("api_tokens", failedRow)
			}
			return fmt.Errorf("reencrypt api_tokens batch: %w", err)
		}
	}
}

type encryptedReportRow struct {
	trackingID string
	body       string
	algorithm  string
	contact    sql.NullString
}

func (s *Store) reencryptSecurityReportRows(ctx context.Context, current, previous []byte) error {
	cursor := ""
	for {
		rows := make([]encryptedReportRow, 0, 100)
		if err := s.Write(ctx, func(tx *sql.Tx) error {
			result, err := tx.QueryContext(ctx, `SELECT tracking_id,body_enc,body_alg,CAST(contact_enc AS TEXT) FROM security_reports WHERE tracking_id>? ORDER BY tracking_id LIMIT 100`, cursor)
			if err != nil {
				return err
			}
			for result.Next() {
				var row encryptedReportRow
				if err := result.Scan(&row.trackingID, &row.body, &row.algorithm, &row.contact); err != nil {
					_ = result.Close()
					return err
				}
				rows = append(rows, row)
			}
			if err := result.Err(); err != nil {
				_ = result.Close()
				return err
			}
			return result.Close()
		}); err != nil {
			return fmt.Errorf("read security report encryption batch: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}
		var failedRow string
		err := s.Write(ctx, func(tx *sql.Tx) error {
			for _, row := range rows {
				var body, contact string
				changed := false
				if row.algorithm == "aes-256-gcm" {
					var err error
					body, changed, err = reencryptCiphertext(row.body, current, previous)
					if err != nil {
						failedRow = row.trackingID
						return fmt.Errorf("decrypt security_reports row %s during key rotation: %w", row.trackingID, err)
					}
				}
				if row.contact.Valid && row.contact.String != "" {
					var contactChanged bool
					var err error
					contact, contactChanged, err = reencryptCiphertext(row.contact.String, current, previous)
					if err != nil {
						failedRow = row.trackingID
						return fmt.Errorf("decrypt security_reports contact row %s during key rotation: %w", row.trackingID, err)
					}
					changed = changed || contactChanged
				}
				if changed {
					if row.algorithm == "aes-256-gcm" {
						if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc=?,contact_enc=?,updated_at=CURRENT_TIMESTAMP WHERE tracking_id=?`, body, nullableCiphertext(contact, row.contact.Valid), row.trackingID); err != nil {
							return err
						}
					} else if row.contact.Valid {
						if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET contact_enc=?,updated_at=CURRENT_TIMESTAMP WHERE tracking_id=?`, nullableCiphertext(contact, true), row.trackingID); err != nil {
							return err
						}
					}
				}
				cursor = row.trackingID
			}
			return nil
		})
		if err != nil {
			if failedRow != "" {
				s.recordDecryptFailure("security_reports", failedRow)
			}
			return fmt.Errorf("reencrypt security_reports batch: %w", err)
		}
	}
}

func reencryptCiphertext(encoded string, current, previous []byte) (string, bool, error) {
	if _, err := decryptToken(current, encoded); err == nil {
		return encoded, false, nil
	}
	plaintext, err := decryptToken(previous, encoded)
	if err != nil {
		return "", false, errors.New("ciphertext is unreadable by the current and grace keys")
	}
	replacement, err := encryptToken(current, plaintext)
	if err != nil {
		return "", false, err
	}
	return replacement, true, nil
}

func (s *Store) decryptAtRestWithGrace(ctx context.Context, current []byte, encoded string) (string, string, error) {
	plaintext, err := decryptToken(current, encoded)
	if err == nil {
		return plaintext, encoded, nil
	}
	previous, err := s.PreviousEncryptionKey(ctx, current, time.Now().UTC())
	if err != nil || len(previous) != 32 {
		return "", "", errors.New("encrypted value is unreadable by the current or grace key")
	}
	plaintext, err = decryptToken(previous, encoded)
	if err != nil {
		return "", "", errors.New("encrypted value is unreadable by the current or grace key")
	}
	replacement, err := encryptToken(current, plaintext)
	if err != nil {
		return "", "", err
	}
	return plaintext, replacement, nil
}

func nullableCiphertext(value string, valid bool) any {
	if !valid {
		return nil
	}
	return []byte(value)
}
