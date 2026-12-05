package database

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

const installationSecretRotationGrace = 7 * 24 * time.Hour

// RotateInstallationSecret atomically preserves the prior secret for grace
// validation and activates the replacement secret.
func (s *Store) RotateInstallationSecret(ctx context.Context, next []byte, rotatedAt time.Time) error {
	if s.DatabaseDegraded() {
		return ErrSecretRotationWhileDegraded
	}
	if len(next) != 32 {
		return errors.New("replacement installation secret must be 32 bytes")
	}
	if _, err := s.InstallationSecret(ctx); err != nil {
		return err
	}
	nextEncoded := base64.RawStdEncoding.EncodeToString(next)
	rotatedAt = rotatedAt.UTC()
	updatedAt := rotatedAt.Format(time.RFC3339Nano)
	previousUntil := rotatedAt.Add(installationSecretRotationGrace).Format(time.RFC3339Nano)
	return s.Write(ctx, func(tx *sql.Tx) error {
		var existing string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='installation_secret_previous'`).Scan(&existing); err == nil {
			return errors.New("an installation-secret rotation is already pending")
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var currentEncoded string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='installation_secret'`).Scan(&currentEncoded); err != nil {
			return fmt.Errorf("read current installation secret: %w", err)
		}
		current, err := base64.RawStdEncoding.DecodeString(currentEncoded)
		if err != nil || len(current) != 32 {
			return errors.New("stored installation secret is invalid")
		}
		previousEncoded := base64.RawStdEncoding.EncodeToString(current)
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES('installation_secret_previous',?,?)`, previousEncoded, updatedAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES('installation_secret_previous_until',?,?)`, previousUntil, updatedAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,updated_at=? WHERE name='installation_secret'`, nextEncoded, updatedAt); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES('installation_secret_rotation_audit_pending',?,?)`, updatedAt, updatedAt)
		return err
	})
}

// InstallationSecretsForValidation returns the active secret and a previous
// secret only while its seven-day grace period is valid.
func (s *Store) InstallationSecretsForValidation(ctx context.Context, now time.Time) ([]byte, []byte, error) {
	current, err := s.InstallationSecret(ctx)
	if err != nil {
		return nil, nil, err
	}
	encoded, err := s.AppSecret(ctx, "installation_secret_previous")
	if err != nil || encoded == "" {
		return current, nil, err
	}
	until, err := s.AppSecret(ctx, "installation_secret_previous_until")
	if err != nil {
		return nil, nil, err
	}
	deadline, err := time.Parse(time.RFC3339Nano, until)
	if err != nil {
		return nil, nil, errors.New("previous installation-secret expiry is invalid")
	}
	if !deadline.After(now.UTC()) {
		return current, nil, nil
	}
	previous, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil || len(previous) != 32 {
		return nil, nil, errors.New("previous installation secret is invalid")
	}
	return current, previous, nil
}

// PreviousInstallationSecret returns the prior secret during its grace period.
func (s *Store) PreviousInstallationSecret(ctx context.Context, now time.Time) ([]byte, error) {
	_, previous, err := s.InstallationSecretsForValidation(ctx, now)
	if err != nil {
		return nil, err
	}
	if len(previous) == 0 {
		return nil, nil
	}
	return previous, nil
}

// DeleteExpiredPreviousInstallationSecret retires the prior secret after grace.
func (s *Store) DeleteExpiredPreviousInstallationSecret(ctx context.Context, now time.Time) (bool, error) {
	deleted := false
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var until string
		err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='installation_secret_previous_until'`).Scan(&until)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		deadline, err := time.Parse(time.RFC3339Nano, until)
		if err != nil {
			return errors.New("previous installation-secret expiry is invalid")
		}
		if deadline.After(now.UTC()) {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN ('installation_secret_previous','installation_secret_previous_until')`); err != nil {
			return err
		}
		deleted = true
		return nil
	})
	return deleted, err
}

// InstallationSecretRotationAuditPending reports whether a rotation audit
// event still needs to be appended.
func (s *Store) InstallationSecretRotationAuditPending(ctx context.Context) (bool, error) {
	value, err := s.AppSecret(ctx, "installation_secret_rotation_audit_pending")
	return value != "", err
}

// ClearInstallationSecretRotationAuditPending clears the marker after audit.
func (s *Store) ClearInstallationSecretRotationAuditPending(ctx context.Context) error {
	return s.DeleteAppSecret(ctx, "installation_secret_rotation_audit_pending")
}
