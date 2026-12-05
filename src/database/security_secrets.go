package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

const hmacSecretGrace = 7 * 24 * time.Hour

// ImportLegacySecuritySecrets copies pre-database rotation values without
// overwriting rows that already have a canonical value.
func (s *Store) ImportLegacySecuritySecrets(ctx context.Context, values map[string]string, currentEncryptionKey []byte) error {
	if s == nil {
		return errors.New("security secret storage is unavailable")
	}
	if len(values) == 0 {
		return nil
	}
	if len(currentEncryptionKey) != 32 {
		return errors.New("current encryption key is invalid")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		needsLegacyExpiry := func(secretName, expiryInputName, expiryStoredName string) (bool, error) {
			if values[secretName] == "" || values[expiryInputName] != "" {
				return false, nil
			}
			var secretExists, expiryExists int
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM app_secrets WHERE name=?)`, secretName).Scan(&secretExists); err != nil {
				return false, err
			}
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM app_secrets WHERE name=?)`, expiryStoredName).Scan(&expiryExists); err != nil {
				return false, err
			}
			return secretExists == 0 && expiryExists == 0, nil
		}
		for _, pair := range [][3]string{
			{"installation_secret_previous", "installation_secret_previous_expires", "installation_secret_previous_until"},
			{"encryption_key_previous", "encryption_key_previous_expires", "encryption_key_previous_until"},
		} {
			missing, err := needsLegacyExpiry(pair[0], pair[1], pair[2])
			if err != nil {
				return err
			}
			if missing {
				return fmt.Errorf("legacy %s has no expiry", pair[0])
			}
		}
		importValue := func(name, value string, transform func(string) (string, error)) error {
			if value == "" {
				return nil
			}
			var existing string
			err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, name).Scan(&existing)
			if err == nil {
				return nil
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if transform != nil {
				value, err = transform(value)
				if err != nil {
					return err
				}
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, time.Now().UTC().Format(time.RFC3339Nano))
			return err
		}
		importKey := func(name, value string) error {
			if value == "" {
				return nil
			}
			return importValue(name, value, func(encoded string) (string, error) {
				decoded, err := base64.RawStdEncoding.DecodeString(encoded)
				if err != nil {
					decoded, err = base64.StdEncoding.DecodeString(encoded)
				}
				if err != nil || len(decoded) != 32 {
					return "", fmt.Errorf("legacy %s is invalid", name)
				}
				return base64.RawStdEncoding.EncodeToString(decoded), nil
			})
		}
		for _, name := range []string{"installation_secret", "installation_secret_previous"} {
			if err := importKey(name, values[name]); err != nil {
				return err
			}
		}
		if err := importValue("installation_secret_previous_until", values["installation_secret_previous_expires"], normalizeLegacySecretExpiry); err != nil {
			return err
		}
		if err := importValue("encryption_key_previous", values["encryption_key_previous"], func(encoded string) (string, error) {
			if _, err := decryptToken(currentEncryptionKey, encoded); err == nil {
				return encoded, nil
			}
			decoded, err := base64.RawStdEncoding.DecodeString(encoded)
			if err != nil {
				decoded, err = base64.StdEncoding.DecodeString(encoded)
			}
			if err != nil || len(decoded) != 32 {
				return "", errors.New("legacy previous encryption key is invalid")
			}
			return encryptToken(currentEncryptionKey, string(decoded))
		}); err != nil {
			return err
		}
		return importValue("encryption_key_previous_until", values["encryption_key_previous_expires"], normalizeLegacySecretExpiry)
	})
}

func normalizeLegacySecretExpiry(value string) (string, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return "", errors.New("legacy secret expiry is invalid")
	}
	return parsed.UTC().Format(time.RFC3339Nano), nil
}

// EnsureSecuritySecrets creates generated HMAC keys and rotates them on their
// specified schedule before the server accepts requests.
func (s *Store) EnsureSecuritySecrets(ctx context.Context, operatorTokenRegenerated bool, now time.Time) error {
	if s == nil {
		return errors.New("security secret storage is unavailable")
	}
	if s.DatabaseDegraded() {
		return ErrSecretRotationWhileDegraded
	}
	now = now.UTC()
	candidates := make(map[string]string, 3)
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		value := make([]byte, 32)
		if _, err := rand.Read(value); err != nil {
			return fmt.Errorf("generate %s: %w", name, err)
		}
		candidates[name] = base64.RawStdEncoding.EncodeToString(value)
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		inserted := make(map[string]bool, len(candidates))
		for name, value := range candidates {
			result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, name, value, now.Format(time.RFC3339Nano))
			if err != nil {
				return fmt.Errorf("initialize %s: %w", name, err)
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			inserted[name] = count == 1
		}
		for _, rotation := range []struct {
			name  string
			age   time.Duration
			force bool
		}{
			{name: "cookie_signing_key", age: 90 * 24 * time.Hour},
			{name: "csrf_token_secret", age: 180 * 24 * time.Hour, force: operatorTokenRegenerated},
		} {
			if inserted[rotation.name] {
				continue
			}
			var current, updatedAt string
			if err := tx.QueryRowContext(ctx, `SELECT value,updated_at FROM app_secrets WHERE name=?`, rotation.name).Scan(&current, &updatedAt); err != nil {
				return fmt.Errorf("read %s metadata: %w", rotation.name, err)
			}
			decoded, err := base64.RawStdEncoding.DecodeString(current)
			if err != nil || len(decoded) != 32 {
				return fmt.Errorf("stored %s is invalid", rotation.name)
			}
			created, err := time.Parse(time.RFC3339Nano, updatedAt)
			if err != nil {
				return fmt.Errorf("stored %s timestamp is invalid", rotation.name)
			}
			if !rotation.force && now.Sub(created) < rotation.age {
				continue
			}
			until := now.Add(hmacSecretGrace).Format(time.RFC3339Nano)
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, rotation.name+"_previous", current, now.Format(time.RFC3339Nano)); err != nil {
				return fmt.Errorf("preserve previous %s: %w", rotation.name, err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, rotation.name+"_previous_until", until, now.Format(time.RFC3339Nano)); err != nil {
				return fmt.Errorf("set previous %s grace deadline: %w", rotation.name, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,updated_at=? WHERE name=?`, candidates[rotation.name], now.Format(time.RFC3339Nano), rotation.name); err != nil {
				return fmt.Errorf("rotate %s: %w", rotation.name, err)
			}
		}
		return nil
	})
}

// HMACSecretsForValidation returns a generated HMAC secret and its previous
// value only while the seven-day grace period remains active.
func (s *Store) HMACSecretsForValidation(ctx context.Context, name string, now time.Time) ([]byte, []byte, error) {
	if s == nil || name != "cookie_signing_key" && name != "csrf_token_secret" {
		return nil, nil, errors.New("unsupported HMAC secret")
	}
	decode := func(name string) ([]byte, error) {
		encoded, err := s.AppSecret(ctx, name)
		if err != nil {
			return nil, err
		}
		secret, err := base64.RawStdEncoding.DecodeString(encoded)
		if err != nil || len(secret) != 32 {
			return nil, fmt.Errorf("stored %s is invalid", name)
		}
		return secret, nil
	}
	current, err := decode(name)
	if err != nil {
		return nil, nil, err
	}
	previous, err := s.AppSecret(ctx, name+"_previous")
	if err != nil || previous == "" {
		return current, nil, err
	}
	until, err := s.AppSecret(ctx, name+"_previous_until")
	if err != nil {
		return nil, nil, err
	}
	deadline, err := time.Parse(time.RFC3339Nano, until)
	if err != nil {
		return nil, nil, fmt.Errorf("stored %s grace deadline is invalid", name)
	}
	if !deadline.After(now.UTC()) {
		return current, nil, nil
	}
	previousSecret, err := base64.RawStdEncoding.DecodeString(previous)
	if err != nil || len(previousSecret) != 32 {
		return nil, nil, fmt.Errorf("stored previous %s is invalid", name)
	}
	return current, previousSecret, nil
}

// DeleteExpiredPreviousHMACSecrets removes prior cookie and CSRF signing keys
// after their seven-day validation grace period.
func (s *Store) DeleteExpiredPreviousHMACSecrets(ctx context.Context, now time.Time) (int, error) {
	if s == nil {
		return 0, errors.New("security secret storage is unavailable")
	}
	deleted := 0
	err := s.Write(ctx, func(tx *sql.Tx) error {
		for _, name := range []string{"cookie_signing_key", "csrf_token_secret"} {
			var until string
			err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, name+"_previous_until").Scan(&until)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			deadline, err := time.Parse(time.RFC3339Nano, until)
			if err != nil {
				return fmt.Errorf("stored %s grace deadline is invalid", name)
			}
			if deadline.After(now.UTC()) {
				continue
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN (?,?)`, name+"_previous", name+"_previous_until"); err != nil {
				return err
			}
			deleted++
		}
		return nil
	})
	return deleted, err
}
