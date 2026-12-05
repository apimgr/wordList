package database

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"
)

func TestSecurityHMACSecretsGenerateAndRotateWithinGrace(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := store.EnsureSecuritySecrets(ctx, false, created); err != nil {
		t.Fatal(err)
	}
	csrfBefore, _, err := store.HMACSecretsForValidation(ctx, "csrf_token_secret", created)
	if err != nil {
		t.Fatal(err)
	}
	cookieBefore, _, err := store.HMACSecretsForValidation(ctx, "cookie_signing_key", created)
	if err != nil {
		t.Fatal(err)
	}
	rotated := created.Add(91 * 24 * time.Hour)
	if err := store.EnsureSecuritySecrets(ctx, false, rotated); err != nil {
		t.Fatal(err)
	}
	csrfCurrent, csrfPrevious, err := store.HMACSecretsForValidation(ctx, "csrf_token_secret", rotated)
	if err != nil || string(csrfCurrent) != string(csrfBefore) || len(csrfPrevious) != 0 {
		t.Fatalf("unexpired CSRF secret changed during cookie rotation: previous=%t, err=%v", len(csrfPrevious) > 0, err)
	}
	cookieCurrent, cookiePrevious, err := store.HMACSecretsForValidation(ctx, "cookie_signing_key", rotated)
	if err != nil || string(cookieCurrent) == string(cookieBefore) || string(cookiePrevious) != string(cookieBefore) {
		t.Fatalf("cookie secret rotation = current_changed:%t previous_matches:%t error:%v", string(cookieCurrent) != string(cookieBefore), string(cookiePrevious) == string(cookieBefore), err)
	}
	if err := store.EnsureSecuritySecrets(ctx, true, rotated.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	csrfCurrent, csrfPrevious, err = store.HMACSecretsForValidation(ctx, "csrf_token_secret", rotated.Add(time.Hour))
	if err != nil || string(csrfCurrent) == string(csrfBefore) || string(csrfPrevious) != string(csrfBefore) {
		t.Fatalf("operator-token CSRF rotation = current_changed:%t previous_matches:%t error:%v", string(csrfCurrent) != string(csrfBefore), string(csrfPrevious) == string(csrfBefore), err)
	}
	_, csrfPrevious, err = store.HMACSecretsForValidation(ctx, "csrf_token_secret", rotated.Add(8*24*time.Hour))
	if err != nil || len(csrfPrevious) != 0 {
		t.Fatalf("expired CSRF grace secret = %d bytes, %v", len(csrfPrevious), err)
	}
	deleted, err := store.DeleteExpiredPreviousHMACSecrets(ctx, rotated.Add(8*24*time.Hour))
	if err != nil || deleted != 2 {
		t.Fatalf("retired HMAC secrets = %d, %v; want 2", deleted, err)
	}
	for _, name := range []string{"cookie_signing_key_previous", "cookie_signing_key_previous_until", "csrf_token_secret_previous", "csrf_token_secret_previous_until"} {
		if value, err := store.AppSecret(ctx, name); err != nil || value != "" {
			t.Errorf("retired HMAC secret %s = %q, %v", name, value, err)
		}
	}
}

func TestImportLegacySecuritySecretsPreservesCanonicalAndWrapsOldEncryptionKey(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	canonicalInstallation := []byte("canonical-installation-secret-32")
	legacyInstallation := []byte("legacy-installation-secret-00000")
	previousInstallation := []byte("previous-installation-secret-32b")
	currentEncryption := []byte("0123456789abcdef0123456789abcdef")
	previousEncryption := []byte("abcdef0123456789abcdef0123456789")
	if err := store.SetAppSecret(ctx, "installation_secret", base64.RawStdEncoding.EncodeToString(canonicalInstallation)); err != nil {
		t.Fatal(err)
	}
	rotatedAt := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	values := map[string]string{
		"installation_secret":                  base64.RawStdEncoding.EncodeToString(legacyInstallation),
		"installation_secret_previous":         base64.RawStdEncoding.EncodeToString(previousInstallation),
		"installation_secret_previous_expires": rotatedAt.Add(24 * time.Hour).Format(time.RFC3339Nano),
		"encryption_key_previous":              base64.RawStdEncoding.EncodeToString(previousEncryption),
		"encryption_key_previous_expires":      rotatedAt.Add(48 * time.Hour).Format(time.RFC3339Nano),
	}
	if err := store.ImportLegacySecuritySecrets(ctx, values, currentEncryption); err != nil {
		t.Fatal(err)
	}
	current, previous, err := store.InstallationSecretsForValidation(ctx, rotatedAt)
	if err != nil || string(current) != string(canonicalInstallation) || string(previous) != string(previousInstallation) {
		t.Fatalf("installation secrets = (%q, %q), %v", current, previous, err)
	}
	previousKey, err := store.PreviousEncryptionKey(ctx, currentEncryption, rotatedAt)
	if err != nil || string(previousKey) != string(previousEncryption) {
		t.Fatalf("previous encryption key = %q, %v", previousKey, err)
	}
}

func TestImportLegacySecuritySecretsSkipsExpiredLegacyFieldsWhenCanonicalRowsExist(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	currentEncryption := []byte("0123456789abcdef0123456789abcdef")
	rotatedAt := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	until := rotatedAt.Add(24 * time.Hour).Format(time.RFC3339Nano)
	wrappedPreviousEncryption, err := encryptToken(currentEncryption, "abcdef0123456789abcdef0123456789")
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"installation_secret_previous":       base64.RawStdEncoding.EncodeToString([]byte("previous-installation-secret-32b")),
		"installation_secret_previous_until": until,
		"encryption_key_previous":            wrappedPreviousEncryption,
		"encryption_key_previous_until":      until,
	} {
		if err := store.SetAppSecret(ctx, name, value); err != nil {
			t.Fatal(err)
		}
	}
	legacy := map[string]string{
		"installation_secret_previous": "invalid legacy value already superseded",
		"encryption_key_previous":      "invalid legacy value already superseded",
	}
	if err := store.ImportLegacySecuritySecrets(ctx, legacy, currentEncryption); err != nil {
		t.Fatalf("canonical rotation rows should take precedence: %v", err)
	}
}

func TestImportLegacySecuritySecretsRollsBackWhenLaterValueIsInvalid(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	currentEncryption := []byte("0123456789abcdef0123456789abcdef")
	until := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC).Format(time.RFC3339Nano)
	values := map[string]string{
		"installation_secret":                  base64.RawStdEncoding.EncodeToString([]byte("legacy-installation-secret-00000")),
		"installation_secret_previous":         base64.RawStdEncoding.EncodeToString([]byte("previous-installation-secret-32b")),
		"installation_secret_previous_expires": until,
		"encryption_key_previous":              "invalid-encryption-key",
		"encryption_key_previous_expires":      until,
	}
	if err := store.ImportLegacySecuritySecrets(ctx, values, currentEncryption); err == nil {
		t.Fatal("invalid previous encryption key was accepted")
	}
	for _, name := range []string{"installation_secret", "installation_secret_previous", "installation_secret_previous_until"} {
		if value, err := store.AppSecret(ctx, name); err != nil || value != "" {
			t.Errorf("failed import left app_secrets.%s = %q, %v", name, value, err)
		}
	}
}
