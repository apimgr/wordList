package database

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEncryptionRotationDecryptFailureUsesStructuredHandler(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	oldKey := []byte("0123456789abcdef0123456789abcdef")
	newKey := []byte("abcdef0123456789abcdef0123456789")
	ownerID, _, err := store.CreateOwnerToken(ctx, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := store.ListOwnerTokens(ctx, ownerID)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("owner token rows = %#v, %v", tokens, err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE api_tokens SET token_enc=? WHERE id=?`, "enc:v1:invalid", tokens[0].ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var gotTable, gotRowID string
	store.SetDecryptFailureHandler(func(table, rowID string) {
		gotTable, gotRowID = table, rowID
	})
	if err := store.ReencryptAtRest(ctx, newKey, oldKey); err == nil {
		t.Fatal("corrupt token ciphertext passed key rotation")
	}
	if gotTable != "api_tokens" || gotRowID != tokens[0].ID {
		t.Fatalf("decrypt failure = (%q, %q); want (api_tokens, %q)", gotTable, gotRowID, tokens[0].ID)
	}
}

func TestSecretRotationsAreRefusedWhileDatabaseIsDegraded(t *testing.T) {
	store := &Store{cache: &SQLiteCache{degraded: true}}
	if err := store.PrepareEncryptionKeyRotation(context.Background(), []byte("old"), []byte("new"), time.Now()); !errors.Is(err, ErrSecretRotationWhileDegraded) {
		t.Fatalf("encryption key rotation error=%v", err)
	}
	if err := store.RotateInstallationSecret(context.Background(), []byte("next"), time.Now()); !errors.Is(err, ErrSecretRotationWhileDegraded) {
		t.Fatalf("installation secret rotation error=%v", err)
	}
}

func TestEncryptionKeyRotationReencryptsStoredData(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	oldKey := []byte("0123456789abcdef0123456789abcdef")
	newKey := []byte("abcdef0123456789abcdef0123456789")
	ownerID, primary, err := store.CreateOwnerToken(ctx, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	linked, linkedToken, err := store.CreateLinkedToken(ctx, oldKey, ownerID, "rotation-test", nil, 5)
	if err != nil {
		t.Fatal(err)
	}
	reportID, err := store.CreateSecurityReport(ctx, oldKey, SecurityReportSubmission{
		IDWindow: 100, Severity: "high", Component: "API",
		Body: map[string]any{"summary": "encrypted finding"}, Contact: map[string]any{"email": "researcher@example.com"},
		CreditPref: "no", StatusToken: "private-status-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := store.ListOwnerTokens(ctx, ownerID)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("owner tokens before rotation = %#v, %v", tokens, err)
	}
	rotatedAt := time.Now().UTC()
	if err := store.PrepareEncryptionKeyRotation(ctx, oldKey, newKey, rotatedAt); err != nil {
		t.Fatal(err)
	}
	previous, err := store.PreviousEncryptionKey(ctx, newKey, rotatedAt.Add(time.Minute))
	if err != nil || string(previous) != string(oldKey) {
		t.Fatalf("wrapped previous key did not match the active predecessor, error = %v", err)
	}
	primaryFound := false
	for _, token := range tokens {
		if token.Kind == "primary" {
			got, err := store.RevealToken(ctx, newKey, ownerID, token.ID)
			if err != nil || got != primary {
				t.Fatalf("grace-key primary token reveal = %q, %v", got, err)
			}
			primaryFound = true
		}
	}
	if !primaryFound {
		t.Fatal("primary token row was absent before rotation")
	}
	contact, err := store.SecurityReportContact(ctx, reportID, newKey)
	if err != nil || contact["email"] != "researcher@example.com" {
		t.Fatalf("grace-key report contact = %#v, %v", contact, err)
	}
	if err := store.ReencryptAtRest(ctx, newKey, previous); err != nil {
		t.Fatal(err)
	}
	tokens, err = store.ListOwnerTokens(ctx, ownerID)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("owner tokens = %#v, %v", tokens, err)
	}
	for _, token := range tokens {
		got, err := store.RevealToken(ctx, newKey, ownerID, token.ID)
		if err != nil {
			t.Errorf("reveal re-encrypted token %s: %v", token.ID, err)
		} else if token.Kind == "primary" && got != primary || token.Kind == "linked" && got != linkedToken {
			t.Errorf("revealed %s token = %q", token.Kind, got)
		}
	}
	if _, err := store.RevealToken(ctx, oldKey, ownerID, linked.ID); err == nil {
		t.Error("old key still decrypts the linked token after eager re-encryption")
	}
	contact, err = store.SecurityReportContact(ctx, reportID, newKey)
	if err != nil || contact["email"] != "researcher@example.com" {
		t.Fatalf("re-encrypted report contact = %#v, %v", contact, err)
	}
	var body, contactCiphertext []byte
	if err := store.ReadDB().QueryRowContext(ctx, `SELECT body_enc,contact_enc FROM security_reports WHERE tracking_id=?`, reportID).Scan(&body, &contactCiphertext); err != nil {
		t.Fatal(err)
	}
	if _, err := decryptToken(oldKey, string(body)); err == nil {
		t.Error("old key still decrypts the AES report body")
	}
	if _, err := decryptToken(oldKey, string(contactCiphertext)); err == nil {
		t.Error("old key still decrypts the report contact")
	}
	if err := store.ReencryptAtRest(ctx, newKey, previous); err != nil {
		t.Fatalf("repeated rotation recovery was not idempotent: %v", err)
	}
	if err := store.PrepareEncryptionKeyRotation(ctx, newKey, oldKey, rotatedAt.Add(2*time.Minute)); err == nil || !strings.Contains(err.Error(), "already pending") {
		t.Fatalf("second rotation error = %v; want pending-rotation refusal", err)
	}
	expiredAt := rotatedAt.Add(31 * 24 * time.Hour)
	if _, err := store.PreviousEncryptionKey(ctx, newKey, expiredAt); err == nil || !strings.Contains(err.Error(), "grace period has expired") {
		t.Fatalf("expired previous key error = %v", err)
	}
	retired, err := store.DeleteExpiredPreviousEncryptionKey(ctx, expiredAt)
	if err != nil || !retired {
		t.Fatalf("retire expired previous key = %v, %v", retired, err)
	}
	if previous, err := store.AppSecret(ctx, "encryption_key_previous"); err != nil || previous != "" {
		t.Fatalf("previous key after retirement = %q, %v", previous, err)
	}
}

func TestDiscardOrphanedPreviousEncryptionKeyAndAuditMarker(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	oldKey := []byte("0123456789abcdef0123456789abcdef")
	newKey := []byte("abcdef0123456789abcdef0123456789")
	if err := store.PrepareEncryptionKeyRotation(ctx, oldKey, newKey, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if discarded, err := store.DiscardOrphanedPreviousEncryptionKey(ctx, newKey); err != nil || discarded {
		t.Fatalf("discard with active replacement key = %v, %v; want false, nil", discarded, err)
	}
	if pending, err := store.EncryptionKeyRotationAuditPending(ctx); err != nil || !pending {
		t.Fatalf("audit pending = %v, %v; want true, nil", pending, err)
	}
	if discarded, err := store.DiscardOrphanedPreviousEncryptionKey(ctx, oldKey); err != nil || !discarded {
		t.Fatalf("discard orphaned wrapped key = %v, %v; want true, nil", discarded, err)
	}
	if value, err := store.AppSecret(ctx, "encryption_key_previous"); err != nil || value != "" {
		t.Fatalf("orphaned previous key = %q, %v; want empty", value, err)
	}
	if pending, err := store.EncryptionKeyRotationAuditPending(ctx); err != nil || pending {
		t.Fatalf("orphaned rotation audit pending = %v, %v; want false, nil", pending, err)
	}
	if err := store.PrepareEncryptionKeyRotation(ctx, oldKey, newKey, time.Now().UTC()); err != nil {
		t.Fatalf("rotation could not be retried after orphan discard: %v", err)
	}
	if pending, err := store.EncryptionKeyRotationAuditPending(ctx); err != nil || !pending {
		t.Fatalf("retry audit pending = %v, %v; want true, nil", pending, err)
	}
	if err := store.ClearEncryptionKeyRotationAuditPending(ctx); err != nil {
		t.Fatal(err)
	}
	if pending, err := store.EncryptionKeyRotationAuditPending(ctx); err != nil || pending {
		t.Fatalf("cleared audit pending = %v, %v; want false, nil", pending, err)
	}
}
