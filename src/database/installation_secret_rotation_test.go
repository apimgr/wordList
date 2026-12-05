package database

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestInstallationSecretRotationGraceAuditAndRetirement(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	oldSecret, err := store.InstallationSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	newSecret := []byte("abcdef0123456789abcdef0123456789")
	rotatedAt := time.Now().UTC()
	if err := store.RotateInstallationSecret(ctx, newSecret, rotatedAt); err != nil {
		t.Fatal(err)
	}
	current, previous, err := store.InstallationSecretsForValidation(ctx, rotatedAt.Add(time.Hour))
	if err != nil || string(current) != string(newSecret) || string(previous) != string(oldSecret) {
		t.Fatalf("current/previous installation secrets = (%x, %x), %v", current, previous, err)
	}
	if pending, err := store.InstallationSecretRotationAuditPending(ctx); err != nil || !pending {
		t.Fatalf("audit pending = %v, %v; want true, nil", pending, err)
	}
	if err := store.RotateInstallationSecret(ctx, oldSecret, rotatedAt.Add(2*time.Hour)); err == nil {
		t.Fatal("second installation-secret rotation was accepted during grace")
	}
	expiredAt := rotatedAt.Add(8 * 24 * time.Hour)
	current, previous, err = store.InstallationSecretsForValidation(ctx, expiredAt)
	if err != nil || string(current) != string(newSecret) || len(previous) != 0 {
		t.Fatalf("expired current/previous installation secrets = (%x, %x), %v", current, previous, err)
	}
	retired, err := store.DeleteExpiredPreviousInstallationSecret(ctx, expiredAt)
	if err != nil || !retired {
		t.Fatalf("retire expired previous secret = %v, %v", retired, err)
	}
	if previous, err := store.AppSecret(ctx, "installation_secret_previous"); err != nil || previous != "" {
		t.Fatalf("previous secret after retirement = %q, %v", previous, err)
	}
	if err := store.ClearInstallationSecretRotationAuditPending(ctx); err != nil {
		t.Fatal(err)
	}
	if pending, err := store.InstallationSecretRotationAuditPending(ctx); err != nil || pending {
		t.Fatalf("cleared audit pending = %v, %v; want false, nil", pending, err)
	}
}
