package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSecretEncryptionRoundTripAndAuthentication(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	encoded, err := encryptSecret(key, "provider-secret")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, encryptedSecretPrefix) || strings.Contains(encoded, "provider-secret") {
		t.Fatalf("encrypted secret was not protected: %q", encoded)
	}
	decoded, err := decryptSecret(key, encoded)
	if err != nil || decoded != "provider-secret" {
		t.Fatalf("decryptSecret() = %q, %v", decoded, err)
	}
	wrongKey := []byte("abcdef0123456789abcdef0123456789")
	if _, err := decryptSecret(wrongKey, encoded); err == nil {
		t.Fatal("decryptSecret accepted a different key")
	}
}

func TestBackupPasswordLoadsEncryptedAndMigratesPlaintext(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	server := map[string]interface{}{"backup": map[string]interface{}{"encryption_password": "scheduled-secret"}}
	password, migrated, unreadable, err := loadBackupPassword(server, key)
	if err != nil || password != "scheduled-secret" || !migrated || unreadable {
		t.Fatalf("loadBackupPassword() = %q, %t, %t, %v", password, migrated, unreadable, err)
	}
	stored := server["backup"].(map[string]interface{})["encryption_password"].(string)
	if !strings.HasPrefix(stored, encryptedSecretPrefix) || strings.Contains(stored, "scheduled-secret") {
		t.Fatalf("backup password was not encrypted at rest: %q", stored)
	}
	password, migrated, unreadable, err = loadBackupPassword(server, key)
	if err != nil || password != "scheduled-secret" || migrated || unreadable {
		t.Fatalf("loadBackupPassword() after migration = %q, %t, %t, %v", password, migrated, unreadable, err)
	}
	wrongKey := []byte("abcdef0123456789abcdef0123456789")
	password, migrated, unreadable, err = loadBackupPassword(server, wrongKey)
	if err != nil || password != "" || migrated || !unreadable {
		t.Fatalf("loadBackupPassword() with a lost key = %q, %t, %t, %v", password, migrated, unreadable, err)
	}
}

func TestRestoreBackupPasswordIsEncryptedWithArchivedKey(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	data := []byte("server:\n  security:\n    encryption_key: " + base64.RawStdEncoding.EncodeToString(key) + "\n")
	updated, err := SetBackupPasswordInSecretsYAML(data, "new-scheduled-secret")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "new-scheduled-secret") {
		t.Fatal("restore password was written to secrets.yml in plaintext")
	}
	var document map[string]any
	if err := yaml.Unmarshal(updated, &document); err != nil {
		t.Fatal(err)
	}
	server := document["server"].(map[string]any)
	backup := server["backup"].(map[string]any)
	encoded := backup["encryption_password"].(string)
	password, err := decryptSecret(key, encoded)
	if err != nil || password != "new-scheduled-secret" {
		t.Fatalf("restored encrypted password = %q, %v", password, err)
	}
}

func TestLoadDNSCredentialsMigratesPlaintextAndKeepsSecretOutOfConfig(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	server := map[string]interface{}{}
	merged := map[string]any{"server": map[string]any{"ssl": map[string]any{"letsencrypt": map[string]any{"dns_credentials": map[string]any{"CF_DNS_API_TOKEN": "plaintext-token"}}}}}
	credentials, changed, err := loadDNSCredentials(server, merged, key)
	if err != nil || !changed || credentials["CF_DNS_API_TOKEN"] != "plaintext-token" {
		t.Fatalf("loadDNSCredentials() = %#v, %t, %v", credentials, changed, err)
	}
	ssl := server["ssl"].(map[string]interface{})
	letsencrypt := ssl["letsencrypt"].(map[string]interface{})
	stored := letsencrypt["dns_credentials"].(map[string]interface{})["CF_DNS_API_TOKEN"].(string)
	if !strings.HasPrefix(stored, encryptedSecretPrefix) {
		t.Fatalf("stored credential = %q", stored)
	}
}

func TestMigrateLegacyEncryptedDNSCredentialsIntoCanonicalSecrets(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	legacy, err := encryptSecret(key, `{"CLOUDFLARE_DNS_API_TOKEN":"provider-token"}`)
	if err != nil {
		t.Fatal(err)
	}
	merged := map[string]any{"server": map[string]any{"ssl": map[string]any{"dns01": map[string]any{"provider": "cloudflare", "credentials_encrypted": legacy}}}}
	serverValues := map[string]interface{}{}
	migrated, err := migrateLegacyEncryptedDNSCredentials(serverValues, merged, key)
	if err != nil || !migrated {
		t.Fatalf("migrateLegacyEncryptedDNSCredentials() = %t, %v", migrated, err)
	}
	credentials, changed, err := loadDNSCredentials(serverValues, merged, key)
	if err != nil || !changed || credentials["CLOUDFLARE_DNS_API_TOKEN"] != "provider-token" {
		t.Fatalf("loadDNSCredentials() = %#v, %t, %v", credentials, changed, err)
	}
	stored := configMapValue(serverValues, "ssl", "letsencrypt", "dns_credentials", "CLOUDFLARE_DNS_API_TOKEN").(string)
	if !strings.HasPrefix(stored, encryptedSecretPrefix) || strings.Contains(stored, "provider-token") {
		t.Fatalf("migrated credential is not encrypted: %q", stored)
	}
}

func TestMigrateLegacyEncryptedDNSCredentialsRejectsCollision(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	legacy, err := encryptSecret(key, `{"CF_DNS_API_TOKEN":"legacy-token"}`)
	if err != nil {
		t.Fatal(err)
	}
	merged := map[string]any{"server": map[string]any{"ssl": map[string]any{
		"dns01":       map[string]any{"credentials_encrypted": legacy},
		"letsencrypt": map[string]any{"dns_credentials": map[string]any{"CF_DNS_API_TOKEN": "canonical-token"}},
	}}}
	if migrated, err := migrateLegacyEncryptedDNSCredentials(map[string]interface{}{}, merged, key); err == nil || migrated {
		t.Fatalf("migrateLegacyEncryptedDNSCredentials() = %t, %v, want collision error", migrated, err)
	}
}

func TestMigrateLegacyEncryptedDNSCredentialsPreservesInvalidProviderInput(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	legacy, err := encryptSecret(key, `{"TEST_DNS_TOKEN":"provider-token"}`)
	if err != nil {
		t.Fatal(err)
	}
	merged := map[string]any{"server": map[string]any{"ssl": map[string]any{"dns01": map[string]any{
		"provider":              "not-a-real-provider",
		"credentials_encrypted": legacy,
	}}}}
	if migrated, err := migrateLegacyEncryptedDNSCredentials(map[string]interface{}{}, merged, key); err == nil || migrated {
		t.Fatalf("migrateLegacyEncryptedDNSCredentials() = %t, %v, want provider validation error", migrated, err)
	}
	if configMapValue(merged, "server", "ssl", "dns01", "provider") != "not-a-real-provider" || configMapValue(merged, "server", "ssl", "dns01", "credentials_encrypted") != legacy {
		t.Fatal("invalid legacy DNS provider input was changed during migration")
	}
	if configMapValue(merged, "server", "ssl", "letsencrypt", "dns_credentials") != nil {
		t.Fatal("invalid legacy DNS credentials were partially migrated")
	}
}

func TestRemoveDNSCredentialsFromConfigPreservesOtherSettings(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	input := "server:\n  ssl:\n    enabled: true\n    dns01:\n      credentials_encrypted: enc:v1:legacy-dns01\n    letsencrypt:\n      dns_provider: cloudflare\n      credentials_encrypted: enc:v1:legacy-letsencrypt\n      dns_credentials:\n        CF_DNS_API_TOKEN: plaintext-token\n  port: \"443\"\n"
	if err := os.WriteFile(configPath, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeDNSCredentialsFromConfig(directory); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "plaintext-token") || strings.Contains(string(data), "credentials_encrypted") || !strings.Contains(string(data), "cloudflare") || !strings.Contains(string(data), "443") {
		t.Fatalf("sanitized config lost unrelated values or retained credentials: %s", data)
	}
}

func TestRemoveDNSCredentialsFromConfigFollowsInTreeAreaSymlink(t *testing.T) {
	directory := t.TempDir()
	areaDir := filepath.Join(directory, "server.d")
	sourceDir := filepath.Join(areaDir, "source")
	if err := os.MkdirAll(sourceDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sourceDir, "ssl.yml")
	if err := os.WriteFile(target, []byte("server:\n  ssl:\n    letsencrypt:\n      dns_provider: cloudflare\n      credentials_encrypted: enc:v1:legacy\n"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(areaDir, "ssl.yml")
	if err := os.Symlink(filepath.Join("source", "ssl.yml"), alias); err != nil {
		t.Fatal(err)
	}
	if err := removeDNSCredentialsFromConfig(directory); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil || strings.Contains(string(data), "credentials_encrypted") || !strings.Contains(string(data), "cloudflare") {
		t.Fatalf("DNS migration target = %s, %v", data, err)
	}
	info, err := os.Lstat(alias)
	if err != nil {
		t.Fatalf("inspect DNS migration source symlink: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("DNS migration replaced its source symlink: mode=%v", info.Mode())
	}
}

func TestReadLegacyAppSecrets(t *testing.T) {
	values, err := readLegacyAppSecrets(map[string]any{"server": map[string]any{"security": map[string]any{
		"installation_secret":                  "current",
		"installation_secret_previous":         "previous",
		"installation_secret_previous_expires": "2026-01-01T00:00:00Z",
		"encryption_key_previous":              "encrypted-previous",
		"encryption_key_previous_expires":      "2026-02-01T00:00:00Z",
	}}})
	if err != nil || len(values) != 5 || values["installation_secret"] != "current" || values["encryption_key_previous"] != "encrypted-previous" {
		t.Fatalf("readLegacyAppSecrets() = %#v, %v", values, err)
	}
}

func TestRemoveLegacyAppSecretsPreservesOtherConfiguration(t *testing.T) {
	directory := t.TempDir()
	serverFile := filepath.Join(directory, "server.yml")
	input := "server:\n  port: \"8080\"\n  security:\n    installation_secret: old-secret\n    custom: keep\n"
	if err := os.WriteFile(serverFile, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	areaFile := filepath.Join(areaDir, "security.yml")
	if err := os.WriteFile(areaFile, []byte("server:\n  security:\n    encryption_key_previous: old-key\n    reports:\n      enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveLegacyAppSecretsFromConfig(directory); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{serverFile, areaFile} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "old-secret") || strings.Contains(string(data), "old-key") {
			t.Fatalf("legacy secrets remain in %s: %s", filepath.Base(file), data)
		}
	}
	serverData, err := os.ReadFile(serverFile)
	if err != nil || !strings.Contains(string(serverData), "8080") || !strings.Contains(string(serverData), "custom: keep") {
		t.Fatalf("unrelated server config was not preserved: %s, %v", serverData, err)
	}
	areaData, err := os.ReadFile(areaFile)
	if err != nil || !strings.Contains(string(areaData), "enabled: true") {
		t.Fatalf("unrelated security config was not preserved: %s, %v", areaData, err)
	}
	for _, backup := range []string{serverFile + ".bak", areaFile + ".bak"} {
		if _, err := os.Stat(backup); err != nil {
			t.Errorf("migration backup %s: %v", filepath.Base(backup), err)
		}
	}
}

func TestRemoveLegacyAppSecretsFollowsInTreeAreaSymlink(t *testing.T) {
	directory := t.TempDir()
	areaDir := filepath.Join(directory, "server.d")
	sourceDir := filepath.Join(areaDir, "source")
	if err := os.MkdirAll(sourceDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sourceDir, "security.yml")
	if err := os.WriteFile(target, []byte("server:\n  security:\n    installation_secret: legacy-value\n    reports:\n      enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(areaDir, "security.yml")
	if err := os.Symlink(filepath.Join("source", "security.yml"), alias); err != nil {
		t.Fatal(err)
	}
	if err := RemoveLegacyAppSecretsFromConfig(directory); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(alias)
	if err != nil {
		t.Fatalf("inspect area symlink: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("area symlink was replaced: mode=%v", info.Mode())
	}
	data, err := os.ReadFile(target)
	if err != nil || strings.Contains(string(data), "legacy-value") || !strings.Contains(string(data), "enabled: true") {
		t.Fatalf("target config after migration = %s, %v", data, err)
	}
	if _, err := os.Stat(alias + ".bak"); err != nil {
		t.Fatalf("symlink-source backup is missing: %v", err)
	}
}

func TestRemoveLegacyAppSecretsIgnoresOutOfTreeAreaSymlink(t *testing.T) {
	directory := t.TempDir()
	areaDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	externalDir := t.TempDir()
	target := filepath.Join(externalDir, "security.yml")
	original := []byte("server:\n  security:\n    installation_secret: external-value\n")
	if err := os.WriteFile(target, original, 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(areaDir, "security.yml")
	if err := os.Symlink(target, alias); err != nil {
		t.Fatal(err)
	}
	if err := RemoveLegacyAppSecretsFromConfig(directory); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != string(original) {
		t.Fatalf("out-of-tree config was changed: %s, %v", data, err)
	}
}
