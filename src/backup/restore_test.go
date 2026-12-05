package backup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateVerifyEncryptedRestoreRoundTrip(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: '8080'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  token: old-token\n  backup:\n    encryption_password: correct horse\n"), 0600); err != nil {
		t.Fatal(err)
	}
	options := Options{ProjectName: "wordList", Version: "1.2.3", BackupDir: backupDir, ConfigDir: configDir,
		Password: "backup-secret", DirectoryMode: 0700, DiskThreshold: 100, Retention: Retention{MaxBackups: 1},
		AppSecrets: map[string]string{"installation_secret": "install", "csrf_token_secret": "csrf"}}
	created, err := Create(options)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := Verify(created.Path, "backup-secret", DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Encrypted || manifest.Type != "full" {
		t.Fatalf("verified manifest = %#v", manifest)
	}
	_, contents, err := loadArchive(mustRead(t, created.Path), "backup-secret", DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var archivedSecrets map[string]string
	if err := json.Unmarshal(contents["app_secrets.json"], &archivedSecrets); err != nil || archivedSecrets["installation_secret"] != "install" || archivedSecrets["csrf_token_secret"] != "csrf" {
		t.Fatalf("app secrets were not included in the backup: %v", err)
	}
	symlink := filepath.Join(root, "backup-link.tar.gz.enc")
	if err := os.Symlink(created.Path, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(symlink, "backup-secret", DefaultLimits()); err == nil {
		t.Fatal("backup symlink was accepted")
	}
	if _, err := Verify(created.Path, "wrong-password", DefaultLimits()); err == nil {
		t.Fatal("wrong backup password was accepted")
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: '9000'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var restoredSecrets map[string]string
	_, err = Restore(created.Path, "backup-secret", RestoreOptions{ConfigDir: configDir, Limits: DefaultLimits(), OperatorToken: "target-token",
		Authorized: true, Confirm: func() (bool, error) { return true, nil },
		AppSecretsWriter: func(values map[string]string) error { restoredSecrets = values; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	serverConfig, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverConfig), "8080") {
		t.Fatalf("server config was not restored: %s", serverConfig)
	}
	if restoredSecrets["installation_secret"] != "install" || restoredSecrets["csrf_token_secret"] != "csrf" {
		t.Fatalf("app secret rows were not restored: %#v", restoredSecrets)
	}
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secrets), "target-token") || strings.Contains(string(secrets), "old-token") {
		t.Fatalf("restore did not preserve target token and blank archived token: %s", secrets)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRestoreTargetsRollBackEarlierFiles(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "stage")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(stage, "new")
	if err := os.WriteFile(source, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "config.yml")
	if err := os.WriteFile(destination, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(root, "linked")
	if err := os.Symlink(filepath.Join(root, "missing"), linked); err != nil {
		t.Fatal(err)
	}
	err := installRestoreTargets(stage, []restoreTarget{
		{source: source, destination: destination, name: "server.yml"},
		{source: source, destination: filepath.Join(linked, "settings.yml"), name: "server.d/settings.yml"},
	})
	if err == nil {
		t.Fatal("expected invalid second destination to abort restore")
	}
	got, readErr := os.ReadFile(destination)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != "old" {
		t.Fatalf("destination after rollback = %q, want old", got)
	}
}

func TestRestoreOperatorTokenReplacesBlankBackupToken(t *testing.T) {
	got, err := restoreOperatorToken([]byte("server:\n  token: ''\nother: value\n"), "target-token")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "token: target-token") {
		t.Fatalf("restored config did not retain target token: %s", got)
	}
}

func TestNewProjectTempDirIsPrivateAndScoped(t *testing.T) {
	directory, err := NewProjectTempDir("restore-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if !strings.Contains(filepath.ToSlash(directory), "/apimgr/wordList-restore-test-") {
		t.Fatalf("temporary directory is not project scoped: %s", directory)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("temporary directory mode = %04o, want 0700", info.Mode().Perm())
	}
}
