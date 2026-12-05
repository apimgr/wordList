package pgp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testInstallationSecret = []byte("0123456789abcdef0123456789abcdef")

func newTestFiles(t *testing.T, secret []byte) *Files {
	t.Helper()
	files, err := NewFiles(t.TempDir(), secret)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestFilesStorePrivateKeyEncryptedAndRestricted(t *testing.T) {
	files := newTestFiles(t, testInstallationSecret)
	pair := newTestKeyPair(t, "WordList Security <security@example.test>")
	if err := files.SavePair(pair); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(filepath.Join(files.Directory(), privateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), "BEGIN PGP PRIVATE KEY BLOCK") || !strings.HasPrefix(string(stored), privateFilePrefix) {
		t.Fatal("private-key file is not encrypted")
	}
	for _, path := range []string{files.Directory(), filepath.Join(files.Directory(), privateKeyFile), filepath.Join(files.Directory(), publicKeyFile)} {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		want := os.FileMode(0600)
		if info.IsDir() {
			want = 0700
		}
		if info.Mode().Perm() != want {
			t.Errorf("permissions for %s = %04o, want %04o", path, info.Mode().Perm(), want)
		}
	}
	loaded, err := files.LoadPair()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Fingerprint != pair.Fingerprint || string(loaded.Private) != string(pair.Private) {
		t.Fatal("loaded keypair differs from saved keypair")
	}
	if err := files.SavePair(pair); err == nil {
		t.Fatal("SavePair overwrote an existing keypair")
	}
}

func TestFilesPrivateKeyRequiresOriginalInstallationSecret(t *testing.T) {
	files := newTestFiles(t, testInstallationSecret)
	if err := files.SavePair(newTestKeyPair(t, "WordList Security <security@example.test>")); err != nil {
		t.Fatal(err)
	}
	wrong := make([]byte, len(testInstallationSecret))
	copy(wrong, testInstallationSecret)
	wrong[0] ^= 0xff
	other, err := NewFiles(filepath.Dir(files.Directory()), wrong)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.LoadPair(); err == nil {
		t.Fatal("LoadPair accepted a different installation secret")
	}
}

func TestFilesReencryptPrivateKeyWithNewInstallationSecret(t *testing.T) {
	previous := testInstallationSecret
	next := []byte("abcdef0123456789abcdef0123456789")
	oldFiles := newTestFiles(t, previous)
	pair := newTestKeyPair(t, "WordList Security <security@example.test>")
	if err := oldFiles.SavePair(pair); err != nil {
		t.Fatal(err)
	}
	newFiles, err := NewFiles(filepath.Dir(oldFiles.Directory()), next)
	if err != nil {
		t.Fatal(err)
	}
	if err := newFiles.ReencryptPrivateKey(previous); err != nil {
		t.Fatal(err)
	}
	loaded, err := newFiles.LoadPair()
	if err != nil || loaded.Fingerprint != pair.Fingerprint || string(loaded.Private) != string(pair.Private) {
		t.Fatalf("re-encrypted PGP keypair = %#v, %v", loaded, err)
	}
	if _, err := oldFiles.LoadPair(); err == nil {
		t.Fatal("old installation secret still decrypts re-encrypted PGP private key")
	}
	if err := newFiles.ReencryptPrivateKey(previous); err != nil {
		t.Fatalf("re-encryption recovery was not idempotent: %v", err)
	}
}

func TestFilesStagedRecoveryUsesCommittedFingerprint(t *testing.T) {
	files := newTestFiles(t, testInstallationSecret)
	oldPair := newTestKeyPair(t, "WordList Security <security@example.test>")
	newPair := newTestKeyPair(t, "WordList Security <security@example.test>")
	if err := files.SavePair(oldPair); err != nil {
		t.Fatal(err)
	}
	if err := files.StagePair(newPair); err != nil {
		t.Fatal(err)
	}
	if recovered, err := files.RecoverStaged(oldPair.Fingerprint); err != nil || recovered {
		t.Fatalf("uncommitted recovery = %t, %v", recovered, err)
	}
	if files.exists(stagedPublicKeyFile) || files.exists(stagedPrivateKeyFile) {
		t.Fatal("uncommitted staged key files were not removed")
	}
	if err := files.StagePair(newPair); err != nil {
		t.Fatal(err)
	}
	if recovered, err := files.RecoverStaged(newPair.Fingerprint); err != nil || !recovered {
		t.Fatalf("committed recovery = %t, %v", recovered, err)
	}
	active, err := files.LoadPair()
	if err != nil || active.Fingerprint != newPair.Fingerprint {
		t.Fatalf("active pair after recovery = %q, %v", active.Fingerprint, err)
	}
	oldPrivate, err := files.LoadOldPrivate()
	if err != nil || string(oldPrivate) != string(oldPair.Private) {
		t.Fatalf("retired private key = %v", err)
	}
}

func TestPublicKeyArchiveSupportsRetriesAcrossRotation(t *testing.T) {
	files := newTestFiles(t, testInstallationSecret)
	oldPair := newTestKeyPair(t, "WordList Security <security@example.test>")
	newPair := newTestKeyPair(t, "WordList Security <security@example.test>")
	if err := files.SavePair(oldPair); err != nil {
		t.Fatal(err)
	}
	if err := files.SavePublicArchive(oldPair); err != nil {
		t.Fatal(err)
	}
	if err := files.StagePair(newPair); err != nil {
		t.Fatal(err)
	}
	if err := files.CommitStaged(); err != nil {
		t.Fatal(err)
	}
	if err := files.SavePublicArchive(newPair); err != nil {
		t.Fatal(err)
	}
	for _, pair := range []KeyPair{oldPair, newPair} {
		publicKey, err := files.LoadPublicForFingerprint(pair.Fingerprint)
		if err != nil {
			t.Fatalf("LoadPublicForFingerprint(%s): %v", pair.Fingerprint, err)
		}
		if fingerprint, err := Fingerprint(publicKey); err != nil || fingerprint != pair.Fingerprint {
			t.Fatalf("archived fingerprint = %q, %v", fingerprint, err)
		}
	}
	if _, err := files.LoadPublicForFingerprint(strings.Repeat("A", 40)); err == nil {
		t.Fatal("missing public-key archive was accepted")
	}
}

func TestFilesRecoverFinishesAfterPublicKeyRename(t *testing.T) {
	files := newTestFiles(t, testInstallationSecret)
	oldPair := newTestKeyPair(t, "WordList Security <security@example.test>")
	newPair := newTestKeyPair(t, "WordList Security <security@example.test>")
	if err := files.SavePair(oldPair); err != nil {
		t.Fatal(err)
	}
	if err := files.StagePair(newPair); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(files.path(privateKeyFile), files.path(retiredPrivateFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(files.path(stagedPublicKeyFile), files.path(publicKeyFile)); err != nil {
		t.Fatal(err)
	}
	if recovered, err := files.RecoverStaged(newPair.Fingerprint); err != nil || !recovered {
		t.Fatalf("partial-commit recovery = %t, %v", recovered, err)
	}
	if _, err := os.Stat(files.path(retiredAtFile)); err != nil {
		t.Fatalf("partial-commit recovery did not record the retired key timestamp: %v", err)
	}
	active, err := files.LoadPair()
	if err != nil || active.Fingerprint != newPair.Fingerprint {
		t.Fatalf("active pair after partial recovery = %q, %v", active.Fingerprint, err)
	}
}

func TestFilesRotationRefreshesRetiredKeyMarker(t *testing.T) {
	files := newTestFiles(t, testInstallationSecret)
	first := newTestKeyPair(t, "WordList Security <security@example.test>")
	second := newTestKeyPair(t, "WordList Security <security@example.test>")
	third := newTestKeyPair(t, "WordList Security <security@example.test>")
	if err := files.SavePair(first); err != nil {
		t.Fatal(err)
	}
	if err := files.StagePair(second); err != nil {
		t.Fatal(err)
	}
	if err := files.CommitStaged(); err != nil {
		t.Fatal(err)
	}
	markerPath := files.path(retiredAtFile)
	oldTime := time.Now().UTC().Add(-31 * 24 * time.Hour)
	if err := os.WriteFile(markerPath, []byte(oldTime.Format(time.RFC3339Nano)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := files.StagePair(third); err != nil {
		t.Fatal(err)
	}
	if err := files.CommitStaged(); err != nil {
		t.Fatal(err)
	}
	marker, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	markedAt, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(marker)))
	if err != nil || markedAt.Before(oldTime.Add(24*time.Hour)) {
		t.Fatalf("retired PGP timestamp = %q, %v; expected refreshed timestamp", marker, err)
	}
	if err := files.RetireOldPrivate(); err != nil {
		t.Fatal(err)
	}
	if files.exists(retiredAtFile) {
		t.Fatal("retirement marker remains after key retirement")
	}
}

func TestFilesDeleteRemovesCurrentStagedAndRetiredKeys(t *testing.T) {
	files := newTestFiles(t, testInstallationSecret)
	oldPair := newTestKeyPair(t, "WordList Security <security@example.test>")
	newPair := newTestKeyPair(t, "WordList Security <security@example.test>")
	if err := files.SavePair(oldPair); err != nil {
		t.Fatal(err)
	}
	if err := files.StagePair(newPair); err != nil {
		t.Fatal(err)
	}
	if err := files.CommitStaged(); err != nil {
		t.Fatal(err)
	}
	if err := files.Delete(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{publicKeyFile, privateKeyFile, stagedPublicKeyFile, stagedPrivateKeyFile, retiredPrivateFile, retiredAtFile} {
		if files.exists(name) {
			t.Errorf("key file %s remains after delete", name)
		}
	}
}
