package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func record(name string, data []byte) FileRecord {
	sum := sha256.Sum256(data)
	return FileRecord{Path: name, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
}

func TestFilesystemHelpers(t *testing.T) {
	directory := t.TempDir()
	total, available, err := VolumeStats(directory)
	if err != nil || total <= 0 || available < 0 || available > total {
		t.Fatalf("VolumeStats() = total %d, available %d, error %v", total, available, err)
	}
	first, err := FilesystemID(directory)
	if err != nil || first == "" {
		t.Fatalf("FilesystemID() = %q, %v", first, err)
	}
	second, err := FilesystemID(filepath.Join(directory, "."))
	if err != nil || second != first {
		t.Fatalf("FilesystemID() for same volume = %q, %v; want %q", second, err, first)
	}
	if _, _, err := VolumeStats(filepath.Join(directory, "missing")); err == nil {
		t.Fatal("VolumeStats() succeeded for a nonexistent path")
	}
	if _, err := FilesystemID(filepath.Join(directory, "missing")); err == nil {
		t.Fatal("FilesystemID() succeeded for a nonexistent path")
	}
}

func TestManifestUsesCanonicalChecksumFieldAndOrdering(t *testing.T) {
	files := []FileRecord{{Path: "z", SHA256: "bbb"}, {Path: "a", SHA256: "aaa"}}
	sum := sha256.Sum256([]byte("aaa  a\nbbb  z\n"))
	want := hex.EncodeToString(sum[:])
	if got := checksumRecords(files); got != want {
		t.Fatalf("canonical manifest checksum = %q, want %q", got, want)
	}
	encoded, err := json.Marshal(Manifest{Checksum: want})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["sha256"]; !ok {
		t.Fatalf("manifest omitted canonical sha256 field: %s", encoded)
	}
	if _, ok := fields["checksum"]; ok {
		t.Fatalf("manifest emitted noncanonical checksum field: %s", encoded)
	}
}

func TestBackupFailureRecordsStartedAndFailedEvents(t *testing.T) {
	tests := []struct {
		name string
		run  func(Options) error
	}{
		{name: "full", run: func(options Options) error { _, err := Create(options); return err }},
		{name: "incremental", run: func(options Options) error { _, err := CreateIncremental(options, "missing-base.tar.gz"); return err }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var events []string
			options := Options{BackupDir: t.TempDir(), Audit: func(event string, fields map[string]any) {
				events = append(events, event)
			}}
			if err := test.run(options); err == nil {
				t.Fatal("backup creation unexpectedly succeeded")
			}
			if len(events) != 2 || events[0] != "backup.started" || events[1] != "backup.failed" {
				t.Fatalf("backup audit events = %#v", events)
			}
		})
	}
}

func TestCollectFilesIncludesPGPKeyserverState(t *testing.T) {
	configDir := t.TempDir()
	securityDir := filepath.Join(configDir, "security")
	if err := os.Mkdir(securityDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"pgp.pub.asc":      "public key",
		"pgp.priv.asc.enc": "encrypted private key",
		"keyservers.state": "[]",
		"pgp.pub.0123456789ABCDEF0123456789ABCDEF01234567.asc": "archived public key",
	} {
		if err := os.WriteFile(filepath.Join(securityDir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := collectFilesContext(context.Background(), Options{BackupDir: t.TempDir(), ConfigDir: configDir})
	if err != nil {
		t.Fatal(err)
	}
	paths := make(map[string]bool, len(files))
	for _, file := range files {
		paths[file.name] = true
	}
	for _, path := range []string{"security/pgp.pub.asc", "security/pgp.priv.asc.enc", "security/keyservers.state", "security/pgp.pub.0123456789ABCDEF0123456789ABCDEF01234567.asc"} {
		if !paths[path] {
			t.Errorf("backup omitted PGP recovery file %q", path)
		}
	}
}

func TestCollectFilesExcludesConfiguredDatabaseCache(t *testing.T) {
	dataDir := t.TempDir()
	cachePath := filepath.Join(dataDir, "db", "cache.db")
	if err := os.MkdirAll(filepath.Dir(cachePath), 0700); err != nil {
		t.Fatal(err)
	}
	for path, value := range map[string]string{cachePath: "derived cache", cachePath + "-wal": "cache wal", filepath.Join(dataDir, "export.csv"): "user data"} {
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := collectFilesContext(context.Background(), Options{BackupDir: t.TempDir(), ConfigDir: t.TempDir(), DataDir: dataDir, IncludeData: true, CachePath: cachePath})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, file := range files {
		found[file.name] = true
	}
	if found["data/db/cache.db"] || found["data/db/cache.db-wal"] {
		t.Fatal("backup included the configured SQLite cache or its WAL")
	}
	if !found["data/export.csv"] {
		t.Fatal("backup omitted unrelated data file")
	}
	if !isCacheArchivePath("data/db/cache.db-shm", dataDir, cachePath) {
		t.Fatal("restore cache-path filter missed the SQLite shared-memory file")
	}
	if !isCacheArchivePath("data/db/cache.db", dataDir, "") {
		t.Fatal("restore cache-path filter missed the canonical cache path without explicit configuration")
	}
}

func TestEncryptedHeaderMatchesBackupContract(t *testing.T) {
	base := "wordList_backup_2026-01-01.tar.gz.enc"
	data, err := encryptArchive([]byte("payload"), "password", base)
	if err != nil {
		t.Fatal(err)
	}
	const headerBaseSize = 55
	if got, want := len(data)-16, headerBaseSize+len(base); got < want {
		t.Fatalf("encrypted header length = %d, want at least %d", got, want)
	}
	if string(data[:5]) != "BKUP1" || readUint32(data[21:25]) != 65536 || readUint32(data[25:29]) != 3 || readUint32(data[29:33]) != 4 || len(data[45:53]) != 8 {
		t.Fatalf("encrypted header fields do not match the fixed format: %x", data[:headerBaseSize])
	}
	keyID := string(data[45:53])
	if decoded, err := hex.DecodeString(keyID); err != nil || len(decoded) != 4 || strings.ToLower(keyID) != keyID {
		t.Fatalf("encrypted header key_id is not eight lowercase hexadecimal characters: %q", keyID)
	}
	if got := int(readUint16(data[53:55])); got != len(base) || string(data[55:55+got]) != base {
		t.Fatalf("encrypted header base length/name = %d/%q", got, data[55:55+got])
	}
	plain, actualBase, err := decryptArchive(data, "password")
	if err != nil || string(plain) != "payload" || actualBase != base {
		t.Fatalf("encrypted header round trip = %q/%q, %v", plain, actualBase, err)
	}
	malformed := append([]byte(nil), data...)
	malformed[21], malformed[22], malformed[23], malformed[24] = 0, 0x20, 0, 1
	if _, _, err := decryptArchive(malformed, "password"); err == nil || !strings.Contains(err.Error(), "invalid Argon2id") {
		t.Fatalf("unsafe Argon2id memory parameter was not rejected before derivation: %v", err)
	}
}

func TestArchivePathAndRestoreTargetValidation(t *testing.T) {
	for _, input := range []string{"../escape", "/absolute", `data\escape`, ""} {
		if _, err := cleanArchivePath(input); err == nil {
			t.Errorf("cleanArchivePath(%q) accepted an unsafe name", input)
		}
	}
	if got, err := cleanArchivePath("server.d/pages.yml"); err != nil || got != "server.d/pages.yml" {
		t.Fatalf("cleanArchivePath() = %q, %v", got, err)
	}
	for _, input := range []string{"unknown/file", "server.d/../../escape"} {
		if err := validateRestorePath(input); err == nil {
			t.Errorf("validateRestorePath(%q) accepted unsupported input", input)
		}
	}
	options := RestoreOptions{ConfigDir: "/config", DataDir: "/data", Database: "/db/server.db"}
	for name, want := range map[string]string{"server.yml": "/config/server.yml", "server.d/pages.yml": "/config/server.d/pages.yml", "security/pgp.priv.asc.enc": "/config/security/pgp.priv.asc.enc", "server.db": "/db/server.db", "data/export.csv": "/data/export.csv", "ssl-external/cert.pem": "/config/ssl/cert.pem", "ssl/syslog/ca.pem": "/config/ssl/syslog/ca.pem"} {
		got, err := restoreDestination(name, options)
		if err != nil || got != want {
			t.Errorf("restoreDestination(%q) = %q, %v", name, got, err)
		}
	}
}

func TestBackupIncludesRemoteSyslogTLSFilesWithoutIncludeSSL(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl", "syslog")
	if err := os.MkdirAll(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"ca.pem": "ca", "client.pem": "cert", "client.key": "key"} {
		if err := os.WriteFile(filepath.Join(sslDir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	serverConfig := []byte("server:\n  logs:\n    remote:\n      syslog:\n        tls:\n          ca_file: syslog/ca.pem\n          client_cert_file: syslog/client.pem\n          client_key_file: syslog/client.key\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), serverConfig, 0600); err != nil {
		t.Fatal(err)
	}
	var items []sourceFile
	if err := addReferencedTLS(&items, Options{ConfigDir: configDir}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"ssl/syslog/ca.pem": "ca", "ssl/syslog/client.pem": "cert", "ssl/syslog/client.key": "key"}
	for _, item := range items {
		if value, exists := want[item.name]; exists {
			if string(item.data) != value || item.mode.Perm() != 0600 {
				t.Errorf("backup entry %q = %q mode %04o", item.name, item.data, item.mode.Perm())
			}
			delete(want, item.name)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing remote syslog TLS files: %v", want)
	}
	if err := validateRestorePath("ssl/syslog/client.key"); err != nil {
		t.Fatalf("remote syslog TLS restore path rejected: %v", err)
	}
}

func TestRewriteExternalTLSPaths(t *testing.T) {
	contents := map[string][]byte{"server.yml": []byte("server:\n  ssl:\n    enabled: true\n    cert: /old/cert.pem\n    key: /old/key.pem\n")}
	err := rewriteExternalTLS(contents, map[string]string{"cert": "ssl-external/cert.pem", "key": "ssl-external/key.pem"}, map[string]string{"cert": "server.yml", "key": "server.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents["server.yml"]), "ssl/cert.pem") || !strings.Contains(string(contents["server.yml"]), "ssl/key.pem") {
		t.Fatalf("external TLS paths were not rewritten: %s", contents["server.yml"])
	}
	if err := rewriteExternalTLS(contents, map[string]string{"private": "ssl-external/key.pem"}, nil); err == nil {
		t.Fatal("invalid external TLS key was accepted")
	}
}

func TestMergeIncrementalAppliesChangesAndDeletes(t *testing.T) {
	baseServer, oldData := []byte("old"), []byte("remove")
	newServer, newData := []byte("new"), []byte("added")
	base := Manifest{Type: "full", Files: []FileRecord{record("server.yml", baseServer), record("data/old", oldData)}}
	increment := Manifest{Type: "incremental", SnapshotAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), Files: []FileRecord{record("server.yml", newServer), record("data/new", newData)}, Deleted: []string{"data/old"}}
	manifest, contents, err := mergeIncremental(map[string][]byte{"server.yml": baseServer, "data/old": oldData}, map[string][]byte{"server.yml": newServer, "data/new": newData}, base, increment, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Type != "full" || !manifest.SnapshotAt.Equal(increment.SnapshotAt) || string(contents["server.yml"]) != "new" || string(contents["data/new"]) != "added" {
		t.Fatalf("merged restore = %#v, %#v", manifest, contents)
	}
	if _, exists := contents["data/old"]; exists {
		t.Fatal("deleted file remains in merged restore")
	}
	if _, _, err := mergeIncremental(map[string][]byte{}, map[string][]byte{}, base, increment, Limits{MaxFiles: 1}); err == nil {
		t.Fatal("combined restore file limit was ignored")
	}
}

func TestBackupRetentionHelpersAndPartialSweep(t *testing.T) {
	if !falsey("disabled") || falsey("keep") {
		t.Fatal("falsey value detection is wrong")
	}
	if !isBackupName("wordList_backup_2026-01-02.tar.gz", "wordList") || isBackupName("other_backup_2026-01-02.tar.gz", "wordList") {
		t.Fatal("backup name recognition is wrong")
	}
	date := backupDate("wordList_backup_2026-01-02_030405.tar.gz", "wordList", time.Time{})
	if date.Format("2006-01-02") != "2026-01-02" {
		t.Fatalf("parsed backup date = %s", date)
	}
	if got, enabled, err := parseSizeCap("10%", 1000); err != nil || !enabled || got != 100 {
		t.Fatalf("parseSizeCap() = %d, %v, %v", got, enabled, err)
	}
	if _, _, err := parseSizeCap("bad", 1000); err == nil {
		t.Fatal("invalid size cap was accepted")
	}
	directory := t.TempDir()
	valid := filepath.Join(directory, "wordList_backup_2026-01-01.tar.gz")
	partial := filepath.Join(directory, ".wordList-incremental-failed.partial")
	for _, path := range []string{valid, partial} {
		if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := sweepPartialFiles(directory, "wordList"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(valid); err != nil {
		t.Fatal("valid backup was removed by pre-run sweep")
	}
	if _, err := os.Stat(partial); !os.IsNotExist(err) {
		t.Fatal("partial artifact was not removed")
	}
}

func TestRetentionEmitsDeletedArchiveAudit(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"wordList_backup_2026-01-01.tar.gz", "wordList_backup_2026-02-01.tar.gz"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var events []struct {
		name   string
		fields map[string]any
	}
	deleted, err := ApplyRetentionAuditedContext(context.Background(), directory, "wordList", Retention{MaxBackups: 1}, func(name string, fields map[string]any) {
		events = append(events, struct {
			name   string
			fields map[string]any
		}{name: name, fields: fields})
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 || deleted[0] != "wordList_backup_2026-01-01.tar.gz" {
		t.Fatalf("deleted archives = %#v", deleted)
	}
	if len(events) != 1 || events[0].name != "backup.deleted" || events[0].fields["filename"] != deleted[0] || events[0].fields["reason"] != "retention" {
		t.Fatalf("audit events = %#v", events)
	}
}

func TestRetentionAssignsEachFullToOnePriorityCategory(t *testing.T) {
	directory := t.TempDir()
	names := []string{
		"wordList_backup_2024-12-01.tar.gz",
		"wordList_backup_2025-01-01.tar.gz",
		"wordList_backup_2025-01-12.tar.gz",
		"wordList_backup_2025-01-15.tar.gz",
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("archive"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	deleted, err := ApplyRetentionContext(context.Background(), directory, "wordList", Retention{
		MaxBackups: 1, KeepWeekly: 1, KeepMonthly: 1, KeepYearly: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 0 {
		t.Fatalf("deleted archives = %#v, want every category filled by a distinct full", deleted)
	}
}

func TestBackupDirectoryFailureIncludesOwnershipDiagnostics(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(path, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	err := ensureWritableDir(path, 0700)
	if err == nil {
		t.Fatal("ensureWritableDir() accepted a file path")
	}
	for _, required := range []string{path, "owner ", "mode ", "running user "} {
		if !strings.Contains(err.Error(), required) {
			t.Errorf("diagnostic %q does not contain %q", err, required)
		}
	}
}
