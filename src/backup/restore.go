package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type RestoreOptions struct {
	ConfigDir        string
	DataDir          string
	Database         string
	CachePath        string
	TempDir          string
	Limits           Limits
	OperatorToken    string
	Authorized       bool
	Confirm          func() (bool, error)
	PasswordPrompt   func() (string, error)
	Audit            func(event string, fields map[string]any)
	BeforeInstall    func(map[string][]byte, map[string]string) error
	AppSecretsWriter func(map[string]string) error
}

// Restore verifies the entire archive before writing any restored file.
func Restore(path, password string, opts RestoreOptions) (Manifest, error) {
	if !opts.Authorized {
		return Manifest{}, errors.New("restore requires operator authorization")
	}
	if opts.Confirm == nil {
		return Manifest{}, errors.New("restore requires an interactive confirmation")
	}
	confirmed, err := opts.Confirm()
	if err != nil {
		return Manifest{}, fmt.Errorf("confirm restore: %w", err)
	}
	if !confirmed {
		return Manifest{}, errors.New("restore cancelled")
	}
	limits := normalizeLimits(opts.Limits)
	info, err := os.Lstat(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("inspect backup: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Manifest{}, errors.New("backup must be a regular file")
	}
	if info.Size() <= 0 || info.Size() > limits.MaxArchiveSize {
		return Manifest{}, fmt.Errorf("backup size %d is outside the allowed range", info.Size())
	}
	archive, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("read backup: %w", err)
	}
	wasEncrypted := bytes.HasPrefix(archive, []byte("BKUP1"))
	baseName := ""
	if wasEncrypted {
		if password == "" && opts.PasswordPrompt != nil {
			password, err = opts.PasswordPrompt()
			if err != nil {
				return Manifest{}, fmt.Errorf("read backup password: %w", err)
			}
		}
		if password == "" {
			return Manifest{}, errors.New("backup password is required")
		}
		archive, baseName, err = decryptArchive(archive, password)
		if err != nil {
			return Manifest{}, err
		}
	}
	manifest, contents, err := decodeTarGz(archive, limits)
	if err != nil {
		return Manifest{}, err
	}
	if wasEncrypted != manifest.Encrypted {
		return Manifest{}, errors.New("backup encryption header does not match manifest")
	}
	if manifest.Type == "incremental" {
		if wasEncrypted && baseName != manifest.BaseBackup {
			return Manifest{}, errors.New("encrypted backup base name does not match manifest")
		}
		if err := verifyIncrementalBase(path, password, manifest, limits); err != nil {
			return Manifest{}, err
		}
		basePath := filepath.Join(filepath.Dir(path), manifest.BaseBackup)
		baseBytes, err := os.ReadFile(basePath)
		if err != nil {
			return Manifest{}, fmt.Errorf("ERR_BASE_MISSING: %w", err)
		}
		baseManifest, baseContents, err := loadArchive(baseBytes, password, limits)
		if err != nil {
			return Manifest{}, fmt.Errorf("ERR_BASE_CORRUPT: %w", err)
		}
		manifest, contents, err = mergeIncremental(baseContents, contents, baseManifest, manifest, limits)
		if err != nil {
			return Manifest{}, err
		}
	}
	if manifest.Type != "full" {
		return Manifest{}, fmt.Errorf("unsupported backup type %q", manifest.Type)
	}
	if opts.ConfigDir == "" {
		return Manifest{}, errors.New("configuration directory is required")
	}
	if _, ok := contents["server.yml"]; !ok {
		return Manifest{}, errors.New("backup does not contain required server.yml")
	}
	if len(manifest.ExternalTLS) > 0 {
		if err := rewriteExternalTLS(contents, manifest.ExternalTLS, manifest.ExternalTLSConfig); err != nil {
			return Manifest{}, err
		}
	}
	appSecretsData, exists := contents["app_secrets.json"]
	if !exists {
		return Manifest{}, errors.New("backup is missing app_secrets.json")
	}
	var appSecrets map[string]string
	if err := json.Unmarshal(appSecretsData, &appSecrets); err != nil || appSecrets == nil {
		return Manifest{}, errors.New("backup app_secrets.json is invalid")
	}
	if opts.BeforeInstall != nil {
		if err := opts.BeforeInstall(contents, appSecrets); err != nil {
			return Manifest{}, fmt.Errorf("prepare restore contents: %w", err)
		}
	}
	for name := range contents {
		if isCacheArchivePath(name, opts.DataDir, opts.CachePath) {
			return Manifest{}, errors.New("backup contains a SQLite cache and cannot be restored")
		}
	}
	if opts.AppSecretsWriter == nil {
		return Manifest{}, errors.New("restore requires an app-secrets database writer")
	}
	if opts.OperatorToken != "" {
		if secrets, ok := contents["secrets.yml"]; ok {
			updated, err := restoreOperatorToken(secrets, opts.OperatorToken)
			if err != nil {
				return Manifest{}, fmt.Errorf("preserve target operator token: %w", err)
			}
			contents["secrets.yml"] = updated
		}
	}
	tempDir := opts.TempDir
	if tempDir == "" {
		var err error
		tempDir, err = newProjectTempDir("restore-")
		if err != nil {
			return Manifest{}, fmt.Errorf("create private restore temp directory: %w", err)
		}
		defer func() { _ = os.RemoveAll(tempDir) }()
	}
	stage, err := os.MkdirTemp(tempDir, "wordlist-restore-")
	if err != nil {
		return Manifest{}, fmt.Errorf("create private restore staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()
	if err := os.Chmod(stage, 0700); err != nil {
		return Manifest{}, err
	}
	for name, data := range contents {
		if name == manifestName || name == "app_secrets.json" {
			continue
		}
		record := findFile(manifest.Files, name)
		if record == nil {
			continue
		}
		if _, err := restoreDestination(name, opts); err != nil {
			return Manifest{}, err
		}
		if err := stageFile(stage, data, record); err != nil {
			return Manifest{}, err
		}
	}
	var targets []restoreTarget
	for _, name := range sortedContentNames(contents) {
		if name == manifestName || name == "app_secrets.json" {
			continue
		}
		record := findFile(manifest.Files, name)
		if record == nil {
			continue
		}
		destination, err := restoreDestination(name, opts)
		if err != nil {
			return Manifest{}, err
		}
		targets = append(targets, restoreTarget{source: filepath.Join(stage, "files", filepath.FromSlash(name)), destination: destination, name: name})
	}
	if err := installRestoreTargets(stage, targets); err != nil {
		return Manifest{}, err
	}
	if err := opts.AppSecretsWriter(appSecrets); err != nil {
		return Manifest{}, fmt.Errorf("restore app secrets: %w", err)
	}
	restoreAudit(opts, "backup.restored", map[string]any{"filename": filepath.Base(path)})
	return manifest, nil
}

func isCacheArchivePath(name, dataDir, cachePath string) bool {
	clean, err := cleanArchivePath(name)
	if err != nil || !strings.HasPrefix(clean, "data/") {
		return false
	}
	destination := filepath.Join(dataDir, filepath.FromSlash(strings.TrimPrefix(clean, "data/")))
	defaultCache := filepath.Join(dataDir, "db", "cache.db")
	return isCacheSourcePath(destination, defaultCache) || cachePath != "" && isCacheSourcePath(destination, cachePath)
}

func restoreOperatorToken(data []byte, token string) ([]byte, error) {
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	server, _ := document["server"].(map[string]any)
	if server == nil {
		server = make(map[string]any)
		document["server"] = server
	}
	server["token"] = token
	return yaml.Marshal(document)
}

func restoreAudit(opts RestoreOptions, event string, fields map[string]any) {
	if opts.Audit != nil {
		opts.Audit(event, fields)
	}
}

func decodeTarGz(data []byte, limits Limits) (Manifest, map[string][]byte, error) {
	return decodeTarGzContext(context.Background(), data, limits)
}

func decodeTarGzContext(ctx context.Context, data []byte, limits Limits) (Manifest, map[string][]byte, error) {
	if ctx == nil {
		return Manifest{}, nil, errors.New("backup context is required")
	}
	limits = normalizeLimits(limits)
	if len(data) == 0 || int64(len(data)) > limits.MaxArchiveSize {
		return Manifest{}, nil, errors.New("archive size is outside the allowed range")
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer func() { _ = gz.Close() }()
	reader := tar.NewReader(backupContextReader{ctx: ctx, reader: gz})
	contents := make(map[string][]byte)
	var expanded int64
	count := 0
	for {
		if err := ctx.Err(); err != nil {
			return Manifest{}, nil, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("read tar archive: %w", err)
		}
		name, err := cleanArchivePath(header.Name)
		if err != nil {
			return Manifest{}, nil, err
		}
		if _, exists := contents[name]; exists {
			return Manifest{}, nil, fmt.Errorf("duplicate archive path %q", name)
		}
		if header.Typeflag != tar.TypeReg {
			return Manifest{}, nil, fmt.Errorf("unsupported archive entry type for %q", name)
		}
		if header.Size < 0 || header.Size > limits.MaxFileSize {
			return Manifest{}, nil, fmt.Errorf("archive file %q exceeds the per-file size limit", name)
		}
		count++
		if count > limits.MaxFiles {
			return Manifest{}, nil, errors.New("archive has too many files")
		}
		expanded += header.Size
		if expanded > limits.MaxExpandedSize {
			return Manifest{}, nil, errors.New("archive exceeds expanded size limit")
		}
		file, err := io.ReadAll(io.LimitReader(reader, limits.MaxFileSize+1))
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("read archive file %q: %w", name, err)
		}
		if int64(len(file)) != header.Size {
			return Manifest{}, nil, fmt.Errorf("archive file %q is truncated", name)
		}
		contents[name] = file
	}
	if limits.MaxRatio > 0 && int64(len(data)) > 0 && expanded/int64(len(data)) > limits.MaxRatio {
		return Manifest{}, nil, errors.New("archive exceeds expanded-to-compressed ratio limit")
	}
	manifestBytes, ok := contents[manifestName]
	if !ok {
		return Manifest{}, nil, errors.New("archive manifest is missing")
	}
	appSecretsBytes, ok := contents["app_secrets.json"]
	if !ok {
		return Manifest{}, nil, errors.New("archive app_secrets.json is missing")
	}
	var appSecrets map[string]string
	if err := json.Unmarshal(appSecretsBytes, &appSecrets); err != nil || appSecrets == nil {
		return Manifest{}, nil, errors.New("archive app_secrets.json is invalid")
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return Manifest{}, nil, fmt.Errorf("invalid archive manifest: %w", err)
	}
	if manifest.Version == "" || manifest.CreatedAt.IsZero() || manifest.AppVersion == "" {
		return Manifest{}, nil, errors.New("archive manifest is missing required metadata")
	}
	if manifest.Type == "" {
		manifest.Type = "full"
	}
	if manifest.Checksum != checksumRecords(manifest.Files) {
		return Manifest{}, nil, errors.New("backup manifest checksum mismatch")
	}
	seen := make(map[string]bool, len(manifest.Files))
	for _, record := range manifest.Files {
		if err := ctx.Err(); err != nil {
			return Manifest{}, nil, err
		}
		name, err := cleanArchivePath(record.Path)
		if err != nil {
			return Manifest{}, nil, err
		}
		if name == manifestName || seen[name] {
			return Manifest{}, nil, fmt.Errorf("invalid or duplicate manifest file %q", name)
		}
		seen[name] = true
		file, ok := contents[name]
		if !ok {
			return Manifest{}, nil, fmt.Errorf("manifest file is missing from archive: %s", name)
		}
		if int64(len(file)) != record.Size {
			return Manifest{}, nil, fmt.Errorf("backup file size mismatch: %s", name)
		}
		sum := sha256.Sum256(file)
		if hex.EncodeToString(sum[:]) != record.SHA256 {
			return Manifest{}, nil, fmt.Errorf("backup checksum mismatch: %s", name)
		}
		if name == "server.db" {
			if err := verifySQLiteData(file); err != nil {
				return Manifest{}, nil, fmt.Errorf("backup database integrity check failed: %w", err)
			}
		}
	}
	if len(seen)+1 != len(contents) {
		return Manifest{}, nil, errors.New("archive contains files not listed in its manifest")
	}
	if manifest.Encrypted && manifest.EncryptionMethod != "AES-256-GCM" {
		return Manifest{}, nil, errors.New("unsupported backup encryption method")
	}
	return manifest, contents, nil
}

func verifySQLiteData(data []byte) error {
	if len(data) < 16 || string(data[:16]) != "SQLite format 3\x00" {
		return errors.New("server.db is not a SQLite database")
	}
	privateDir, err := newProjectTempDir("database-verify-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(privateDir) }()
	if err := os.Chmod(privateDir, 0700); err != nil {
		return err
	}
	path := filepath.Join(privateDir, "server.db")
	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String()+"?mode=ro")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	var result string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("SQLite integrity_check: %s", result)
	}
	return nil
}

func newProjectTempDir(prefix string) (string, error) {
	base := filepath.Join(os.TempDir(), "apimgr")
	if err := rejectSymlinkComponents(base); err != nil {
		return "", err
	}
	if err := os.MkdirAll(base, 0755); err != nil {
		return "", err
	}
	return os.MkdirTemp(base, "wordList-"+prefix)
}

// NewProjectTempDir creates a private project-scoped temporary directory.
func NewProjectTempDir(prefix string) (string, error) { return newProjectTempDir(prefix) }

func cleanArchivePath(value string) (string, error) {
	if value == "" || strings.Contains(value, "\\") || strings.HasPrefix(value, "/") || filepath.IsAbs(value) {
		return "", fmt.Errorf("invalid archive path %q", value)
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(value)))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("invalid archive path %q", value)
	}
	return clean, nil
}

func findFile(files []FileRecord, name string) *FileRecord {
	for index := range files {
		if files[index].Path == name {
			return &files[index]
		}
	}
	return nil
}

func restoreDestination(name string, opts RestoreOptions) (string, error) {
	if err := validateRestorePath(name); err != nil {
		return "", err
	}
	parts := strings.Split(name, "/")
	switch parts[0] {
	case "server.db":
		if opts.Database == "" {
			return "", errors.New("database destination is required to restore server.db")
		}
		return opts.Database, nil
	case "data":
		if opts.DataDir == "" {
			return "", errors.New("data directory is required to restore data files")
		}
		return filepath.Join(opts.DataDir, filepath.FromSlash(strings.TrimPrefix(name, "data/"))), nil
	case "ssl-external":
		return filepath.Join(opts.ConfigDir, "ssl", filepath.Base(name)), nil
	default:
		return filepath.Join(opts.ConfigDir, filepath.FromSlash(name)), nil
	}
}

func rewriteExternalTLS(contents map[string][]byte, files, sources map[string]string) error {
	byConfig := make(map[string]map[string]string)
	for key, archivePath := range files {
		if key != "cert" && key != "key" {
			return fmt.Errorf("invalid external TLS key %q", key)
		}
		source := sources[key]
		if source == "" {
			source = "server.yml"
		}
		clean, err := cleanArchivePath(source)
		if err != nil || (clean != "server.yml" && !strings.HasPrefix(clean, "server.d/")) {
			return fmt.Errorf("invalid TLS configuration source %q", source)
		}
		if byConfig[clean] == nil {
			byConfig[clean] = make(map[string]string)
		}
		byConfig[clean][key] = archivePath
	}
	for configPath, references := range byConfig {
		data, exists := contents[configPath]
		if !exists {
			return fmt.Errorf("backup is missing TLS configuration source %s", configPath)
		}
		var document map[string]any
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse backed up TLS configuration %s: %w", configPath, err)
		}
		server, _ := document["server"].(map[string]any)
		ssl, _ := server["ssl"].(map[string]any)
		if ssl == nil {
			return fmt.Errorf("backup TLS configuration %s has no server.ssl section", configPath)
		}
		for key, archivePath := range references {
			ssl[key] = filepath.ToSlash(filepath.Join("ssl", filepath.Base(archivePath)))
		}
		updated, err := yaml.Marshal(document)
		if err != nil {
			return fmt.Errorf("encode restored TLS configuration %s: %w", configPath, err)
		}
		contents[configPath] = updated
	}
	return nil
}

func validateRestorePath(name string) error {
	clean, err := cleanArchivePath(name)
	if err != nil {
		return err
	}
	allowed := map[string]bool{"server.yml": true, "secrets.yml": true, "server.d": true, "assets": true, "template": true, "security": true, "ssl": true, "ssl-external": true, "server.db": true, "data": true, "app_secrets.json": true}
	root := strings.SplitN(clean, "/", 2)[0]
	if !allowed[root] {
		return fmt.Errorf("archive path %q is outside the supported backup contents", name)
	}
	return nil
}

func stageFile(stage string, data []byte, record *FileRecord) error {
	clean, err := cleanArchivePath(record.Path)
	if err != nil {
		return err
	}
	path := filepath.Join(stage, "files", filepath.FromSlash(clean))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	mode := os.FileMode(0600)
	if strings.HasPrefix(record.Path, "data/") || strings.HasPrefix(record.Path, "assets/") || strings.HasPrefix(record.Path, "template/") || strings.HasPrefix(record.Path, "server.d/") {
		mode = 0644
	}
	if strings.HasPrefix(record.Path, "ssl/") || strings.HasPrefix(record.Path, "ssl-external/") {
		mode = 0600
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		return fmt.Errorf("stage restored file %s: %w", record.Path, err)
	}
	return nil
}

func installStagedFile(source, destination, archiveName string) error {
	if err := rejectSymlinkComponents(filepath.Dir(destination)); err != nil {
		return fmt.Errorf("validate restore destination: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return fmt.Errorf("create restore destination %s: %w", filepath.Dir(destination), err)
	}
	if info, err := os.Lstat(destination); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("restore destination is a symbolic link: %s", destination)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	mode := os.FileMode(0644)
	if archiveName == "server.yml" || archiveName == "secrets.yml" || archiveName == "server.db" || strings.HasPrefix(archiveName, "server.d/") || strings.HasPrefix(archiveName, "ssl/") || strings.HasPrefix(archiveName, "ssl-external/") || strings.HasPrefix(archiveName, "data/") {
		mode = 0600
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".restore-*")
	if err != nil {
		return fmt.Errorf("create restore temporary file: %w", err)
	}
	tempPath := temporary.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, destination); err != nil {
		return fmt.Errorf("install restored file %s: %w", destination, err)
	}
	return nil
}

type restoreTarget struct{ source, destination, name string }
type restoreBackup struct{ destination, backup string }

func installRestoreTargets(stage string, targets []restoreTarget) error {
	var originals []restoreBackup
	installed := make([]string, 0, len(targets))
	var createdDirs []string
	rollback := func() error {
		var failures []string
		for i := len(installed) - 1; i >= 0; i-- {
			if err := os.Remove(installed[i]); err != nil && !os.IsNotExist(err) {
				failures = append(failures, err.Error())
			}
		}
		for i := len(originals) - 1; i >= 0; i-- {
			original := originals[i]
			if err := os.Rename(original.backup, original.destination); err != nil {
				failures = append(failures, err.Error())
			}
		}
		for i := len(createdDirs) - 1; i >= 0; i-- {
			if err := os.Remove(createdDirs[i]); err != nil && !os.IsNotExist(err) {
				failures = append(failures, err.Error())
			}
		}
		if len(failures) != 0 {
			return fmt.Errorf("restore rollback failed: %s", strings.Join(failures, "; "))
		}
		return nil
	}
	for _, target := range targets {
		if err := rejectSymlinkComponents(filepath.Dir(target.destination)); err != nil {
			return errors.Join(fmt.Errorf("validate restore destination: %w", err), rollback())
		}
		if err := ensureRestoreParent(filepath.Dir(target.destination), &createdDirs); err != nil {
			return errors.Join(fmt.Errorf("create restore destination: %w", err), rollback())
		}
		if info, err := os.Lstat(target.destination); err == nil {
			if !info.Mode().IsRegular() {
				return errors.Join(fmt.Errorf("restore destination is not a regular file: %s", target.destination), rollback())
			}
			backupFile, err := os.CreateTemp(filepath.Dir(target.destination), ".restore-backup-*")
			if err != nil {
				return errors.Join(fmt.Errorf("stage existing restore destination: %w", err), rollback())
			}
			backupPath := backupFile.Name()
			if err := backupFile.Close(); err != nil {
				_ = os.Remove(backupPath)
				return errors.Join(err, rollback())
			}
			if err := os.Remove(backupPath); err != nil {
				return errors.Join(err, rollback())
			}
			if err := os.Rename(target.destination, backupPath); err != nil {
				return errors.Join(fmt.Errorf("preserve existing restore destination: %w", err), rollback())
			}
			originals = append(originals, restoreBackup{destination: target.destination, backup: backupPath})
		} else if !os.IsNotExist(err) {
			return errors.Join(err, rollback())
		}
		if err := installStagedFile(target.source, target.destination, target.name); err != nil {
			if rollbackErr := rollback(); rollbackErr != nil {
				return errors.Join(err, rollbackErr)
			}
			return err
		}
		installed = append(installed, target.destination)
	}
	for _, original := range originals {
		if err := os.Remove(original.backup); err != nil {
			return fmt.Errorf("remove restore rollback file: %w", err)
		}
	}
	return nil
}

func ensureRestoreParent(path string, created *[]string) error {
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return err
	}
	volume := filepath.VolumeName(absolute)
	current := volume + string(filepath.Separator)
	relative := strings.TrimPrefix(absolute, current)
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		if component == "" || component == "." {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			if err := os.Mkdir(current, 0700); err != nil {
				return err
			}
			*created = append(*created, current)
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("restore parent is not a real directory: %s", current)
		}
	}
	return nil
}

func sortedContentNames(contents map[string][]byte) []string {
	result := make([]string, 0, len(contents))
	for name := range contents {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}
