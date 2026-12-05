// Package backup creates and restores portable wordList state archives.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

const manifestName = "manifest.json"

type Limits struct {
	MaxArchiveSize  int64
	MaxExpandedSize int64
	MaxFiles        int
	MaxFileSize     int64
	MaxRatio        int64
}

func DefaultLimits() Limits {
	return Limits{MaxArchiveSize: 1 << 30, MaxExpandedSize: 4 << 30, MaxFiles: 10000, MaxFileSize: 512 << 20, MaxRatio: 100}
}

type Options struct {
	ProjectName     string
	Version         string
	BackupDir       string
	ConfigDir       string
	DataDir         string
	Database        string
	CachePath       string
	Password        string
	Compliance      bool
	IncludeSSL      bool
	IncludeData     bool
	Filename        string
	IncrementalName string
	Limits          Limits
	DirectoryMode   os.FileMode
	Retention       Retention
	DiskThreshold   float64
	Audit           func(event string, fields map[string]any)
	AppSecrets      map[string]string
	snapshotFiles   []sourceFile
	snapshotAt      time.Time
	diskChecked     bool
}

type FileRecord struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Version           string            `json:"version"`
	CreatedAt         time.Time         `json:"created_at"`
	CreatedBy         string            `json:"created_by"`
	AppVersion        string            `json:"app_version"`
	Type              string            `json:"type"`
	SnapshotAt        time.Time         `json:"snapshot_at"`
	Contents          []string          `json:"contents"`
	Files             []FileRecord      `json:"files"`
	Encrypted         bool              `json:"encrypted"`
	EncryptionMethod  string            `json:"encryption_method,omitempty"`
	Checksum          string            `json:"sha256"`
	ExternalTLS       map[string]string `json:"external_tls,omitempty"`
	ExternalTLSConfig map[string]string `json:"external_tls_config,omitempty"`
	BaseBackup        string            `json:"base_backup,omitempty"`
	BaseSHA256        string            `json:"base_sha256,omitempty"`
	Deleted           []string          `json:"deleted,omitempty"`
}

type Result struct {
	Path     string
	Size     int64
	Manifest Manifest
	Warnings []string
}

type sourceFile struct {
	name string
	path string
	data []byte
	mode os.FileMode
	mod  time.Time
}

// Create creates and verifies a full archive. A configured password encrypts
// the archive; compliance mode refuses to create an unencrypted archive.
func Create(opts Options) (result Result, returnErr error) {
	return CreateContext(context.Background(), opts)
}

func CreateContext(ctx context.Context, opts Options) (result Result, returnErr error) {
	if ctx == nil {
		return result, errors.New("backup context is required")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	opts = normalizeOptions(opts)
	audit(opts, "backup.started", map[string]any{"type": "full"})
	defer func() {
		if returnErr != nil {
			audit(opts, "backup.failed", map[string]any{"error": returnErr.Error()})
		}
	}()
	if opts.Compliance && opts.Password == "" {
		return result, errors.New("backup blocked: compliance mode requires server.backup.encryption_password in secrets.yml")
	}
	if opts.BackupDir == "" || opts.ConfigDir == "" {
		return result, errors.New("backup directory and configuration directory are required")
	}
	if err := ensureWritableDir(opts.BackupDir, opts.DirectoryMode); err != nil {
		return result, err
	}
	if !opts.diskChecked {
		if err := sweepPartialFiles(opts.BackupDir, opts.ProjectName); err != nil {
			return result, err
		}
		if err := checkBackupDiskSpace(opts, checkDiskSpace, volumeStats); err != nil {
			return result, err
		}
	}
	files := opts.snapshotFiles
	var err error
	if files == nil {
		files, err = collectFilesContext(ctx, opts)
	}
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	files = ensureAppSecretsFile(files, opts.AppSecrets)
	if !hasFile(files, "server.yml") {
		return result, errors.New("required backup source is missing: server.yml")
	}
	manifest := makeManifest(opts, files)
	if err := ctx.Err(); err != nil {
		return result, err
	}
	archive, err := encodeTarGzContext(ctx, files, manifest)
	if err != nil {
		return result, err
	}
	if opts.Password != "" {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		manifest.Encrypted = true
		manifest.EncryptionMethod = "AES-256-GCM"
		archive, err = encodeTarGzContext(ctx, files, manifest)
		if err != nil {
			return result, err
		}
		archive, err = encryptArchive(archive, opts.Password, "")
		if err != nil {
			return result, err
		}
	}
	limits := normalizeLimits(opts.Limits)
	var expanded int64
	for _, file := range files {
		if file.name == "__external_tls_manifest__" {
			continue
		}
		if int64(len(file.data)) > limits.MaxFileSize {
			return result, fmt.Errorf("backup file %q exceeds configured per-file limit", file.name)
		}
		expanded += int64(len(file.data))
	}
	if int64(len(files)) > int64(limits.MaxFiles) || expanded > limits.MaxExpandedSize || int64(len(archive)) > limits.MaxArchiveSize {
		return result, errors.New("backup exceeds configured archive limits")
	}
	name := opts.Filename
	if name == "" {
		name = opts.ProjectName + "_backup_" + time.Now().UTC().Format("2006-01-02_150405") + ".tar.gz"
		if opts.Password != "" {
			name += ".enc"
		}
	} else if filepath.Base(name) != name {
		return result, errors.New("backup filename must not contain a directory path")
	}
	if !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc") {
		return result, errors.New("backup filename must end in .tar.gz or .tar.gz.enc")
	}
	if opts.Password != "" && !strings.HasSuffix(name, ".enc") {
		return result, errors.New("encrypted backup filename must end in .tar.gz.enc")
	}
	if opts.Password == "" && strings.HasSuffix(name, ".enc") {
		return result, errors.New("encrypted backup filename requires a configured password")
	}
	path := filepath.Join(opts.BackupDir, name)
	if err := ctx.Err(); err != nil {
		return result, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return result, fmt.Errorf("create backup %s: %w", path, err)
	}
	verified := false
	defer func() {
		if !verified {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(archive); err != nil {
		_ = file.Close()
		return result, fmt.Errorf("write backup: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return result, fmt.Errorf("sync backup: %w", err)
	}
	if err := file.Close(); err != nil {
		return result, fmt.Errorf("close backup: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if _, err := VerifyContext(ctx, path, opts.Password, opts.Limits); err != nil {
		audit(opts, "backup.verification_failed", map[string]any{"filename": name, "error": err.Error()})
		return result, fmt.Errorf("verify newly created backup: %w", err)
	}
	verified = true
	audit(opts, "backup.created", map[string]any{"filename": name, "size_bytes": len(archive), "encrypted": manifest.Encrypted, "verified": true})
	deleted, retentionErr := ApplyRetentionAuditedContext(ctx, opts.BackupDir, opts.ProjectName, opts.Retention, opts.Audit)
	if len(deleted) > 0 {
		audit(opts, "backup.retention_cleanup", map[string]any{"deleted": deleted, "reason": "retention policy", "remaining": countBackups(opts.BackupDir, opts.ProjectName)})
	}
	if retentionErr != nil {
		audit(opts, "backup.failed", map[string]any{"filename": name, "error": retentionErr.Error()})
	}
	warnings := []string{}
	if opts.Password == "" {
		warnings = append(warnings, "backup is not encrypted; set server.backup.encryption_password in secrets.yml")
	}
	return Result{Path: path, Size: int64(len(archive)), Manifest: manifest, Warnings: warnings}, nil
}

func audit(opts Options, event string, fields map[string]any) {
	if opts.Audit != nil {
		opts.Audit(event, fields)
	}
}

// Verify validates the archive container, manifest, content checksums and limits.
func Verify(path, password string, limits Limits) (Manifest, error) {
	return VerifyContext(context.Background(), path, password, limits)
}

func VerifyContext(ctx context.Context, path, password string, limits Limits) (Manifest, error) {
	if ctx == nil {
		return Manifest{}, errors.New("backup context is required")
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	limits = normalizeLimits(limits)
	stat, err := os.Lstat(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("inspect backup: %w", err)
	}
	if !stat.Mode().IsRegular() {
		return Manifest{}, errors.New("backup must be a regular file")
	}
	if stat.Size() == 0 || stat.Size() > limits.MaxArchiveSize {
		return Manifest{}, fmt.Errorf("backup size %d is outside the allowed range", stat.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("read backup: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	wasEncrypted := bytes.HasPrefix(data, []byte("BKUP1"))
	baseName := ""
	if wasEncrypted {
		if password == "" {
			return Manifest{}, errors.New("backup password is required")
		}
		data, baseName, err = decryptArchive(data, password)
		if err != nil {
			return Manifest{}, err
		}
	}
	manifest, _, err := decodeTarGzContext(ctx, data, limits)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Manifest{}, ctxErr
	}
	if err == nil && wasEncrypted != manifest.Encrypted {
		err = errors.New("backup encryption header does not match manifest")
	}
	if err == nil && manifest.Type == "incremental" {
		if wasEncrypted && baseName != manifest.BaseBackup {
			return Manifest{}, errors.New("encrypted backup base name does not match manifest")
		}
		if err := verifyIncrementalBase(path, password, manifest, limits); err != nil {
			return Manifest{}, err
		}
	}
	return manifest, err
}

func normalizeOptions(opts Options) Options {
	if opts.ProjectName == "" {
		opts.ProjectName = "wordList"
	}
	if opts.Version == "" {
		opts.Version = "unknown"
	}
	if opts.Limits.MaxArchiveSize <= 0 {
		opts.Limits = normalizeLimits(opts.Limits)
	}
	return opts
}

func normalizeLimits(limits Limits) Limits {
	defaults := DefaultLimits()
	if limits.MaxArchiveSize <= 0 {
		limits.MaxArchiveSize = defaults.MaxArchiveSize
	}
	if limits.MaxExpandedSize <= 0 {
		limits.MaxExpandedSize = defaults.MaxExpandedSize
	}
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = defaults.MaxFiles
	}
	if limits.MaxFileSize <= 0 {
		limits.MaxFileSize = defaults.MaxFileSize
	}
	if limits.MaxRatio <= 0 {
		limits.MaxRatio = defaults.MaxRatio
	}
	return limits
}

func ensureWritableDir(path string, requestedMode os.FileMode) (returnErr error) {
	defer func() {
		if returnErr != nil {
			returnErr = backupDirectoryError(path, returnErr)
		}
	}()
	if err := rejectSymlinkComponents(path); err != nil {
		return fmt.Errorf("validate backup directory: %w", err)
	}
	if err := os.MkdirAll(path, 0755); err != nil {
		return fmt.Errorf("create backup directory %s: %w", path, err)
	}
	mode := requestedMode.Perm()
	if mode == 0 {
		mode = 0755
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("set backup directory permissions %s: %w", path, err)
	}
	f, err := os.CreateTemp(path, ".write-probe-*")
	if err != nil {
		return fmt.Errorf("backup directory %s is not writable: %w", path, err)
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("remove backup directory probe: %w", err)
	}
	return nil
}

func backupDirectoryError(path string, cause error) error {
	owner := "unavailable"
	mode := "unavailable"
	if info, err := os.Stat(path); err == nil {
		mode = fmt.Sprintf("%04o", info.Mode().Perm())
		if raw := reflect.ValueOf(info.Sys()); raw.IsValid() && raw.Kind() == reflect.Pointer && !raw.IsNil() {
			uid := raw.Elem().FieldByName("Uid")
			if uid.IsValid() {
				if account, lookupErr := user.LookupId(fmt.Sprint(uid)); lookupErr == nil {
					owner = account.Username
				}
			}
		}
	}
	runningUser := "unavailable"
	if account, err := user.Current(); err == nil {
		runningUser = account.Username
	}
	return fmt.Errorf("backup directory %s is not writable (owner %s, mode %s, running user %s): %w", path, owner, mode, runningUser, cause)
}

func rejectSymlinkComponents(path string) error {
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
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect %s: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path contains a symbolic link: %s", current)
		}
	}
	return nil
}

func collectFiles(opts Options) ([]sourceFile, error) {
	return collectFilesContext(context.Background(), opts)
}

func collectFilesContext(ctx context.Context, opts Options) ([]sourceFile, error) {
	if ctx == nil {
		return nil, errors.New("backup context is required")
	}
	items := []sourceFile{}
	var add func(archiveName, source string, sanitize bool) error
	add = func(archiveName, source string, sanitize bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if opts.CachePath != "" && isCacheSourcePath(source, opts.CachePath) {
			return nil
		}
		info, err := os.Lstat(source)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect backup source %s: %w", source, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup source is a symbolic link: %s", source)
		}
		if info.IsDir() {
			return filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if walkErr != nil {
					return walkErr
				}
				if path == source {
					return nil
				}
				if entry.Type()&os.ModeSymlink != 0 {
					return fmt.Errorf("backup source contains a symbolic link: %s", path)
				}
				if entry.IsDir() {
					return nil
				}
				rel, err := filepath.Rel(source, path)
				if err != nil {
					return err
				}
				return add(filepath.ToSlash(filepath.Join(archiveName, rel)), path, false)
			})
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("backup source is not a regular file: %s", source)
		}
		data, err := os.ReadFile(source)
		if err != nil {
			return fmt.Errorf("read backup source %s: %w", source, err)
		}
		if sanitize {
			data, err = blankServerToken(data)
			if err != nil {
				return fmt.Errorf("sanitize secrets backup: %w", err)
			}
		}
		items = append(items, sourceFile{name: filepath.ToSlash(archiveName), path: source, data: data, mode: info.Mode().Perm(), mod: info.ModTime()})
		return nil
	}
	for _, name := range []string{"server.yml", "server.d", "secrets.yml", "assets", "template", "security"} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := add(name, filepath.Join(opts.ConfigDir, name), name == "secrets.yml"); err != nil {
			return nil, err
		}
	}
	items = ensureAppSecretsFile(items, opts.AppSecrets)
	if err := addReferencedTLS(&items, opts); err != nil {
		return nil, err
	}
	if opts.Database != "" {
		if info, err := os.Lstat(opts.Database); err == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("database backup source must be a regular file: %s", opts.Database)
			}
			snapshot, err := snapshotSQLite(opts.Database)
			if err != nil {
				return nil, err
			}
			defer func() { _ = os.RemoveAll(filepath.Dir(snapshot)) }()
			if err := add("server.db", snapshot, false); err != nil {
				return nil, err
			}
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("inspect database backup source: %w", err)
		}
	}
	if opts.IncludeSSL {
		if err := add("ssl", filepath.Join(opts.ConfigDir, "ssl"), false); err != nil {
			return nil, err
		}
	}
	if opts.IncludeData && opts.DataDir != "" {
		if err := add("data", opts.DataDir, false); err != nil {
			return nil, err
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].name < items[j].name })
	return items, nil
}

func isCacheSourcePath(source, cachePath string) bool {
	absoluteSource, err := filepath.Abs(filepath.Clean(source))
	if err != nil {
		return false
	}
	absoluteCache, err := filepath.Abs(filepath.Clean(cachePath))
	if err != nil {
		return false
	}
	for _, excluded := range []string{absoluteCache, absoluteCache + "-wal", absoluteCache + "-shm"} {
		if filepath.Clean(absoluteSource) == filepath.Clean(excluded) {
			return true
		}
	}
	return false
}

func ensureAppSecretsFile(files []sourceFile, values map[string]string) []sourceFile {
	if hasFile(files, "app_secrets.json") {
		return files
	}
	data, err := json.Marshal(values)
	if err != nil || values == nil {
		data = []byte("{}")
	}
	return append(files, sourceFile{name: "app_secrets.json", data: data, mode: 0600, mod: time.Unix(0, 0).UTC()})
}

func hasFile(files []sourceFile, name string) bool {
	for _, file := range files {
		if file.name == name {
			return true
		}
	}
	return false
}

func addReferencedTLS(items *[]sourceFile, opts Options) error {
	document, files, err := mergedServerConfig(opts.ConfigDir)
	if err != nil {
		return err
	}
	server, _ := document["server"].(map[string]any)
	if server == nil {
		return nil
	}
	logs, _ := server["logs"].(map[string]any)
	remote, _ := logs["remote"].(map[string]any)
	syslog, _ := remote["syslog"].(map[string]any)
	tlsConfig, _ := syslog["tls"].(map[string]any)
	sslDir := filepath.Join(opts.ConfigDir, "ssl")
	for _, key := range []string{"ca_file", "client_cert_file", "client_key_file"} {
		value, _ := tlsConfig[key].(string)
		if strings.TrimSpace(value) == "" {
			continue
		}
		if filepath.IsAbs(value) {
			return fmt.Errorf("remote syslog TLS %s must be relative to config_dir/ssl", key)
		}
		path := filepath.Join(sslDir, filepath.Clean(value))
		if !within(sslDir, path) {
			return fmt.Errorf("remote syslog TLS %s escapes config_dir/ssl", key)
		}
		if err := validateReferencedSSLPath(sslDir, path); err != nil {
			return fmt.Errorf("remote syslog TLS %s: %w", key, err)
		}
		relative, err := filepath.Rel(sslDir, path)
		if err != nil {
			return err
		}
		if err := appendFile(items, filepath.ToSlash(filepath.Join("ssl", relative)), path); err != nil {
			return err
		}
	}
	cache, _ := server["cache"].(map[string]any)
	if cache != nil {
		for _, key := range []string{"tls_ca", "tls_cert", "tls_key"} {
			value, _ := cache[key].(string)
			if strings.TrimSpace(value) == "" {
				continue
			}
			path := value
			if !filepath.IsAbs(path) {
				path = filepath.Join(opts.ConfigDir, "ssl", path)
			}
			if !within(filepath.Join(opts.ConfigDir, "ssl"), path) {
				return fmt.Errorf("cache %s must point inside config ssl directory", key)
			}
			rel, err := filepath.Rel(filepath.Join(opts.ConfigDir, "ssl"), path)
			if err != nil {
				return err
			}
			if err := appendFile(items, filepath.ToSlash(filepath.Join("ssl", rel)), path); err != nil {
				return err
			}
		}
	}
	ssl, _ := server["ssl"].(map[string]any)
	if ssl == nil {
		return nil
	}
	manifest := Manifest{ExternalTLS: make(map[string]string), ExternalTLSConfig: make(map[string]string)}
	for _, key := range []string{"cert", "key"} {
		value, _ := ssl[key].(string)
		if strings.TrimSpace(value) == "" {
			continue
		}
		path := value
		if !filepath.IsAbs(path) {
			path = filepath.Join(opts.ConfigDir, path)
		}
		if within(sslDir, path) {
			continue
		}
		archiveName := filepath.ToSlash(filepath.Join("ssl-external", key+"-"+filepath.Base(path)))
		if err := appendFile(items, archiveName, path); err != nil {
			return err
		}
		manifest.ExternalTLS[key] = archiveName
		manifest.ExternalTLSConfig[key] = tlsConfigSource(files, "ssl", key)
	}
	if len(manifest.ExternalTLS) > 0 {
		// Stored in the reserved manifest source slot; makeManifest transfers it.
		data, _ := json.Marshal(map[string]map[string]string{"files": manifest.ExternalTLS, "config": manifest.ExternalTLSConfig})
		*items = append(*items, sourceFile{name: "__external_tls_manifest__", data: data})
	}
	return nil
}

func validateReferencedSSLPath(root, path string) error {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	path, err = filepath.Abs(path)
	if err != nil || !within(root, path) {
		return errors.New("path escapes config_dir/ssl")
	}
	for current := root; ; {
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("path contains a missing or symbolic-link component")
		}
		if current == path {
			if !info.Mode().IsRegular() {
				return errors.New("source must be a regular file")
			}
			return nil
		}
		relative, err := filepath.Rel(current, path)
		if err != nil {
			return err
		}
		current = filepath.Join(current, strings.Split(relative, string(filepath.Separator))[0])
	}
}

func mergedServerConfig(configDir string) (map[string]any, []string, error) {
	paths := []string{filepath.Join(configDir, "server.yml")}
	entries, err := os.ReadDir(filepath.Join(configDir, "server.d"))
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	var dropins []string
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml") {
			dropins = append(dropins, filepath.Join(configDir, "server.d", entry.Name()))
		}
	}
	sort.Strings(dropins)
	paths = append(paths, dropins...)
	merged := make(map[string]any)
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		var document map[string]any
		if err := yaml.Unmarshal(data, &document); err != nil {
			return nil, nil, fmt.Errorf("parse TLS backup configuration %s: %w", path, err)
		}
		deepMerge(merged, document)
	}
	return merged, paths, nil
}

func deepMerge(target, source map[string]any) {
	for key, value := range source {
		next, sourceMap := value.(map[string]any)
		if !sourceMap {
			target[key] = value
			continue
		}
		targetMap, ok := target[key].(map[string]any)
		if !ok {
			targetMap = make(map[string]any)
		}
		deepMerge(targetMap, next)
		target[key] = targetMap
	}
}

func tlsConfigSource(paths []string, section, key string) string {
	for index := len(paths) - 1; index >= 0; index-- {
		data, err := os.ReadFile(paths[index])
		if err != nil {
			continue
		}
		var document map[string]any
		if yaml.Unmarshal(data, &document) != nil {
			continue
		}
		server, _ := document["server"].(map[string]any)
		values, _ := server[section].(map[string]any)
		if section == "ssl" {
			values, _ = server["ssl"].(map[string]any)
		}
		if values != nil {
			if _, exists := values[key]; exists {
				if index == 0 {
					return "server.yml"
				}
				return filepath.ToSlash(filepath.Join("server.d", filepath.Base(paths[index])))
			}
		}
	}
	return "server.yml"
}

func appendFile(items *[]sourceFile, archiveName, source string) error {
	for _, file := range *items {
		if file.name == archiveName {
			return nil
		}
	}
	info, err := os.Lstat(source)
	if err != nil {
		return fmt.Errorf("inspect referenced TLS file %s: %w", source, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("referenced TLS source must be a regular file: %s", source)
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return fmt.Errorf("read referenced TLS file %s: %w", source, err)
	}
	*items = append(*items, sourceFile{name: archiveName, path: source, data: data, mode: info.Mode().Perm(), mod: info.ModTime()})
	return nil
}

func within(parent, child string) bool {
	parent, _ = filepath.Abs(filepath.Clean(parent))
	child, _ = filepath.Abs(filepath.Clean(child))
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func blankServerToken(data []byte) ([]byte, error) {
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	server, _ := document["server"].(map[string]any)
	if server == nil {
		return data, nil
	}
	if _, exists := server["token"]; !exists {
		return data, nil
	}
	server["token"] = ""
	return yaml.Marshal(document)
}

func makeManifest(opts Options, files []sourceFile) Manifest {
	now := time.Now().UTC().Truncate(time.Second)
	snapshotAt := opts.snapshotAt
	if snapshotAt.IsZero() {
		snapshotAt = now
	}
	manifest := Manifest{Version: "1.0", CreatedAt: now, CreatedBy: "operator", AppVersion: opts.Version, Type: "full", SnapshotAt: snapshotAt, Encrypted: opts.Password != ""}
	if manifest.Encrypted {
		manifest.EncryptionMethod = "AES-256-GCM"
	}
	seen := map[string]bool{}
	for _, file := range files {
		if file.name == "__external_tls_manifest__" {
			var values map[string]map[string]string
			_ = json.Unmarshal(file.data, &values)
			manifest.ExternalTLS = values["files"]
			manifest.ExternalTLSConfig = values["config"]
			continue
		}
		sum := sha256.Sum256(file.data)
		manifest.Files = append(manifest.Files, FileRecord{Path: file.name, Size: int64(len(file.data)), MTime: file.mod.Unix(), SHA256: hex.EncodeToString(sum[:])})
		first := strings.SplitN(file.name, "/", 2)[0]
		if !seen[first] {
			manifest.Contents = append(manifest.Contents, first)
			seen[first] = true
		}
	}
	manifest.Checksum = checksumRecords(manifest.Files)
	return manifest
}

func checksumRecords(files []FileRecord) string {
	var b strings.Builder
	ordered := append([]FileRecord(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	for _, file := range ordered {
		fmt.Fprintf(&b, "%s  %s\n", file.SHA256, file.Path)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

type contextWriter struct {
	ctx    context.Context
	writer io.Writer
}

type backupContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader backupContextReader) Read(data []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(data)
}

func (writer contextWriter) Write(data []byte) (int, error) {
	if err := writer.ctx.Err(); err != nil {
		return 0, err
	}
	return writer.writer.Write(data)
}

func encodeTarGzContext(ctx context.Context, files []sourceFile, manifest Manifest) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("backup context is required")
	}
	var buffer bytes.Buffer
	gz := gzip.NewWriter(contextWriter{ctx: ctx, writer: &buffer})
	tarWriter := tar.NewWriter(gz)
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if file.name == "__external_tls_manifest__" {
			continue
		}
		header := &tar.Header{Name: file.name, Mode: int64(file.mode.Perm()), Size: int64(len(file.data)), ModTime: file.mod.UTC(), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tarWriter.WriteHeader(header); err != nil {
			return nil, err
		}
		if _, err := tarWriter.Write(file.data); err != nil {
			return nil, err
		}
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := tarWriter.WriteHeader(&tar.Header{Name: manifestName, Mode: 0600, Size: int64(len(data)), ModTime: time.Now().UTC(), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
		return nil, err
	}
	if _, err := tarWriter.Write(data); err != nil {
		return nil, err
	}
	if err := tarWriter.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func snapshotSQLite(path string) (string, error) {
	privateDir, err := newProjectTempDir("backup-snapshot-")
	if err != nil {
		return "", fmt.Errorf("create private database snapshot directory: %w", err)
	}
	if err := os.Chmod(privateDir, 0700); err != nil {
		_ = os.RemoveAll(privateDir)
		return "", err
	}
	destination := filepath.Join(privateDir, "server.db")
	connectionURL := (&url.URL{Scheme: "file", Path: path}).String() + "?_pragma=busy_timeout(10000)"
	db, err := sql.Open("sqlite", connectionURL)
	if err != nil {
		_ = os.RemoveAll(privateDir)
		return "", fmt.Errorf("open SQLite database for snapshot: %w", err)
	}
	defer func() { _ = db.Close() }()
	escaped := strings.ReplaceAll(destination, "'", "''")
	if _, err := db.Exec("VACUUM INTO '" + escaped + "'"); err != nil {
		_ = os.RemoveAll(privateDir)
		return "", fmt.Errorf("create consistent SQLite snapshot: %w", err)
	}
	if err := os.Chmod(destination, 0600); err != nil {
		_ = os.RemoveAll(privateDir)
		return "", err
	}
	return destination, nil
}

func encryptArchive(plain []byte, password, base string) ([]byte, error) {
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	const memory, iterations, parallelism = uint32(64 * 1024), uint32(3), uint32(4)
	key := argon2.IDKey([]byte(password), salt, iterations, memory, uint8(parallelism), 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	keyID := []byte(hex.EncodeToString(mac.Sum(nil)[:4]))
	baseBytes := []byte(base)
	if len(baseBytes) > 255 || !utf8.Valid(baseBytes) || (base != "" && (strings.ContainsAny(base, `/\\`) || filepath.Base(base) != base)) {
		return nil, errors.New("base backup name is too long")
	}
	header := bytes.NewBufferString("BKUP1")
	header.Write(salt)
	_ = writeUint32(header, memory)
	_ = writeUint32(header, iterations)
	_ = writeUint32(header, parallelism)
	header.Write(nonce)
	header.Write(keyID)
	_ = writeUint16(header, uint16(len(baseBytes)))
	header.Write(baseBytes)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plain, header.Bytes())
	return append(header.Bytes(), sealed...), nil
}

func decryptArchive(data []byte, password string) ([]byte, string, error) {
	const fixed = 5 + 16 + 4 + 4 + 4 + 12 + 8 + 2
	if len(data) < fixed || !bytes.HasPrefix(data, []byte("BKUP1")) {
		return nil, "", errors.New("invalid encrypted backup header")
	}
	offset := 5
	salt := data[offset : offset+16]
	offset += 16
	memory := readUint32(data[offset : offset+4])
	offset += 4
	iterations := readUint32(data[offset : offset+4])
	offset += 4
	parallelism := readUint32(data[offset : offset+4])
	offset += 4
	if memory < 8*1024 || memory > 1024*1024 || iterations < 1 || iterations > 10 || parallelism < 1 || parallelism > 16 || memory < 8*parallelism {
		return nil, "", errors.New("encrypted backup has invalid Argon2id parameters")
	}
	nonce := data[offset : offset+12]
	offset += 12
	keyID := data[offset : offset+8]
	offset += 8
	for _, character := range keyID {
		if !strings.ContainsRune("0123456789abcdef", rune(character)) {
			return nil, "", errors.New("encrypted backup has an invalid key_id")
		}
	}
	baseLen := int(readUint16(data[offset : offset+2]))
	offset += 2
	if baseLen > 255 {
		return nil, "", errors.New("encrypted backup base name exceeds 255 bytes")
	}
	if len(data) < offset+baseLen+16 {
		return nil, "", errors.New("encrypted backup header is truncated")
	}
	base := string(data[offset : offset+baseLen])
	if !utf8.ValidString(base) || (base != "" && (strings.ContainsAny(base, `/\\`) || filepath.Base(base) != base)) {
		return nil, "", errors.New("encrypted backup has an invalid base name")
	}
	offset += baseLen
	key := argon2.IDKey([]byte(password), salt, iterations, memory, uint8(parallelism), 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	if !hmac.Equal(keyID, []byte(hex.EncodeToString(mac.Sum(nil)[:4]))) {
		return nil, "", errors.New("invalid backup password")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	plain, err := gcm.Open(nil, nonce, data[offset:], data[:offset])
	if err != nil {
		return nil, "", errors.New("invalid backup password or corrupted archive")
	}
	return plain, base, nil
}

func writeUint32(w io.Writer, value uint32) error { return binaryWrite(w, value, 4) }
func writeUint16(w io.Writer, value uint16) error { return binaryWrite(w, value, 2) }
func binaryWrite(w io.Writer, value any, size int) error {
	var b [4]byte
	if size == 2 {
		b[0] = byte(value.(uint16) >> 8)
		b[1] = byte(value.(uint16))
		_, err := w.Write(b[:2])
		return err
	}
	v := value.(uint32)
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
	_, err := w.Write(b[:])
	return err
}
func readUint32(data []byte) uint32 {
	return uint32(data[0])<<24 | uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
}
func readUint16(data []byte) uint16 { return uint16(data[0])<<8 | uint16(data[1]) }
