package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

var ErrPasswordChanged = errors.New("backup password changed; skip the incremental and create a new full backup")
var ErrCorruptBaseHeader = errors.New("incremental base has a corrupt encryption header; skip the incremental")

// CreateIncremental creates a cumulative incremental against a verified full
// backup and atomically replaces the single daily incremental file.
func CreateIncremental(opts Options, basePath string) (result Result, returnErr error) {
	return CreateIncrementalContext(context.Background(), opts, basePath)
}

func CreateIncrementalContext(ctx context.Context, opts Options, basePath string) (result Result, returnErr error) {
	if ctx == nil {
		return result, errors.New("backup context is required")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	opts = normalizeOptions(opts)
	audit(opts, "backup.started", map[string]any{"type": "incremental"})
	defer func() {
		if errors.Is(returnErr, ErrPasswordChanged) {
			audit(opts, "backup.password_changed", map[string]any{"base_backup": filepath.Base(basePath)})
		} else if errors.Is(returnErr, ErrCorruptBaseHeader) {
			audit(opts, "backup.corrupt_base_header", map[string]any{"base_backup": filepath.Base(basePath), "level": "warn"})
		} else if returnErr != nil {
			audit(opts, "backup.failed", map[string]any{"error": returnErr.Error()})
		}
	}()
	if opts.Compliance && opts.Password == "" {
		return result, errors.New("backup blocked: compliance mode requires server.backup.encryption_password in secrets.yml")
	}
	if filepath.Base(basePath) != basePath {
		return result, errors.New("base backup must be a filename in the backup directory")
	}
	basePath = filepath.Join(opts.BackupDir, basePath)
	if err := ctx.Err(); err != nil {
		return result, err
	}
	baseInfo, err := os.Lstat(basePath)
	if err != nil {
		return result, fmt.Errorf("inspect incremental base: %w", err)
	}
	if !baseInfo.Mode().IsRegular() || baseInfo.Size() <= 0 || baseInfo.Size() > normalizeLimits(opts.Limits).MaxArchiveSize {
		return result, errors.New("incremental base is not a valid regular backup archive")
	}
	baseFile, readErr := os.ReadFile(basePath)
	if readErr != nil {
		return result, fmt.Errorf("read incremental base: %w", readErr)
	}
	baseEncrypted := bytes.HasPrefix(baseFile, []byte("BKUP1"))
	if baseEncrypted != (opts.Password != "") {
		return result, ErrPasswordChanged
	}
	if baseEncrypted {
		matches, valid := archivePasswordMatches(baseFile, opts.Password)
		if !valid {
			return result, ErrCorruptBaseHeader
		}
		if !matches {
			return result, ErrPasswordChanged
		}
	}
	baseManifest, err := VerifyContext(ctx, basePath, opts.Password, opts.Limits)
	if err != nil {
		return result, fmt.Errorf("verify incremental base: %w", err)
	}
	if baseManifest.Type != "full" {
		return result, errors.New("incremental base must be a full backup")
	}
	baseBytes := baseFile
	baseDigest := baseManifest.Checksum
	_, _, err = loadArchiveContext(ctx, baseBytes, opts.Password, opts.Limits)
	if err != nil {
		return result, fmt.Errorf("read incremental base contents: %w", err)
	}
	current := opts.snapshotFiles
	if current == nil {
		current, err = collectFilesContext(ctx, opts)
	}
	if err != nil {
		return result, err
	}
	current = ensureAppSecretsFile(current, opts.AppSecrets)
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if !hasFile(current, "server.yml") {
		return result, errors.New("required backup source is missing: server.yml")
	}
	baseFiles := make(map[string]FileRecord, len(baseManifest.Files))
	for _, file := range baseManifest.Files {
		baseFiles[file.Path] = file
	}
	currentFiles := make(map[string]sourceFile, len(current))
	for _, file := range current {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		currentFiles[file.name] = file
	}
	changed := make([]sourceFile, 0)
	for _, file := range current {
		if file.name == "__external_tls_manifest__" {
			changed = append(changed, file)
			continue
		}
		if file.name == "app_secrets.json" {
			changed = append(changed, file)
			continue
		}
		record := baseFiles[file.name]
		sum := sha256.Sum256(file.data)
		if record.Path == "" || record.Size != int64(len(file.data)) || record.MTime != file.mod.Unix() || record.SHA256 != hex.EncodeToString(sum[:]) {
			changed = append(changed, file)
		}
	}
	deleted := make([]string, 0)
	for name := range baseFiles {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if _, exists := currentFiles[name]; !exists {
			deleted = append(deleted, name)
		}
	}
	sort.Strings(deleted)
	manifest := makeManifest(opts, changed)
	manifest.Type = "incremental"
	manifest.CreatedAt = time.Now().UTC().Truncate(time.Second)
	manifest.BaseBackup = filepath.Base(basePath)
	manifest.BaseSHA256 = baseDigest
	manifest.Deleted = deleted
	archive, err := encodeTarGzContext(ctx, changed, manifest)
	if err != nil {
		return result, err
	}
	if opts.Password != "" {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		manifest.Encrypted = true
		manifest.EncryptionMethod = "AES-256-GCM"
		archive, err = encodeTarGzContext(ctx, changed, manifest)
		if err != nil {
			return result, err
		}
		archive, err = encryptArchive(archive, opts.Password, manifest.BaseBackup)
		if err != nil {
			return result, err
		}
	}
	limits := normalizeLimits(opts.Limits)
	if int64(len(archive)) > limits.MaxArchiveSize {
		return result, errors.New("incremental backup exceeds configured archive size limit")
	}
	name := opts.IncrementalName
	if name == "" {
		name = opts.ProjectName + "-daily.tar.gz"
	}
	if name != opts.ProjectName+"-daily.tar.gz" && name != opts.ProjectName+"-hourly.tar.gz" {
		return result, errors.New("incremental filename must use the daily or hourly project backup name")
	}
	if opts.Password != "" {
		name += ".enc"
	}
	if err := ensureWritableDir(opts.BackupDir, opts.DirectoryMode); err != nil {
		return result, err
	}
	if !opts.diskChecked {
		if err := checkBackupDiskSpace(opts, checkDiskSpace, volumeStats); err != nil {
			return result, err
		}
		if err := sweepPartialFiles(opts.BackupDir, opts.ProjectName); err != nil {
			return result, err
		}
	}
	temp, err := os.CreateTemp(opts.BackupDir, "."+opts.ProjectName+"-incremental-*.partial")
	if err != nil {
		return result, fmt.Errorf("create incremental temporary file: %w", err)
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return result, err
	}
	if _, err := temp.Write(archive); err != nil {
		_ = temp.Close()
		return result, err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return result, err
	}
	if err := temp.Close(); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if _, err := VerifyContext(ctx, tempPath, opts.Password, opts.Limits); err != nil {
		return result, fmt.Errorf("verify incremental backup: %w", err)
	}
	destination := filepath.Join(opts.BackupDir, name)
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := os.Rename(tempPath, destination); err != nil {
		if _, statErr := os.Lstat(destination); statErr == nil {
			if removeErr := os.Remove(destination); removeErr != nil {
				return result, fmt.Errorf("replace daily incremental: %w", removeErr)
			}
			if err = os.Rename(tempPath, destination); err != nil {
				return result, fmt.Errorf("install daily incremental: %w", err)
			}
		} else {
			return result, fmt.Errorf("install daily incremental: %w", err)
		}
	}
	warnings := []string{}
	if opts.Password == "" {
		warnings = append(warnings, "backup is not encrypted; set server.backup.encryption_password in secrets.yml")
	}
	event := "backup.daily_updated"
	if strings.Contains(name, "-hourly.") {
		event = "backup.hourly_updated"
	}
	audit(opts, event, map[string]any{
		"filename": name, "base_backup": manifest.BaseBackup, "size_bytes": len(archive),
		"changes_since_last": len(changed) + len(deleted),
	})
	return Result{Path: destination, Size: int64(len(archive)), Manifest: manifest, Warnings: warnings}, nil
}

// CreateDailyRun captures one snapshot and uses it for the daily incremental
// and full backup, preserving the shared snapshot instant required for restore.
func CreateDailyRun(opts Options, baseFilename string) (Result, Result, error) {
	return CreateDailyRunContext(context.Background(), opts, baseFilename)
}

func CreateDailyRunContext(ctx context.Context, opts Options, baseFilename string) (Result, Result, error) {
	if ctx == nil {
		return Result{}, Result{}, errors.New("backup context is required")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, Result{}, err
	}
	opts = normalizeOptions(opts)
	if opts.Compliance && opts.Password == "" {
		return Result{}, Result{}, errors.New("backup blocked: compliance mode requires server.backup.encryption_password in secrets.yml")
	}
	if err := ensureWritableDir(opts.BackupDir, opts.DirectoryMode); err != nil {
		return Result{}, Result{}, err
	}
	if err := sweepPartialFiles(opts.BackupDir, opts.ProjectName); err != nil {
		return Result{}, Result{}, err
	}
	if err := checkBackupDiskSpace(opts, checkDiskSpace, volumeStats); err != nil {
		return Result{}, Result{}, err
	}
	snapshotAt := time.Now().UTC().Truncate(time.Second)
	files, err := collectFilesContext(ctx, opts)
	if err != nil {
		return Result{}, Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, Result{}, err
	}
	if !hasFile(files, "server.yml") {
		return Result{}, Result{}, errors.New("required backup source is missing: server.yml")
	}
	opts.snapshotFiles = files
	opts.snapshotAt = snapshotAt
	opts.diskChecked = true
	var incremental Result
	if baseFilename != "" {
		incremental, err = CreateIncrementalContext(ctx, opts, baseFilename)
		if err != nil && !errors.Is(err, ErrPasswordChanged) && !errors.Is(err, ErrCorruptBaseHeader) {
			return Result{}, Result{}, err
		}
	}
	warnCorruptBase := errors.Is(err, ErrCorruptBaseHeader)
	dateName := opts.ProjectName + "_backup_" + snapshotAt.Format("2006-01-02") + ".tar.gz"
	if opts.Password != "" {
		dateName += ".enc"
	}
	if _, err := os.Lstat(filepath.Join(opts.BackupDir, dateName)); err == nil {
		dateName = opts.ProjectName + "_backup_" + snapshotAt.Format("2006-01-02_150405") + ".tar.gz"
		if opts.Password != "" {
			dateName += ".enc"
		}
	}
	if errors.Is(err, ErrPasswordChanged) {
		dateName = ""
	}
	opts.Filename = dateName
	full, err := CreateContext(ctx, opts)
	if err != nil {
		return Result{}, incremental, err
	}
	if warnCorruptBase {
		full.Warnings = append(full.Warnings, ErrCorruptBaseHeader.Error())
	}
	return full, incremental, nil
}

func archivePasswordMatches(data []byte, password string) (bool, bool) {
	const keyOffset = 5 + 16 + 4 + 4 + 4 + 12
	if len(data) < keyOffset+8+2+16 {
		return false, false
	}
	baseLength := int(readUint16(data[keyOffset+8 : keyOffset+10]))
	if baseLength > 255 || len(data) < keyOffset+10+baseLength+16 {
		return false, false
	}
	base := string(data[keyOffset+10 : keyOffset+10+baseLength])
	if !utf8.ValidString(base) || (base != "" && (filepath.Base(base) != base || strings.ContainsAny(base, `/\\`))) {
		return false, false
	}
	for _, character := range data[keyOffset : keyOffset+8] {
		if !strings.ContainsRune("0123456789abcdef", rune(character)) {
			return false, false
		}
	}
	memory := readUint32(data[21:25])
	iterations := readUint32(data[25:29])
	parallelism := readUint32(data[29:33])
	if memory < 8*1024 || memory > 1024*1024 || iterations < 1 || iterations > 10 || parallelism < 1 || parallelism > 16 || memory < 8*parallelism {
		return false, false
	}
	key := argon2.IDKey([]byte(password), data[5:21], iterations, memory, uint8(parallelism), 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	return hmac.Equal(data[keyOffset:keyOffset+8], []byte(hex.EncodeToString(mac.Sum(nil)[:4]))), true
}

func loadArchive(data []byte, password string, limits Limits) (Manifest, map[string][]byte, error) {
	return loadArchiveContext(context.Background(), data, password, limits)
}

func loadArchiveContext(ctx context.Context, data []byte, password string, limits Limits) (Manifest, map[string][]byte, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, nil, err
	}
	if bytes.HasPrefix(data, []byte("BKUP1")) {
		if password == "" {
			return Manifest{}, nil, errors.New("backup password is required")
		}
		plain, _, err := decryptArchive(data, password)
		if err != nil {
			return Manifest{}, nil, err
		}
		data = plain
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, nil, err
	}
	return decodeTarGzContext(ctx, data, limits)
}

func verifyIncrementalBase(path, password string, manifest Manifest, limits Limits) error {
	if manifest.BaseBackup == "" || filepath.Base(manifest.BaseBackup) != manifest.BaseBackup {
		return errors.New("incremental manifest has an invalid base_backup")
	}
	if len(manifest.BaseSHA256) != 64 {
		return errors.New("incremental manifest has an invalid base_sha256")
	}
	basePath := filepath.Join(filepath.Dir(path), manifest.BaseBackup)
	info, err := os.Stat(basePath)
	if err != nil {
		return fmt.Errorf("ERR_BASE_MISSING: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > normalizeLimits(limits).MaxArchiveSize {
		return errors.New("ERR_BASE_CORRUPT: base backup is not a valid regular archive")
	}
	base, err := Verify(basePath, password, limits)
	if err != nil {
		return fmt.Errorf("ERR_BASE_CORRUPT: %w", err)
	}
	if base.Type != "full" {
		return errors.New("ERR_BASE_CORRUPT: incremental base is not a full backup")
	}
	if base.Checksum != manifest.BaseSHA256 {
		return errors.New("ERR_BASE_CORRUPT: base backup checksum mismatch")
	}
	return nil
}

func mergeIncremental(base, increment map[string][]byte, baseManifest, incrementManifest Manifest, limits Limits) (Manifest, map[string][]byte, error) {
	combined := make(map[string][]byte, len(base)+len(increment))
	for name, data := range base {
		if name != manifestName {
			combined[name] = data
		}
	}
	for _, deleted := range incrementManifest.Deleted {
		name, err := cleanArchivePath(deleted)
		if err != nil {
			return Manifest{}, nil, err
		}
		if err := validateRestorePath(name); err != nil {
			return Manifest{}, nil, err
		}
		delete(combined, name)
	}
	for name, data := range increment {
		if name != manifestName {
			combined[name] = data
		}
	}
	records := make(map[string]FileRecord, len(baseManifest.Files)+len(incrementManifest.Files))
	for _, file := range baseManifest.Files {
		records[file.Path] = file
	}
	for _, deleted := range incrementManifest.Deleted {
		delete(records, deleted)
	}
	for _, file := range incrementManifest.Files {
		records[file.Path] = file
	}
	files := make([]FileRecord, 0, len(records))
	var expanded int64
	for _, file := range records {
		files = append(files, file)
		expanded += file.Size
	}
	if int64(len(files)) > int64(limits.MaxFiles) || expanded > limits.MaxExpandedSize {
		return Manifest{}, nil, errors.New("combined incremental restore exceeds configured limits")
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	manifest := baseManifest
	manifest.Type = "full"
	manifest.SnapshotAt = incrementManifest.SnapshotAt
	manifest.Files = files
	manifest.Checksum = checksumRecords(files)
	manifest.Contents = nil
	seen := make(map[string]bool)
	for _, file := range files {
		root := strings.SplitN(file.Path, "/", 2)[0]
		if !seen[root] {
			manifest.Contents = append(manifest.Contents, root)
			seen[root] = true
		}
	}
	manifest.ExternalTLS = incrementManifest.ExternalTLS
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return Manifest{}, nil, err
	}
	combined[manifestName] = manifestBytes
	return manifest, combined, nil
}
