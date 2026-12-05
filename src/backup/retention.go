package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var errBackupDiskFull = errors.New("backup skipped because of disk pressure")

type Retention struct {
	MaxBackups   int
	KeepWeekly   int
	KeepMonthly  int
	KeepYearly   int
	MaxTotalSize string
}

type retainedFile struct {
	path        string
	name        string
	date        time.Time
	size        int64
	info        os.FileInfo
	keep        bool
	incremental bool
}

// ApplyRetention removes old project backups only after the caller has verified
// the newly created backup. Incrementals remain a single replaceable file.
func ApplyRetention(directory, project string, policy Retention) ([]string, error) {
	return ApplyRetentionContext(context.Background(), directory, project, policy)
}

// CountBackups returns the number of regular backup archives for project.
func CountBackups(directory, project string) int {
	return countBackups(directory, project)
}

func ApplyRetentionContext(ctx context.Context, directory, project string, policy Retention) ([]string, error) {
	return ApplyRetentionAuditedContext(ctx, directory, project, policy, nil)
}

// ApplyRetentionAuditedContext applies retention and reports each successfully
// deleted archive through audit without exposing archive contents.
func ApplyRetentionAuditedContext(ctx context.Context, directory, project string, policy Retention, audit func(string, map[string]any)) ([]string, error) {
	if ctx == nil {
		return nil, errors.New("backup retention context is required")
	}
	if policy.MaxBackups <= 0 {
		policy.MaxBackups = 1
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read backup directory: %w", err)
	}
	files := make([]retainedFile, 0)
	baseProtected := make(map[string]bool)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if !entry.Type().IsRegular() || !isBackupName(name, project) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(name, project+"-") {
			if strings.HasPrefix(name, project+"-daily.tar.gz") || strings.HasPrefix(name, project+"-hourly.tar.gz") {
				if base := incrementalBase(filepath.Join(directory, name)); base != "" {
					baseProtected[base] = true
				}
				files = append(files, retainedFile{path: filepath.Join(directory, name), name: name, date: info.ModTime(), size: info.Size(), info: info, keep: true, incremental: true})
				continue
			}
		}
		files = append(files, retainedFile{path: filepath.Join(directory, name), name: name, date: backupDate(name, project, info.ModTime()), size: info.Size(), info: info})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].date.After(files[j].date) })
	markLatest := func(count int, match func(time.Time) bool) {
		if count <= 0 {
			return
		}
		marked := 0
		for index := range files {
			if !files[index].incremental && !files[index].keep && match(files[index].date) {
				files[index].keep = true
				marked++
				if marked == count {
					return
				}
			}
		}
	}
	// A full backup fills at most one calendar category, in priority order.
	markLatest(policy.KeepYearly, func(date time.Time) bool { return date.Month() == time.January && date.Day() == 1 })
	markLatest(policy.KeepMonthly, func(date time.Time) bool { return date.Day() == 1 })
	markLatest(policy.KeepWeekly, func(date time.Time) bool { return date.Weekday() == time.Sunday })
	daily := 0
	for index := range files {
		if files[index].keep || files[index].incremental {
			continue
		}
		if daily < policy.MaxBackups {
			files[index].keep = true
			daily++
		}
	}
	for index := range files {
		if baseProtected[files[index].name] {
			files[index].keep = true
		}
	}
	total, _, err := volumeStats(directory)
	if err != nil {
		return nil, fmt.Errorf("inspect backup volume: %w", err)
	}
	capBytes, enabled, err := parseSizeCap(policy.MaxTotalSize, total)
	if err != nil {
		return nil, err
	}
	capExceeded := false
	if enabled {
		var retained int64
		for _, file := range files {
			if file.keep {
				retained += file.size
			}
		}
		if retained > capBytes {
			for index := len(files) - 1; index >= 0 && retained > capBytes; index-- {
				if files[index].keep && !baseProtected[files[index].name] {
					files[index].keep = false
					retained -= files[index].size
				}
			}
			capExceeded = retained > capBytes
		}
	}
	deleted := make([]string, 0)
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		if file.keep {
			continue
		}
		if err := os.Remove(file.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return deleted, fmt.Errorf("delete expired backup %s: %w", file.name, err)
		}
		deleted = append(deleted, file.name)
		if audit != nil {
			audit("backup.deleted", map[string]any{"filename": file.name, "reason": "retention"})
		}
	}
	if capExceeded {
		return deleted, fmt.Errorf("backup retention size cap %d bytes could not be met while protecting an incremental base", capBytes)
	}
	return deleted, nil
}

func isBackupName(name, project string) bool {
	return strings.HasPrefix(name, project+"_backup_") || (strings.HasPrefix(name, project+"-") && (strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tar.gz.enc")))
}

func backupDate(name, project string, fallback time.Time) time.Time {
	if !strings.HasPrefix(name, project+"_backup_") {
		return fallback
	}
	value := strings.TrimPrefix(name, project+"_backup_")
	value = strings.TrimSuffix(strings.TrimSuffix(value, ".enc"), ".tar.gz")
	for _, layout := range []string{"2006-01-02_150405", "2006-01-02"} {
		if parsed, err := time.ParseInLocation(layout, value, time.UTC); err == nil {
			return parsed
		}
	}
	return fallback
}

func parseSizeCap(value string, volume int64) (int64, bool, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" || falsey(value) {
		return 0, false, nil
	}
	if strings.HasSuffix(value, "%") {
		percent, err := strconv.ParseFloat(strings.TrimSuffix(value, "%"), 64)
		if err != nil || percent < 0 {
			return 0, false, fmt.Errorf("invalid backup max_total_size %q", value)
		}
		return int64(float64(volume) * percent / 100), percent > 0, nil
	}
	multiplier := int64(1)
	for suffix, factor := range map[string]int64{"kib": 1 << 10, "mib": 1 << 20, "gib": 1 << 30, "tib": 1 << 40, "kb": 1000, "mb": 1000 * 1000, "gb": 1000 * 1000 * 1000, "tb": 1000 * 1000 * 1000 * 1000, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40, "b": 1} {
		if strings.HasSuffix(value, suffix) {
			multiplier = factor
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix))
			break
		}
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number < 0 || number > int64(^uint64(0)>>1)/multiplier {
		return 0, false, fmt.Errorf("invalid backup max_total_size")
	}
	return number * multiplier, number > 0, nil
}

func falsey(value string) bool {
	switch value {
	case "0", "false", "no", "none", "disable", "disabled", "off":
		return true
	}
	return false
}

func incrementalBase(path string) string {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > DefaultLimits().MaxArchiveSize {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if strings.HasPrefix(string(data), "BKUP1") {
		return encryptedHeaderBase(data)
	}
	manifest, _, err := decodeTarGz(data, DefaultLimits())
	if err != nil {
		return ""
	}
	return manifest.BaseBackup
}

func encryptedHeaderBase(data []byte) string {
	const fixed = 5 + 16 + 4 + 4 + 4 + 12 + 8 + 2
	if len(data) < fixed+16 || string(data[:5]) != "BKUP1" {
		return ""
	}
	memory := readUint32(data[21:25])
	iterations := readUint32(data[25:29])
	parallelism := readUint32(data[29:33])
	if memory < 8*1024 || memory > 1024*1024 || iterations < 1 || iterations > 10 || parallelism < 1 || parallelism > 16 || memory < 8*parallelism {
		return ""
	}
	offset := 5 + 16 + 4 + 4 + 4 + 12 + 8
	for _, character := range data[45:53] {
		if !strings.ContainsRune("0123456789abcdef", rune(character)) {
			return ""
		}
	}
	length := int(readUint16(data[offset : offset+2]))
	if length > 255 || len(data) < fixed+length+16 {
		return ""
	}
	offset += 2
	if len(data) < offset+length {
		return ""
	}
	value := string(data[offset : offset+length])
	if value == "" || filepath.Base(value) != value || strings.ContainsAny(value, `/\\`) || !utf8.ValidString(value) {
		return ""
	}
	return value
}

func countBackups(directory, project string) int {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return 0
	}
	count := 0
	for _, entry := range entries {
		if entry.Type().IsRegular() && isBackupName(entry.Name(), project) {
			count++
		}
	}
	return count
}

func sweepPartialFiles(directory, project string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return fmt.Errorf("scan backup directory: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasPrefix(name, "."+project+"-incremental-") || !strings.HasSuffix(name, ".partial") {
			continue
		}
		if err := os.Remove(filepath.Join(directory, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove incomplete backup %s: %w", name, err)
		}
	}
	return nil
}

func checkDiskSpace(directory, project string, threshold float64) error {
	total, free, err := volumeStats(directory)
	if err != nil {
		return fmt.Errorf("check backup disk space at %s: %w", directory, err)
	}
	if threshold <= 0 || threshold > 100 {
		threshold = 90
	}
	usedPercent := 100 * float64(total-free) / float64(total)
	if usedPercent > threshold {
		return fmt.Errorf("%w: disk usage %.1f%% exceeds threshold %.1f%%", errBackupDiskFull, usedPercent, threshold)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	var newest os.FileInfo
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !isBackupName(entry.Name(), project) {
			continue
		}
		info, err := entry.Info()
		if err == nil && (newest == nil || info.ModTime().After(newest.ModTime())) {
			newest = info
		}
	}
	if newest != nil {
		if newest.Size() > int64(^uint64(0)>>1)/2 || free < newest.Size()*2 {
			return fmt.Errorf("%w: free space %d is less than twice the latest backup size %d", errBackupDiskFull, free, newest.Size())
		}
	}
	return nil
}

func checkBackupDiskSpace(opts Options, check func(string, string, float64) error, stats func(string) (int64, int64, error)) error {
	err := check(opts.BackupDir, opts.ProjectName, opts.DiskThreshold)
	if errors.Is(err, errBackupDiskFull) {
		audit(opts, "backup.skipped_disk_full", diskSpaceAuditFieldsWithStats(opts.BackupDir, opts.DiskThreshold, err, stats))
	}
	return err
}

func diskSpaceAuditFieldsWithStats(directory string, threshold float64, checkErr error, stats func(string) (int64, int64, error)) map[string]any {
	if threshold <= 0 || threshold > 100 {
		threshold = 90
	}
	fields := map[string]any{"path": directory, "threshold_percent": threshold}
	if checkErr != nil {
		fields["error"] = checkErr.Error()
	}
	total, free, err := stats(directory)
	if err == nil && total > 0 && free >= 0 && free <= total {
		fields["free_bytes"] = free
		fields["used_percent"] = 100 * float64(total-free) / float64(total)
	}
	return fields
}
