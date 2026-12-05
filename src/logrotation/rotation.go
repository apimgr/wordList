// Package logrotation rotates one named log file and applies its archive
// retention policy. Callers must stop or synchronize writers before Rotate.
package logrotation

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxDirectoryEntries = 4096

var sizePattern = regexp.MustCompile(`^(\d+)(MB|GB)$`)

type period uint8

const (
	periodNone period = iota
	periodDaily
	periodWeekly
	periodMonthly
	periodYearly
)

// Policy is a parsed time and/or size rotation policy.
type Policy struct {
	period period
	size   int64
	never  bool
}

// SizeLimit returns the parsed byte threshold, or zero when the policy has no size trigger.
func (p Policy) SizeLimit() int64 {
	return p.size
}

// Retention describes which rotated archives remain on disk.
type Retention struct {
	count   int
	age     time.Duration
	months  int
	forever bool
}

// Config selects one log file and its rotation behavior. Directory must
// already exist. Filename must be a plain basename within Directory.
type Config struct {
	Directory string
	Filename  string
	Rotate    string
	Keep      string
	Compress  bool
}

// Result describes the work completed by Rotate.
type Result struct {
	Rotated  bool
	Triggers []string
	Archive  string
	Deleted  []string
}

// ParsePolicy parses never, a time policy, a size policy, or one of each.
// When combined, rotation occurs as soon as either trigger is due.
func ParsePolicy(value string) (Policy, error) {
	parts := strings.Split(strings.ToUpper(strings.TrimSpace(value)), ",")
	if len(parts) == 0 || len(parts) > 2 {
		return Policy{}, errors.New("rotation policy must contain one trigger or one time and one size trigger")
	}
	var parsed Policy
	seenPeriod, seenSize := false, false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return Policy{}, errors.New("rotation policy contains an empty trigger")
		}
		if part == "NEVER" {
			if len(parts) != 1 {
				return Policy{}, errors.New("never cannot be combined with another rotation trigger")
			}
			parsed.never = true
			continue
		}
		switch part {
		case "DAILY", "WEEKLY", "MONTHLY", "YEARLY":
			if seenPeriod {
				return Policy{}, errors.New("rotation policy may contain only one time trigger")
			}
			seenPeriod = true
			switch part {
			case "DAILY":
				parsed.period = periodDaily
			case "WEEKLY":
				parsed.period = periodWeekly
			case "MONTHLY":
				parsed.period = periodMonthly
			case "YEARLY":
				parsed.period = periodYearly
			}
		default:
			match := sizePattern.FindStringSubmatch(part)
			if match == nil || seenSize {
				return Policy{}, fmt.Errorf("invalid rotation trigger %q", part)
			}
			amount, err := strconv.ParseUint(match[1], 10, 64)
			if err != nil || amount == 0 {
				return Policy{}, fmt.Errorf("invalid rotation size %q", part)
			}
			multiplier := uint64(1 << 20)
			if match[2] == "GB" {
				multiplier = 1 << 30
			}
			if amount > uint64(math.MaxInt64)/multiplier {
				return Policy{}, fmt.Errorf("rotation size %q is too large", part)
			}
			parsed.size = int64(amount * multiplier)
			seenSize = true
		}
	}
	return parsed, nil
}

// ParseRetention accepts none, forever, an archive count, or an age in days,
// weeks, or calendar months. A count of zero is equivalent to none.
func ParseRetention(value string) (Retention, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "none":
		return Retention{}, nil
	case "forever":
		return Retention{forever: true}, nil
	}
	if value == "" {
		return Retention{}, errors.New("retention policy is empty")
	}
	unit := value[len(value)-1]
	if unit >= '0' && unit <= '9' {
		count, err := strconv.ParseUint(value, 10, 32)
		if err != nil || count > maxDirectoryEntries {
			return Retention{}, fmt.Errorf("invalid retention count %q", value)
		}
		return Retention{count: int(count)}, nil
	}
	amount, err := strconv.ParseUint(value[:len(value)-1], 10, 32)
	if err != nil || amount == 0 {
		return Retention{}, fmt.Errorf("invalid retention age %q", value)
	}
	switch unit {
	case 'd':
		if amount > uint64(math.MaxInt64/int64(24*time.Hour)) {
			return Retention{}, fmt.Errorf("retention age %q is too large", value)
		}
		return Retention{age: time.Duration(amount) * 24 * time.Hour}, nil
	case 'w':
		if amount > uint64(math.MaxInt64/int64(7*24*time.Hour)) {
			return Retention{}, fmt.Errorf("retention age %q is too large", value)
		}
		return Retention{age: time.Duration(amount) * 7 * 24 * time.Hour}, nil
	case 'm':
		if amount > 12000 {
			return Retention{}, fmt.Errorf("retention age %q is too large", value)
		}
		return Retention{months: int(amount)}, nil
	default:
		return Retention{}, fmt.Errorf("invalid retention unit in %q", value)
	}
}

// Rotate evaluates the configured policy at now, rotates when a time or size
// trigger is due, compresses eligible archives when requested, and applies
// retention to recognized archives. Time buckets and archive names use UTC.
// The caller must serialize calls, coordinate open writers, and reopen them
// after a true result. Each invocation inspects at most maxDirectoryEntries+1
// entries.
func Rotate(config Config, now time.Time) (Result, error) {
	return RotateContext(context.Background(), config, now)
}

func RotateContext(ctx context.Context, config Config, now time.Time) (Result, error) {
	var result Result
	if ctx == nil {
		return result, errors.New("log rotation context is required")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if now.IsZero() {
		return result, errors.New("rotation time is required")
	}
	policy, err := ParsePolicy(config.Rotate)
	if err != nil {
		return result, err
	}
	retention, err := ParseRetention(config.Keep)
	if err != nil {
		return result, err
	}
	directory, err := validateDirectory(config.Directory)
	if err != nil {
		return result, err
	}
	if err := validateFilename(config.Filename); err != nil {
		return result, err
	}
	activePath := filepath.Join(directory, config.Filename)
	activeInfo, err := os.Lstat(activePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, fmt.Errorf("inspect active log: %w", err)
	}
	if err == nil {
		if !activeInfo.Mode().IsRegular() {
			return result, errors.New("active log must be a regular non-symlink file")
		}
		lastRotation, hasRotationState, stateErr := loadLastRotation(directory, config.Filename, activeInfo.ModTime(), now.UTC())
		if stateErr != nil {
			return result, stateErr
		}
		triggers, due := policy.due(now.UTC(), lastRotation, activeInfo.Size())
		if !hasRotationState && policy.period != periodNone && onPeriodBoundary(now.UTC(), policy.period) {
			triggers = appendUnique(triggers, policy.period.String())
			due = true
		}
		if due {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			archive, rotateErr := rotateActive(activePath, directory, config.Filename, activeInfo, now.UTC())
			if rotateErr != nil {
				return result, rotateErr
			}
			result.Rotated = true
			result.Triggers = triggers
			result.Archive = archive
			if config.Compress && !retention.isNone() {
				if err := compressArchiveContext(ctx, archive, activeInfo.Mode().Perm()); err != nil {
					return result, err
				}
				result.Archive += ".gz"
			}
			if err := saveLastRotation(directory, config.Filename, now.UTC()); err != nil {
				return result, err
			}
		}
	}
	archives, err := listArchives(directory, config.Filename)
	if err != nil {
		return result, err
	}
	if config.Compress && !retention.isNone() {
		for index := range archives {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			if strings.HasSuffix(archives[index].path, ".gz") {
				continue
			}
			info, err := os.Lstat(archives[index].path)
			if err != nil {
				return result, fmt.Errorf("inspect archive for compression: %w", err)
			}
			if !info.Mode().IsRegular() {
				return result, errors.New("archive for compression is not a regular file")
			}
			if err := compressArchiveContext(ctx, archives[index].path, info.Mode().Perm()); err != nil {
				return result, err
			}
			archives[index].path += ".gz"
		}
	}
	deleted, err := applyRetentionContext(ctx, archives, retention, now.UTC())
	result.Deleted = deleted
	if err != nil {
		return result, err
	}
	return result, nil
}

func (p Policy) due(now, last time.Time, size int64) ([]string, bool) {
	if p.never {
		return nil, false
	}
	var triggers []string
	if p.period != periodNone && bucketStart(last.UTC(), p.period).Before(bucketStart(now.UTC(), p.period)) {
		triggers = append(triggers, p.period.String())
	}
	if p.size > 0 && size >= p.size {
		triggers = append(triggers, "size")
	}
	return triggers, len(triggers) > 0
}

func (p period) String() string {
	switch p {
	case periodDaily:
		return "daily"
	case periodWeekly:
		return "weekly"
	case periodMonthly:
		return "monthly"
	case periodYearly:
		return "yearly"
	default:
		return ""
	}
}

func onPeriodBoundary(value time.Time, unit period) bool {
	value = value.UTC()
	if value.Hour() != 0 || value.Minute() != 0 || value.Second() != 0 || value.Nanosecond() != 0 {
		return false
	}
	switch unit {
	case periodDaily:
		return true
	case periodWeekly:
		return value.Weekday() == time.Monday
	case periodMonthly:
		return value.Day() == 1
	case periodYearly:
		return value.Month() == time.January && value.Day() == 1
	default:
		return false
	}
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func bucketStart(value time.Time, unit period) time.Time {
	value = value.UTC()
	year, month, day := value.Date()
	switch unit {
	case periodDaily:
		return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	case periodWeekly:
		weekday := (int(value.Weekday()) + 6) % 7
		return time.Date(year, month, day-weekday, 0, 0, 0, 0, time.UTC)
	case periodMonthly:
		return time.Date(year, month, 1, 0, 0, 0, 0, time.UTC)
	case periodYearly:
		return time.Date(year, time.January, 1, 0, 0, 0, 0, time.UTC)
	default:
		return time.Time{}
	}
}

func rotateActive(activePath, directory, filename string, info os.FileInfo, now time.Time) (string, error) {
	file, err := os.Open(activePath)
	if err != nil {
		return "", fmt.Errorf("open active log: %w", err)
	}
	openedInfo, statErr := file.Stat()
	closeErr := file.Close()
	if statErr != nil {
		return "", fmt.Errorf("stat active log: %w", statErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close active log: %w", closeErr)
	}
	if !os.SameFile(info, openedInfo) || !openedInfo.Mode().IsRegular() {
		return "", errors.New("active log changed during validation")
	}
	archivePath, err := nextArchivePath(directory, filename, now)
	if err != nil {
		return "", err
	}
	if err := os.Rename(activePath, archivePath); err != nil {
		return "", fmt.Errorf("archive active log: %w", err)
	}
	newFile, err := os.OpenFile(activePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		if restoreErr := os.Rename(archivePath, activePath); restoreErr != nil {
			return "", fmt.Errorf("create replacement log: %w (restore archived log: %v)", err, restoreErr)
		}
		return "", fmt.Errorf("create replacement log: %w", err)
	}
	if err := newFile.Chmod(info.Mode().Perm()); err != nil {
		_ = newFile.Close()
		_ = os.Remove(activePath)
		if restoreErr := os.Rename(archivePath, activePath); restoreErr != nil {
			return "", fmt.Errorf("set replacement log permissions: %w (restore archived log: %v)", err, restoreErr)
		}
		return "", fmt.Errorf("set replacement log permissions: %w", err)
	}
	if err := newFile.Sync(); err != nil {
		_ = newFile.Close()
		_ = os.Remove(activePath)
		if restoreErr := os.Rename(archivePath, activePath); restoreErr != nil {
			return "", fmt.Errorf("sync replacement log: %w (restore archived log: %v)", err, restoreErr)
		}
		return "", fmt.Errorf("sync replacement log: %w", err)
	}
	if err := newFile.Close(); err != nil {
		return "", fmt.Errorf("close replacement log: %w", err)
	}
	return archivePath, nil
}

func nextArchivePath(directory, filename string, now time.Time) (string, error) {
	date := now.UTC().Format("2006-01-02")
	for suffix := 0; suffix < maxDirectoryEntries; suffix++ {
		stem := filename + "." + date
		if suffix > 0 {
			stem += "." + strconv.Itoa(suffix)
		}
		plain := filepath.Join(directory, stem)
		compressed := plain + ".gz"
		plainExists, err := pathExists(plain)
		if err != nil {
			return "", err
		}
		compressedExists, err := pathExists(compressed)
		if err != nil {
			return "", err
		}
		if !plainExists && !compressedExists {
			return plain, nil
		}
	}
	return "", errors.New("archive name collision limit exceeded")
}

func compressArchiveContext(ctx context.Context, path string, mode os.FileMode) (returnErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	pathInfo, err := os.Lstat(path)
	if err != nil || !pathInfo.Mode().IsRegular() {
		if err != nil {
			return fmt.Errorf("inspect archive for compression: %w", err)
		}
		return errors.New("archive for compression is not a regular non-symlink file")
	}
	source, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open archive for compression: %w", err)
	}
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(pathInfo, info) {
		_ = source.Close()
		if err != nil {
			return fmt.Errorf("stat archive for compression: %w", err)
		}
		return errors.New("archive for compression changed during validation")
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".logrotation-compress-*")
	if err != nil {
		_ = source.Close()
		return fmt.Errorf("create compressed archive: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary compressed archive: %w", err))
		}
	}()
	if err := temporary.Chmod(mode); err != nil {
		_ = source.Close()
		_ = temporary.Close()
		return fmt.Errorf("set compressed archive permissions: %w", err)
	}
	compressor := gzip.NewWriter(temporary)
	_, copyErr := io.Copy(compressor, contextReader{ctx: ctx, reader: source})
	closeSourceErr := source.Close()
	closeGzipErr := compressor.Close()
	syncErr := temporary.Sync()
	closeTemporaryErr := temporary.Close()
	if err := errors.Join(copyErr, closeSourceErr, closeGzipErr, syncErr, closeTemporaryErr); err != nil {
		return fmt.Errorf("compress log archive: %w", err)
	}
	compressedPath := path + ".gz"
	if exists, err := pathExists(compressedPath); err != nil {
		return err
	} else if exists {
		return errors.New("compressed archive destination already exists")
	}
	if err := os.Rename(temporaryPath, compressedPath); err != nil {
		return fmt.Errorf("install compressed archive: %w", err)
	}
	if err := os.Remove(path); err != nil {
		_ = os.Remove(compressedPath)
		return fmt.Errorf("remove uncompressed archive: %w", err)
	}
	return nil
}

type archive struct {
	path   string
	date   time.Time
	suffix int
}

func listArchives(directory, filename string) ([]archive, error) {
	dir, err := os.Open(directory)
	if err != nil {
		return nil, fmt.Errorf("open log directory: %w", err)
	}
	entries, readErr := dir.ReadDir(maxDirectoryEntries + 1)
	closeErr := dir.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, fmt.Errorf("read log directory: %w", err)
	}
	if len(entries) > maxDirectoryEntries {
		return nil, fmt.Errorf("log directory exceeds %d-entry operation limit", maxDirectoryEntries)
	}
	archives := make([]archive, 0)
	for _, entry := range entries {
		candidate, ok := parseArchiveName(directory, filename, entry.Name())
		if !ok {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("inspect rotated archive %q: %w", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("rotated archive %q is not a regular file", entry.Name())
		}
		archives = append(archives, candidate)
	}
	sort.Slice(archives, func(i, j int) bool {
		if archives[i].date.Equal(archives[j].date) {
			return archives[i].suffix > archives[j].suffix
		}
		return archives[i].date.After(archives[j].date)
	})
	return archives, nil
}

func parseArchiveName(directory, filename, name string) (archive, bool) {
	if !strings.HasPrefix(name, filename+".") {
		return archive{}, false
	}
	remainder := strings.TrimPrefix(name, filename+".")
	remainder = strings.TrimSuffix(remainder, ".gz")
	parts := strings.Split(remainder, ".")
	if len(parts) < 1 || len(parts) > 2 {
		return archive{}, false
	}
	date, err := time.Parse("2006-01-02", parts[0])
	if err != nil {
		return archive{}, false
	}
	suffix := 0
	if len(parts) == 2 {
		value, err := strconv.Atoi(parts[1])
		if err != nil || value < 1 || strconv.Itoa(value) != parts[1] {
			return archive{}, false
		}
		suffix = value
	}
	return archive{path: filepath.Join(directory, name), date: date.UTC(), suffix: suffix}, true
}

func applyRetentionContext(ctx context.Context, archives []archive, keep Retention, now time.Time) ([]string, error) {
	var cutoff time.Time
	if keep.age > 0 {
		cutoff = now.Add(-keep.age)
	} else if keep.months > 0 {
		cutoff = subtractMonths(now, keep.months)
	}
	deleted := make([]string, 0)
	for index, item := range archives {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		remove := keep.isNone()
		if keep.count >= 0 && !keep.forever && keep.age == 0 && keep.months == 0 && !remove {
			remove = index >= keep.count
		}
		if !cutoff.IsZero() {
			remove = item.date.Before(cutoff)
		}
		if keep.forever {
			remove = false
		}
		if !remove {
			continue
		}
		if err := os.Remove(item.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return deleted, fmt.Errorf("remove expired log archive %q: %w", filepath.Base(item.path), err)
		}
		deleted = append(deleted, item.path)
	}
	return deleted, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader contextReader) Read(data []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(data)
}

func subtractMonths(value time.Time, months int) time.Time {
	value = value.UTC()
	year, month, day := value.Date()
	hour, minute, second := value.Clock()
	first := time.Date(year, month, 1, hour, minute, second, value.Nanosecond(), time.UTC).AddDate(0, -months, 0)
	targetYear, targetMonth, _ := first.Date()
	lastDay := time.Date(targetYear, targetMonth+1, 0, 0, 0, 0, 0, time.UTC).Day()
	if day > lastDay {
		day = lastDay
	}
	return time.Date(targetYear, targetMonth, day, hour, minute, second, value.Nanosecond(), time.UTC)
}

func (r Retention) isNone() bool {
	return !r.forever && r.count == 0 && r.age == 0 && r.months == 0
}

func loadLastRotation(directory, filename string, fallback, now time.Time) (time.Time, bool, error) {
	path := statePath(directory, filename)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return fallback.UTC(), false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("inspect rotation state: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > 128 {
		return time.Time{}, false, errors.New("rotation state must be a small regular non-symlink file")
	}
	file, err := os.Open(path)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("open rotation state: %w", err)
	}
	openedInfo, statErr := file.Stat()
	if statErr != nil || !os.SameFile(info, openedInfo) || !openedInfo.Mode().IsRegular() {
		_ = file.Close()
		if statErr != nil {
			return time.Time{}, false, fmt.Errorf("stat rotation state: %w", statErr)
		}
		return time.Time{}, false, errors.New("rotation state changed during validation")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, 129))
	closeErr := file.Close()
	if errors.Join(readErr, closeErr) != nil || len(data) > 128 {
		if err := errors.Join(readErr, closeErr); err != nil {
			return time.Time{}, false, fmt.Errorf("read rotation state: %w", err)
		}
		return time.Time{}, false, errors.New("rotation state exceeds the size limit")
	}
	last, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(data)))
	if err != nil || last.After(now.UTC().Add(24*time.Hour)) {
		return fallback.UTC(), false, nil
	}
	return last.UTC(), true, nil
}

func saveLastRotation(directory, filename string, at time.Time) error {
	path := statePath(directory, filename)
	info, statErr := os.Lstat(path)
	create := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !create {
		return fmt.Errorf("inspect rotation state: %w", statErr)
	}
	if !create && !info.Mode().IsRegular() {
		return errors.New("rotation state is not a regular non-symlink file")
	}
	flags := os.O_WRONLY
	if create {
		flags |= os.O_CREATE | os.O_EXCL
	}
	file, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return fmt.Errorf("write rotation state: %w", err)
	}
	openedInfo, err := file.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || (!create && !os.SameFile(info, openedInfo)) {
		_ = file.Close()
		if err != nil {
			return fmt.Errorf("stat rotation state for writing: %w", err)
		}
		return errors.New("rotation state changed during validation")
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("protect rotation state: %w", err)
	}
	if err := file.Truncate(0); err != nil {
		_ = file.Close()
		return fmt.Errorf("truncate rotation state: %w", err)
	}
	_, writeErr := fmt.Fprintln(file, at.UTC().Format(time.RFC3339Nano))
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("persist rotation state: %w", err)
	}
	return nil
}

func statePath(directory, filename string) string {
	return filepath.Join(directory, "."+filename+".rotation-state")
}

func validateDirectory(directory string) (string, error) {
	if strings.TrimSpace(directory) == "" {
		return "", errors.New("log directory is required")
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return "", fmt.Errorf("resolve log directory: %w", err)
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		return "", fmt.Errorf("inspect log directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("log directory must be a directory and not a symlink")
	}
	return absolute, nil
}

func validateFilename(filename string) error {
	if filename == "" || filename == "." || filename == ".." || filepath.Base(filename) != filename || strings.ContainsAny(filename, "/\\\r\n\x00") {
		return errors.New("log filename must be a plain basename")
	}
	return nil
}

func pathExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("refuse symlink path %q", filepath.Base(path))
		}
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("inspect path %q: %w", filepath.Base(path), err)
}
