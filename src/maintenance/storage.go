package maintenance

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/backup"
)

// StoragePaths identifies the runtime paths monitored and cleaned in maintenance mode.
type StoragePaths struct {
	Config   string
	Data     string
	Database string
	Logs     string
	Backup   string
	Temp     string
}

// CleanupOptions controls disk-pressure cleanup without changing the active paths.
type CleanupOptions struct {
	DiskThreshold    int
	LogRetentionDays int
	BackupRetention  backup.Retention
	Audit            func(string, map[string]any)
}

var volumeStats = backup.VolumeStats

// FailureReason distinguishes unreadable configuration from storage write failure.
func FailureReason(err error) string {
	if err != nil && (strings.Contains(err.Error(), "cannot be read") || strings.Contains(err.Error(), "cannot be closed")) {
		return "filesystem_read"
	}
	return "filesystem_write"
}

// ProbeCriticalFilesystem verifies required configuration reads and runtime writes.
func ProbeCriticalFilesystem(ctx context.Context, paths StoragePaths) error {
	files := []string{filepath.Join(paths.Config, "server.yml"), filepath.Join(paths.Config, "secrets.yml")}
	areaDirectory := filepath.Join(paths.Config, "server.d")
	if entries, err := os.ReadDir(areaDirectory); err == nil {
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Name(), ".") && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
				files = append(files, filepath.Join(areaDirectory, entry.Name()))
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("required configuration directory %s cannot be read: %w", areaDirectory, err)
	}
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		opened, err := os.Open(file)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && filepath.Base(file) == "secrets.yml" {
				continue
			}
			return fmt.Errorf("required configuration file %s cannot be read: %w", file, err)
		}
		if err := opened.Close(); err != nil {
			return fmt.Errorf("required configuration file %s cannot be closed: %w", file, err)
		}
	}
	directories := []string{paths.Config, paths.Data, paths.Database, paths.Logs}
	for _, optional := range []string{filepath.Join(paths.Config, "server.d"), filepath.Join(paths.Config, "assets")} {
		if info, err := os.Lstat(optional); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			directories = append(directories, optional)
		}
	}
	for _, directory := range directories {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := os.MkdirAll(directory, 0700); err != nil {
			fallbackErr := probeAlternateLocation(ctx, paths.Temp)
			if fallbackErr != nil {
				return fmt.Errorf("required directory %s cannot be created: %w (alternate temporary location failed: %v)", directory, err, fallbackErr)
			}
			return fmt.Errorf("required directory %s cannot be created; alternate temporary location is writable: %w", directory, err)
		}
		probe, err := os.CreateTemp(directory, ".maintenance-write-*")
		if err != nil {
			fallbackErr := probeAlternateLocation(ctx, paths.Temp)
			if fallbackErr != nil {
				return fmt.Errorf("required directory %s is not writable: %w (alternate temporary location failed: %v)", directory, err, fallbackErr)
			}
			return fmt.Errorf("required directory %s is not writable; alternate temporary location is writable: %w", directory, err)
		}
		probeName := probe.Name()
		_, writeErr := probe.Write([]byte("maintenance probe"))
		syncErr := probe.Sync()
		closeErr := probe.Close()
		removeErr := os.Remove(probeName)
		if err := errors.Join(writeErr, syncErr, closeErr, removeErr); err != nil {
			_ = probeAlternateLocation(ctx, paths.Temp)
			return fmt.Errorf("required directory %s failed a write probe: %w", directory, err)
		}
	}
	return nil
}

func probeAlternateLocation(ctx context.Context, directory string) (returnErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if directory == "" {
		return errors.New("temporary directory is unavailable")
	}
	if info, err := os.Lstat(directory); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("alternate temporary location is not a real directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		if err := os.MkdirAll(directory, 0755); err != nil {
			return err
		}
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("alternate temporary location is not a real directory")
		}
	}
	alternate, err := os.MkdirTemp(directory, "wordList-maintenance-")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(alternate); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove alternate temporary probe directory: %w", err))
		}
	}()
	probe, err := os.CreateTemp(alternate, ".maintenance-fallback-*")
	if err != nil {
		return err
	}
	probeName := probe.Name()
	_, writeErr := probe.Write([]byte("maintenance fallback probe"))
	syncErr := probe.Sync()
	closeErr := probe.Close()
	removeErr := os.Remove(probeName)
	return errors.Join(writeErr, syncErr, closeErr, removeErr)
}

// CleanupStorage frees eligible disk-pressure files while preserving audit logs and
// applying the configured backup retention policy to the startup-selected directory.
func CleanupStorage(ctx context.Context, paths StoragePaths, options CleanupOptions) error {
	if options.DiskThreshold < 1 || options.DiskThreshold > 99 || options.LogRetentionDays < 1 {
		return errors.New("maintenance cleanup settings are invalid")
	}
	pathsToCheck := []string{paths.Data, paths.Logs, paths.Backup, paths.Temp}
	lowSpace := false
	for _, directory := range pathsToCheck {
		if err := ctx.Err(); err != nil {
			return err
		}
		total, free, err := volumeStats(directory)
		if err != nil {
			continue
		}
		if total > 0 && free >= 0 && 100*float64(total-free)/float64(total) > float64(options.DiskThreshold) {
			lowSpace = true
			break
		}
	}
	if !lowSpace {
		return nil
	}
	now := time.Now().UTC()
	var reclaimed int64
	logEntries, err := os.ReadDir(paths.Logs)
	if err == nil {
		for _, entry := range logEntries {
			if !entry.Type().IsRegular() || strings.Contains(strings.ToLower(entry.Name()), "audit") || !strings.Contains(entry.Name(), ".log.") {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			path := filepath.Join(paths.Logs, entry.Name())
			info, infoErr := entry.Info()
			if infoErr != nil || now.Sub(info.ModTime()) < time.Duration(options.LogRetentionDays)*24*time.Hour {
				continue
			}
			if removeErr := os.Remove(path); removeErr == nil {
				reclaimed += info.Size()
			}
		}
	}
	freedTemp, tempErr := cleanupOldTempFiles(ctx, paths.Temp, now)
	if tempErr != nil {
		return tempErr
	}
	reclaimed += freedTemp
	_, freeBefore, _ := volumeStats(paths.Backup)
	deleted, retentionErr := backup.ApplyRetentionAuditedContext(ctx, paths.Backup, "wordList", options.BackupRetention, options.Audit)
	if len(deleted) > 0 && options.Audit != nil {
		options.Audit("backup.retention_cleanup", map[string]any{"deleted": deleted, "reason": "retention policy", "remaining": backup.CountBackups(paths.Backup, "wordList")})
	}
	if retentionErr != nil {
		log.Printf("WARN maintenance: backup retention cleanup failed: %v", retentionErr)
	} else if len(deleted) > 0 {
		_, freeAfter, statsErr := volumeStats(paths.Backup)
		if statsErr == nil && freeAfter > freeBefore {
			reclaimed += freeAfter - freeBefore
		}
	}
	log.Printf("maintenance: disk-pressure cleanup completed; estimated bytes freed=%d", reclaimed)
	return retentionErr
}

func cleanupOldTempFiles(ctx context.Context, parent string, now time.Time) (int64, error) {
	parentInfo, err := os.Lstat(parent)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
		return 0, errors.New("temporary parent is not a real directory")
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	var reclaimed int64
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "wordList-") || !entry.IsDir() {
			continue
		}
		root := filepath.Join(parent, entry.Name())
		rootInfo, infoErr := os.Lstat(root)
		if infoErr != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 || rootInfo.Mode().Perm()&0077 != 0 {
			continue
		}
		walkErr := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
				return nil
			}
			info, err := entry.Info()
			if err != nil || now.Sub(info.ModTime()) < 24*time.Hour {
				return nil
			}
			if err := os.Remove(path); err != nil {
				return err
			}
			reclaimed += info.Size()
			return nil
		})
		if walkErr != nil {
			return reclaimed, walkErr
		}
		_ = os.Remove(root)
	}
	return reclaimed, nil
}
