package audit

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const maxRecentAuditBytes = 8 << 20

// RecentEntries returns a bounded snapshot of recent structured audit entries.
func (logger *Logger) RecentEntries(ctx context.Context, maxEntries int, maxAge time.Duration) ([]Entry, error) {
	if logger == nil || maxEntries < 1 || maxAge <= 0 {
		return nil, errors.New("valid audit logger and bounds are required")
	}
	if maxEntries > 100000 {
		maxEntries = 100000
	}
	logger.mu.Lock()
	directory, active := logger.dir, filepath.Base(logger.path)
	logger.mu.Unlock()
	files, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(files))
	for _, file := range files {
		name := file.Name()
		if file.IsDir() || file.Type()&os.ModeSymlink != 0 || (name != active && !strings.HasPrefix(name, active+".")) {
			continue
		}
		names = append(names, name)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	cutoff, now := time.Now().UTC().Add(-maxAge), time.Now().UTC()
	entries := make([]Entry, 0, maxEntries)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxRecentAuditBytes {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		reader := io.LimitReader(file, maxRecentAuditBytes)
		var compressed *gzip.Reader
		if strings.HasSuffix(name, ".gz") {
			compressed, err = gzip.NewReader(reader)
			if err != nil {
				_ = file.Close()
				continue
			}
			reader = io.LimitReader(compressed, maxRecentAuditBytes)
		}
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 4096), 1<<20)
		for scanner.Scan() {
			var entry Entry
			if json.Unmarshal(scanner.Bytes(), &entry) != nil {
				continue
			}
			stamp, parseErr := time.Parse(time.RFC3339Nano, entry.Time)
			if parseErr != nil || stamp.Before(cutoff) || stamp.After(now.Add(time.Minute)) {
				continue
			}
			entries = append(entries, entry)
		}
		if compressed != nil {
			_ = compressed.Close()
		}
		_ = file.Close()
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Time < entries[j].Time })
	if len(entries) > maxEntries {
		entries = entries[len(entries)-maxEntries:]
	}
	return entries, nil
}
