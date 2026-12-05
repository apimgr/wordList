package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var clientLogLevels = map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3}

func clientLogAllows(level string) bool {
	configured, ok := clientLogLevels[strings.ToLower(strings.TrimSpace(clientLogLevel))]
	if !ok {
		configured = clientLogLevels["warn"]
	}
	severity, ok := clientLogLevels[strings.ToLower(level)]
	return ok && severity >= configured
}

func writeClientLog(level, message string) {
	if !clientLogAllows(level) {
		return
	}
	logger := slog.New(slog.NewTextHandler(clientLogWriter{}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	logger.Log(context.Background(), clientSlogLevel(level), message)
}

type clientLogWriter struct{}

func (clientLogWriter) Write(value []byte) (int, error) {
	appendClientLogLine(string(value))
	return len(value), nil
}

func clientSlogLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug
	case "info":
		return slog.LevelInfo
	case "warn", "warning":
		return slog.LevelWarn
	default:
		return slog.LevelError
	}
}

func appendClientLogLine(line string) {
	path := clientLogPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	if rotateClientLog(path, int64(len(line)), time.Now().UTC()) != nil {
		return
	}
	file, err := openClientLogFile(path)
	if err != nil {
		return
	}
	_, _ = file.WriteString(line)
	_ = file.Close()
}

func rotateClientLog(path string, incoming int64, now time.Time) error {
	policy := strings.TrimSpace(clientLogRotate)
	if policy == "" || policy == "never" {
		return nil
	}
	var timePeriod string
	var maxSize int64
	for _, part := range strings.Split(policy, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		if strings.HasSuffix(part, "mb") || strings.HasSuffix(part, "gb") || strings.HasSuffix(part, "kb") || strings.HasSuffix(part, "b") {
			maxSize = parseClientSize(part)
		} else {
			timePeriod = part
		}
	}
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return err
	}
	due := maxSize > 0 && info.Size()+incoming > maxSize
	if !due && timePeriod != "" && timePeriod != "never" {
		due = olderThanPeriod(info.ModTime(), now, timePeriod)
	}
	if !due {
		return nil
	}
	archived := fmt.Sprintf("%s.%s", path, now.Format("20060102T150405.000000000Z"))
	if err := os.Rename(path, archived); err != nil {
		return err
	}
	pruneClientLogs(path, now)
	return nil
}

func olderThanPeriod(last, now time.Time, period string) bool {
	switch period {
	case "daily":
		yearA, monthA, dayA := last.UTC().Date()
		yearB, monthB, dayB := now.UTC().Date()
		return yearA != yearB || monthA != monthB || dayA != dayB
	case "weekly":
		yearA, weekA := last.UTC().ISOWeek()
		yearB, weekB := now.UTC().ISOWeek()
		return yearA != yearB || weekA != weekB
	case "monthly":
		yearA, monthA, _ := last.UTC().Date()
		yearB, monthB, _ := now.UTC().Date()
		return yearA != yearB || monthA != monthB
	case "yearly":
		return last.UTC().Year() != now.UTC().Year()
	default:
		return false
	}
}

func pruneClientLogs(path string, now time.Time) {
	keep := strings.ToLower(strings.TrimSpace(clientLogKeep))
	files, _ := filepath.Glob(path + ".*")
	if keep == "forever" {
		return
	}
	if keep == "" || keep == "none" {
		for _, file := range files {
			_ = os.Remove(file)
		}
		return
	}
	duration, err := clientRetentionDuration(keep)
	if err == nil {
		cutoff := now.Add(-duration)
		for _, file := range files {
			info, statErr := os.Stat(file)
			if statErr == nil && info.ModTime().Before(cutoff) {
				_ = os.Remove(file)
			}
		}
		return
	}
	count, err := strconv.Atoi(keep)
	if err != nil || count < 0 {
		return
	}
	type rotated struct {
		path string
		when time.Time
	}
	archives := make([]rotated, 0, len(files))
	for _, file := range files {
		if info, statErr := os.Stat(file); statErr == nil && info.Mode().IsRegular() {
			archives = append(archives, rotated{file, info.ModTime()})
		}
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].when.After(archives[j].when) })
	for _, item := range archives[min(count, len(archives)):] {
		_ = os.Remove(item.path)
	}
}

func clientRetentionDuration(value string) (time.Duration, error) {
	match := regexp.MustCompile(`^([0-9]+)([dwm])$`).FindStringSubmatch(value)
	if match == nil {
		return 0, fmt.Errorf("invalid log retention %q", value)
	}
	number, _ := strconv.Atoi(match[1])
	unit := map[string]time.Duration{"d": 24 * time.Hour, "w": 7 * 24 * time.Hour, "m": 30 * 24 * time.Hour}[match[2]]
	if number < 1 || number > 100000 || unit == 0 {
		return 0, fmt.Errorf("invalid log retention %q", value)
	}
	return time.Duration(number) * unit, nil
}
