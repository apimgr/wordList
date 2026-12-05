package app

import (
	"context"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestDiskCheckerDedupRepeatAndRecovery(t *testing.T) {
	checker := &diskChecker{volumes: make(map[string]diskVolumeState)}
	now := time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)
	checker.now = func() time.Time { return now }
	_ = checker.notifyIfNeeded(context.Background(), nil, nil, "volume-a", "/data", 86, 100, 85, 24*time.Hour)
	if got := checker.volumes["volume-a"].lastNotification; !got.Equal(now) {
		t.Fatalf("initial alert time = %v, want %v", got, now)
	}
	_ = checker.notifyIfNeeded(context.Background(), nil, nil, "volume-a", "/logs", 90, 50, 85, 24*time.Hour)
	if got := checker.volumes["volume-a"].lastNotification; !got.Equal(now) {
		t.Fatalf("duplicate alert changed time: %v", got)
	}
	now = now.Add(24 * time.Hour)
	_ = checker.notifyIfNeeded(context.Background(), nil, nil, "volume-a", "/data", 90, 50, 85, 24*time.Hour)
	if got := checker.volumes["volume-a"].lastNotification; !got.Equal(now) {
		t.Fatalf("repeat alert time = %v, want %v", got, now)
	}
	_ = checker.notifyIfNeeded(context.Background(), nil, nil, "volume-a", "/data", 80, 200, 85, 24*time.Hour)
	if _, ok := checker.volumes["volume-a"]; ok {
		t.Fatal("recovery did not clear the deduplication state")
	}
	_ = checker.notifyIfNeeded(context.Background(), nil, nil, "volume-a", "/data", 84, 150, 85, 24*time.Hour)
	if _, ok := checker.volumes["volume-a"]; ok {
		t.Fatal("usage below the alert threshold unexpectedly alerted")
	}
	_ = checker.notifyIfNeeded(context.Background(), nil, nil, "volume-a", "/data", 85, 150, 85, 24*time.Hour)
	if _, ok := checker.volumes["volume-a"]; ok {
		t.Fatal("usage equal to the alert threshold unexpectedly alerted")
	}
}

func TestDiskCheckerMeasuresEachVolumeOnceAtFirstPath(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Notifications.DiskLow = config.DiskLowNotificationConfig{Enabled: true, ThresholdPercent: 85, Repeat: "24h"}
	checker := newDiskChecker()
	checker.identity = func(path string) (string, error) {
		if path == "/backup" {
			return "volume-b", nil
		}
		return "volume-a", nil
	}
	var measured []string
	checker.stats = func(path string) (int64, int64, error) {
		measured = append(measured, path)
		return 100, 10, nil
	}
	if err := checker.run(cfg, nil, "/data", "/logs", "/backup"); err != nil {
		t.Fatal(err)
	}
	if len(measured) != 2 || measured[0] != "/data" || measured[1] != "/backup" {
		t.Fatalf("measured paths = %#v, want the first path for each distinct volume", measured)
	}
	if len(checker.volumes) != 2 {
		t.Fatalf("alert states = %d, want one per volume", len(checker.volumes))
	}
}
