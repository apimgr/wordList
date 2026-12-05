package app

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestDatabaseMonitorThresholdRepeatAndRecovery(t *testing.T) {
	monitor := newDatabaseMonitor()
	now := time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)
	monitor.now = func() time.Time { return now }
	cfg := &config.ServerConfig{}
	cfg.Server.Notifications.DatabaseError = config.DatabaseErrorNotificationConfig{Enabled: true, Failures: 3, Repeat: "24h"}
	probeErr := errors.New("connection failed: password=private-value")
	for range 2 {
		monitor.observe(cfg, nil, probeErr)
	}
	if monitor.state.failures != 2 || !monitor.state.lastNotification.IsZero() {
		t.Fatalf("early failure state = %#v", monitor.state)
	}
	monitor.observe(cfg, nil, probeErr)
	if monitor.state.failures != 3 || !monitor.state.lastNotification.Equal(now) || strings.Contains(monitor.state.lastError, "private-value") {
		t.Fatalf("triggered failure state = %#v", monitor.state)
	}
	now = now.Add(23 * time.Hour)
	monitor.observe(cfg, nil, probeErr)
	if !monitor.state.lastNotification.Equal(now.Add(-23 * time.Hour)) {
		t.Fatalf("repeat notification was sent early: %#v", monitor.state)
	}
	now = now.Add(time.Hour)
	monitor.observe(cfg, nil, probeErr)
	if !monitor.state.lastNotification.Equal(now) {
		t.Fatalf("repeat notification did not occur at interval: %#v", monitor.state)
	}
	monitor.observe(cfg, nil, nil)
	if monitor.state != (databaseMonitorState{}) {
		t.Fatalf("recovery did not reset monitor state: %#v", monitor.state)
	}
}

func TestSanitizeDatabaseError(t *testing.T) {
	for _, value := range []string{
		"dial postgres://operator:private-value@db.example/app",
		"connection failed password=private-value",
		"connection failed username=private-value",
		"dial operator:private-value@tcp(db.example:3306)",
	} {
		if got := sanitizeDatabaseError(value); strings.Contains(got, "private-value") {
			t.Errorf("sanitizeDatabaseError(%q) leaked secret: %q", value, got)
		}
	}
}
