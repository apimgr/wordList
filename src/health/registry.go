// Package health provides cached public-safe dependency checks and statistics.
package health

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"
)

var stableKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Check is a public-safe cached dependency state.
type Check struct {
	Key      string
	Status   string
	Critical bool
}

type checkEntry struct {
	key      string
	critical bool
	enabled  func() bool
	probe    func(context.Context) string
}

type statEntry struct {
	key   string
	value func() int64
}

var registry = struct {
	sync.RWMutex
	checks       []checkEntry
	checkIndex   map[string]int
	checkValues  map[string]string
	checkUpdated time.Time
	stats        []statEntry
	statIndex    map[string]bool
}{checkIndex: make(map[string]int), checkValues: make(map[string]string), statIndex: make(map[string]bool)}

// Register adds an enabled dependency check in stable registration order.
func Register(key string, critical bool, probe func(context.Context) string) error {
	return RegisterWhen(key, critical, nil, probe)
}

// RegisterWhen adds an optional dependency check that is omitted while disabled.
func RegisterWhen(key string, critical bool, enabled func() bool, probe func(context.Context) string) error {
	if !stableKey.MatchString(key) || probe == nil {
		return errors.New("health check requires a stable key and probe")
	}
	registry.Lock()
	defer registry.Unlock()
	if _, exists := registry.checkIndex[key]; exists {
		return errors.New("health check key is already registered")
	}
	registry.checkIndex[key] = len(registry.checks)
	registry.checks = append(registry.checks, checkEntry{key: key, critical: critical, enabled: enabled, probe: probe})
	return nil
}

// RegisterStat adds a public-safe aggregate statistic in stable registration order.
func RegisterStat(key string, value func() int64) error {
	if !stableKey.MatchString(key) || value == nil || !strings.HasSuffix(key, "_total") && !strings.HasSuffix(key, "_24h") && !strings.HasSuffix(key, "_active") && key != "requests_total" && key != "requests_24h" {
		return errors.New("health statistic requires a stable key and aggregate value")
	}
	registry.Lock()
	defer registry.Unlock()
	if registry.statIndex[key] {
		return errors.New("health statistic key is already registered")
	}
	registry.statIndex[key] = true
	registry.stats = append(registry.stats, statEntry{key: key, value: value})
	return nil
}

// Refresh updates cached dependency states. Health requests only read these values.
func Refresh(ctx context.Context) {
	registry.RLock()
	checks := append([]checkEntry(nil), registry.checks...)
	registry.RUnlock()
	values := make(map[string]string, len(checks))
	for _, check := range checks {
		if check.enabled != nil && !check.enabled() {
			continue
		}
		probeCtx, cancel := context.WithTimeout(ctx, time.Second)
		status := check.probe(probeCtx)
		cancel()
		if status != "ok" && status != "degraded" && status != "error" {
			status = "error"
		}
		values[check.key] = status
	}
	registry.Lock()
	registry.checkValues = values
	registry.checkUpdated = time.Now().UTC()
	registry.Unlock()
}

// Checks returns cached checks in registration order, omitting disabled checks.
func Checks() []Check {
	registry.RLock()
	defer registry.RUnlock()
	result := make([]Check, 0, len(registry.checkValues))
	for _, entry := range registry.checks {
		if status, ok := registry.checkValues[entry.key]; ok {
			result = append(result, Check{Key: entry.key, Status: status, Critical: entry.critical})
		}
	}
	return result
}

// Stats returns registered aggregate statistics in registration order.
func Stats() []struct {
	Key   string
	Value int64
} {
	registry.RLock()
	entries := append([]statEntry(nil), registry.stats...)
	registry.RUnlock()
	result := make([]struct {
		Key   string
		Value int64
	}, 0, len(entries))
	for _, entry := range entries {
		value := entry.value()
		if value < 0 {
			value = 0
		}
		result = append(result, struct {
			Key   string
			Value int64
		}{entry.key, value})
	}
	return result
}

// Status returns the last refresh time for diagnostics and tests.
func Status() time.Time {
	registry.RLock()
	defer registry.RUnlock()
	return registry.checkUpdated
}
