package health

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type statsStore interface {
	LoadHealthStats(context.Context, time.Time) (int64, map[int64]int64, error)
	SaveHealthStats(context.Context, int64, map[int64]int64, time.Time) error
}

// StatsCollector tracks public-safe aggregate request counts and persists them in batches.
type StatsCollector struct {
	store   statsStore
	mu      sync.Mutex
	total   int64
	buckets map[int64]int64
	active  atomic.Int64
}

// NewStatsCollector loads persisted counters without exposing persistence details to handlers.
func NewStatsCollector(ctx context.Context, store statsStore) (*StatsCollector, error) {
	collector := &StatsCollector{store: store, buckets: make(map[int64]int64)}
	if store != nil {
		total, buckets, err := store.LoadHealthStats(ctx, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		collector.total = total
		collector.buckets = buckets
	}
	return collector, nil
}

// Middleware counts every completed non-health, non-metrics request and tracks all in-flight requests.
func (collector *StatsCollector) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		collector.active.Add(1)
		tracked := !excludedRequest(request.URL.Path)
		defer func() {
			if tracked {
				collector.mu.Lock()
				collector.total++
				hour := time.Now().UTC().Truncate(time.Hour).Unix()
				collector.buckets[hour]++
				collector.mu.Unlock()
			}
			collector.active.Add(-1)
		}()
		next.ServeHTTP(writer, request)
	})
}

func excludedRequest(path string) bool {
	if path == "/healthz" || path == "/api/healthz" || strings.HasSuffix(path, "/server/healthz") || strings.HasSuffix(path, "/server/healthz.txt") || strings.Contains(path, "/metrics") {
		return true
	}
	return false
}

// Snapshot returns the counters in the active request's observation window.
func (collector *StatsCollector) Snapshot(now time.Time) (int64, int64, int) {
	collector.mu.Lock()
	defer collector.mu.Unlock()
	start := now.UTC().Truncate(time.Hour).Add(-23 * time.Hour).Unix()
	var recent int64
	for hour, count := range collector.buckets {
		if hour < start {
			delete(collector.buckets, hour)
			continue
		}
		recent += count
	}
	active := int(collector.active.Load())
	if active < 0 {
		active = 0
	}
	return collector.total, recent, active
}

// Flush persists a single consistent snapshot outside the request path.
func (collector *StatsCollector) Flush(ctx context.Context, now time.Time) error {
	if collector.store == nil {
		return nil
	}
	collector.mu.Lock()
	total := collector.total
	buckets := make(map[int64]int64, len(collector.buckets))
	for hour, count := range collector.buckets {
		buckets[hour] = count
	}
	collector.mu.Unlock()
	return collector.store.SaveHealthStats(ctx, total, buckets, now.UTC())
}

// RecordRequest records a completed request when middleware integration is unavailable.
func (collector *StatsCollector) RecordRequest(now time.Time) {
	collector.mu.Lock()
	defer collector.mu.Unlock()
	collector.total++
	collector.buckets[now.UTC().Truncate(time.Hour).Unix()]++
}
