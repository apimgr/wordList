package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"
)

const rateLimitSnapshotInterval = 30 * time.Second

// AttachRateLimitCounterCache uses an external cache for counters and starts
// persisting its local snapshot to the database for outage recovery.
func (s *Store) AttachRateLimitCounterCache(cache RateLimitCounterCache) error {
	if s == nil || s.readDB == nil || s.writeDB == nil {
		return errors.New("rate-limit counter database is unavailable")
	}
	if cache == nil {
		return errors.New("rate-limit counter cache is nil")
	}
	if ownerTokenCache, ok := cache.(OwnerTokenLookupCache); ok {
		if err := s.AttachOwnerTokenLookupCache(ownerTokenCache); err != nil {
			return err
		}
	}
	s.rateLimitMu.Lock()
	if s.rateLimitCache != nil {
		s.rateLimitMu.Unlock()
		return errors.New("rate-limit counter cache is already attached")
	}
	s.rateLimitCache = cache
	s.rateLimitCounters = make(map[string]RateLimitCounter)
	s.rateLimitFlushStop = make(chan struct{})
	s.rateLimitFlushDone = make(chan struct{})
	stop, done := s.rateLimitFlushStop, s.rateLimitFlushDone
	s.rateLimitMu.Unlock()

	go s.runRateLimitSnapshotFlush(stop, done)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	err := cache.Ping(ctx)
	cancel()
	if err != nil {
		if fallbackErr := s.activateRateLimitFallback(time.Now().UTC().Unix()); fallbackErr != nil {
			cleanupErr := s.stopRateLimitSnapshotFlush()
			return errors.Join(fmt.Errorf("external cache is unavailable and rate-limit fallback could not be loaded: %w", fallbackErr), cleanupErr)
		}
	}
	return nil
}

// RateLimitCacheConfigured reports whether an external counter cache is attached.
func (s *Store) RateLimitCacheConfigured() bool {
	if s == nil {
		return false
	}
	s.rateLimitMu.Lock()
	defer s.rateLimitMu.Unlock()
	return s.rateLimitCache != nil
}

// RateLimitCacheFallback reports whether the process is using memory counters.
func (s *Store) RateLimitCacheFallback() bool {
	if s == nil {
		return false
	}
	s.rateLimitMu.Lock()
	defer s.rateLimitMu.Unlock()
	return s.rateLimitCache != nil && s.rateLimitFallback
}

// ProbeRateLimitCache checks the external cache and transitions to the
// persistent memory fallback when the cache is unavailable.
func (s *Store) ProbeRateLimitCache(ctx context.Context) error {
	if s == nil {
		return errors.New("rate-limit counter store is unavailable")
	}
	s.rateLimitBackendMu.RLock()
	s.rateLimitMu.Lock()
	cache, fallback := s.rateLimitCache, s.rateLimitFallback
	s.rateLimitMu.Unlock()
	if cache == nil || fallback {
		s.rateLimitBackendMu.RUnlock()
		return nil
	}
	if err := cache.Ping(ctx); err != nil {
		s.rateLimitBackendMu.RUnlock()
		return s.activateRateLimitFallback(time.Now().UTC().Unix())
	}
	s.rateLimitBackendMu.RUnlock()
	return nil
}

func (s *Store) rateLimitBackend() (RateLimitCounterCache, bool) {
	s.rateLimitMu.Lock()
	defer s.rateLimitMu.Unlock()
	return s.rateLimitCache, s.rateLimitFallback
}

func (s *Store) rememberRateLimitCounter(ctx context.Context, key string, counter RateLimitCounter, now int64) error {
	if rateLimitCounterExpired(counter, now) {
		return nil
	}
	s.rateLimitMu.Lock()
	if s.rateLimitCache == nil || s.rateLimitFallback {
		s.rateLimitMu.Unlock()
		return nil
	}
	if s.rateLimitCounters == nil {
		s.rateLimitCounters = make(map[string]RateLimitCounter)
	}
	if err := ensureRateLimitCounterCapacity(s.rateLimitCounters, key, now, maxRateLimitCounters); err != nil {
		s.rateLimitMu.Unlock()
		return s.persistRateLimitCounter(ctx, key, counter)
	}
	s.rateLimitCounters[key] = counter
	s.rateLimitMu.Unlock()
	return nil
}

func (s *Store) activateRateLimitFallback(now int64) error {
	s.rateLimitBackendMu.Lock()
	defer s.rateLimitBackendMu.Unlock()
	s.rateLimitMu.Lock()
	defer s.rateLimitMu.Unlock()
	if s.rateLimitCache == nil || s.rateLimitFallback {
		return nil
	}
	counters, err := s.loadRateLimitSnapshot(context.Background(), now)
	if err != nil {
		return err
	}
	for key, counter := range s.rateLimitCounters {
		counters[key] = counter
	}
	if len(counters) > maxRateLimitCounters {
		return ErrRateLimitCounterCapacity
	}
	s.rateLimitCounters = counters
	s.rateLimitFallback = true
	if !s.rateLimitWarned {
		log.Printf("WARN: external rate-limit cache unavailable; using persistent in-process counters")
		s.rateLimitWarned = true
	}
	return nil
}

func (s *Store) incrementMemoryRateLimit(ctx context.Context, key string, now, window int64) (int64, int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	s.rateLimitMu.Lock()
	defer s.rateLimitMu.Unlock()
	if !s.rateLimitFallback {
		return 0, 0, errors.New("rate-limit memory fallback is not active")
	}
	if s.rateLimitCounters == nil {
		s.rateLimitCounters = make(map[string]RateLimitCounter)
	}
	if err := ensureRateLimitCounterCapacity(s.rateLimitCounters, key, now, maxRateLimitCounters); err != nil {
		return 0, 0, err
	}
	counter := s.rateLimitCounters[key]
	counter = advanceRateLimitCounter(counter, now, window, true)
	s.rateLimitCounters[key] = counter
	count, start := weightedRateLimitCounter(counter, now, window)
	return count, start, nil
}

func (s *Store) runRateLimitSnapshotFlush(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(rateLimitSnapshotInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := s.FlushRateLimitSnapshot(ctx)
			cancel()
			if err != nil {
				log.Printf("WARN: rate-limit counter snapshot flush failed: %v", err)
			}
		}
	}
}

// FlushRateLimitSnapshot persists the most recent external or fallback values.
func (s *Store) FlushRateLimitSnapshot(ctx context.Context) error {
	if s == nil || s.writeDB == nil {
		return errors.New("rate-limit counter database is unavailable")
	}
	s.rateLimitMu.Lock()
	counters := make(map[string]RateLimitCounter, len(s.rateLimitCounters))
	for key, counter := range s.rateLimitCounters {
		counters[key] = counter
	}
	s.rateLimitMu.Unlock()
	if len(counters) == 0 {
		return nil
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		for key, counter := range counters {
			if _, err := tx.ExecContext(ctx, `INSERT INTO rate_limits(key,count,prev_count,window_start,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET count=excluded.count,prev_count=excluded.prev_count,window_start=excluded.window_start,updated_at=excluded.updated_at`, key, counter.Count, counter.Previous, counter.WindowStart, counter.UpdatedAt); err != nil {
				return fmt.Errorf("flush rate-limit counter snapshot: %w", err)
			}
		}
		return nil
	})
}

func (s *Store) loadRateLimitSnapshot(ctx context.Context, now int64) (counters map[string]RateLimitCounter, returnErr error) {
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT key,count,prev_count,window_start,updated_at FROM rate_limits`)
	if err != nil {
		return nil, fmt.Errorf("read rate-limit counter snapshot: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close rate-limit counter snapshot: %w", err))
		}
	}()
	counters = make(map[string]RateLimitCounter)
	for rows.Next() {
		var key string
		var counter RateLimitCounter
		if err := rows.Scan(&key, &counter.Count, &counter.Previous, &counter.WindowStart, &counter.UpdatedAt); err != nil {
			return nil, fmt.Errorf("read rate-limit counter snapshot: %w", err)
		}
		if rateLimitCounterExpired(counter, now) {
			continue
		}
		if len(counters) >= maxRateLimitCounters {
			return nil, ErrRateLimitCounterCapacity
		}
		counters[key] = counter
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read rate-limit counter snapshot: %w", err)
	}
	return counters, nil
}

func (s *Store) persistRateLimitCounter(ctx context.Context, key string, counter RateLimitCounter) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO rate_limits(key,count,prev_count,window_start,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET count=excluded.count,prev_count=excluded.prev_count,window_start=excluded.window_start,updated_at=excluded.updated_at`, key, counter.Count, counter.Previous, counter.WindowStart, counter.UpdatedAt)
		return err
	})
}

func ensureRateLimitCounterCapacity(counters map[string]RateLimitCounter, key string, now int64, limit int) error {
	pruneRateLimitCounters(counters, now)
	if _, exists := counters[key]; exists || len(counters) < limit {
		return nil
	}
	return ErrRateLimitCounterCapacity
}

func pruneRateLimitCounters(counters map[string]RateLimitCounter, now int64) {
	for key, counter := range counters {
		if rateLimitCounterExpired(counter, now) {
			delete(counters, key)
		}
	}
}

func rateLimitCounterExpired(counter RateLimitCounter, now int64) bool {
	retention := int64(rateLimitCounterRetention / time.Second)
	return now >= counter.UpdatedAt && now-counter.UpdatedAt >= retention
}

func (s *Store) stopRateLimitSnapshotFlush() error {
	s.rateLimitBackendMu.Lock()
	defer s.rateLimitBackendMu.Unlock()
	s.rateLimitMu.Lock()
	stop, done := s.rateLimitFlushStop, s.rateLimitFlushDone
	s.rateLimitFlushStop, s.rateLimitFlushDone = nil, nil
	cache := s.rateLimitCache
	s.rateLimitCache = nil
	s.rateLimitMu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
	if s.remote && s.DatabaseDegraded() {
		if cache != nil {
			return cache.Close()
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	flushErr := s.FlushRateLimitSnapshot(ctx)
	cancel()
	var closeErr error
	if cache != nil {
		closeErr = cache.Close()
	}
	return errors.Join(flushErr, closeErr)
}
