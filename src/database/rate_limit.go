package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	rateLimitCounterRetention = 48 * time.Hour
	maxRateLimitCounters      = 100_000
)

var ErrRateLimitCounterCapacity = errors.New("rate-limit counter capacity reached with active counters")

// RateLimitCounter holds the two fixed windows used by the weighted limiter.
type RateLimitCounter struct {
	Count       int64
	Previous    int64
	WindowStart int64
	UpdatedAt   int64
}

// RateLimitCounterCache atomically stores counters in an external cache.
type RateLimitCounterCache interface {
	Increment(context.Context, string, int64, int64) (RateLimitCounter, error)
	Read(context.Context, string) (RateLimitCounter, bool, error)
	Ping(context.Context) error
	Close() error
}

// IncrementRateLimit stores one sliding-window request and returns its weighted count and window start.
func (s *Store) IncrementRateLimit(ctx context.Context, key string, now, window int64) (int64, int64, error) {
	if s == nil || s.writeDB == nil || key == "" || now < 0 || window <= 0 {
		return 0, 0, errors.New("invalid rate-limit counter input")
	}
	if s.remote && s.DatabaseDegraded() {
		return s.incrementDegradedRateLimit(ctx, key, now, window)
	}
	cache, fallback := s.rateLimitBackend()
	if cache != nil && !fallback {
		s.rateLimitBackendMu.RLock()
		cache, fallback = s.rateLimitBackend()
		if fallback {
			s.rateLimitBackendMu.RUnlock()
			return s.incrementMemoryRateLimit(ctx, key, now, window)
		}
		counter, err := cache.Increment(ctx, key, now, window)
		if err == nil {
			count, start := weightedRateLimitCounter(counter, now, window)
			if err := s.rememberRateLimitCounter(ctx, key, counter, now); err != nil {
				s.rateLimitBackendMu.RUnlock()
				return 0, 0, fmt.Errorf("persist rate-limit counter snapshot: %w", err)
			}
			s.rateLimitBackendMu.RUnlock()
			return count, start, nil
		}
		s.rateLimitBackendMu.RUnlock()
		if err := s.activateRateLimitFallback(now); err != nil {
			return 0, 0, fmt.Errorf("external rate-limit cache failed and SQLite fallback could not be loaded: %w", err)
		}
	}
	if cache != nil {
		return s.incrementMemoryRateLimit(ctx, key, now, window)
	}
	return s.incrementDatabaseRateLimit(ctx, key, now, window)
}

// RateLimitCount returns the current weighted count and window start without incrementing it.
func (s *Store) RateLimitCount(ctx context.Context, key string, now, window int64) (int64, int64, error) {
	if s == nil || s.readDB == nil || key == "" || now < 0 || window <= 0 {
		return 0, 0, errors.New("invalid rate-limit counter input")
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	if s.remote && s.DatabaseDegraded() {
		return s.degradedRateLimitCount(key, now, window)
	}
	cache, fallback := s.rateLimitBackend()
	if cache != nil && !fallback {
		s.rateLimitBackendMu.RLock()
		cache, fallback = s.rateLimitBackend()
		if fallback {
			s.rateLimitBackendMu.RUnlock()
		} else {
			counter, found, err := cache.Read(ctx, key)
			if err == nil {
				if !found {
					s.rateLimitBackendMu.RUnlock()
					return 0, now, nil
				}
				if err := s.rememberRateLimitCounter(ctx, key, counter, now); err != nil {
					s.rateLimitBackendMu.RUnlock()
					return 0, 0, fmt.Errorf("persist rate-limit counter snapshot: %w", err)
				}
				s.rateLimitBackendMu.RUnlock()
				count, start := weightedRateLimitCounter(counter, now, window)
				return count, start, nil
			}
			s.rateLimitBackendMu.RUnlock()
			if err := s.activateRateLimitFallback(now); err != nil {
				return 0, 0, fmt.Errorf("external rate-limit cache failed and SQLite fallback could not be loaded: %w", err)
			}
		}
	}
	if cache != nil {
		s.rateLimitMu.Lock()
		counter, found := s.rateLimitCounters[key]
		s.rateLimitMu.Unlock()
		if !found {
			return 0, now, nil
		}
		count, start := weightedRateLimitCounter(counter, now, window)
		return count, start, nil
	}
	return s.databaseRateLimitCount(ctx, key, now, window)
}

func (s *Store) incrementDatabaseRateLimit(ctx context.Context, key string, now, window int64) (int64, int64, error) {
	var counter RateLimitCounter
	err := s.Write(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT count,prev_count,window_start,updated_at FROM rate_limits WHERE key=?`, key).
			Scan(&counter.Count, &counter.Previous, &counter.WindowStart, &counter.UpdatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			counter = RateLimitCounter{Count: 1, WindowStart: now, UpdatedAt: now}
			_, err = tx.ExecContext(ctx, `INSERT INTO rate_limits(key,count,prev_count,window_start,updated_at) VALUES(?,?,?,?,?)`, key, counter.Count, counter.Previous, counter.WindowStart, counter.UpdatedAt)
			return err
		}
		if err != nil {
			return fmt.Errorf("read rate-limit counter: %w", err)
		}
		counter = advanceRateLimitCounter(counter, now, window, true)
		_, err = tx.ExecContext(ctx, `UPDATE rate_limits SET count=?,prev_count=?,window_start=?,updated_at=? WHERE key=?`, counter.Count, counter.Previous, counter.WindowStart, counter.UpdatedAt, key)
		return err
	})
	if err != nil {
		if s.remote && s.DatabaseDegraded() {
			return s.incrementDegradedRateLimit(ctx, key, now, window)
		}
		return 0, 0, fmt.Errorf("increment rate-limit counter: %w", err)
	}
	if s.remote {
		s.rememberDegradedRateLimitCounter(key, counter, now)
	}
	count, start := weightedRateLimitCounter(counter, now, window)
	return count, start, nil
}

func (s *Store) databaseRateLimitCount(ctx context.Context, key string, now, window int64) (int64, int64, error) {
	var counter RateLimitCounter
	err := s.ReadDB().QueryRowContext(ctx, `SELECT count,prev_count,window_start,updated_at FROM rate_limits WHERE key=?`, key).
		Scan(&counter.Count, &counter.Previous, &counter.WindowStart, &counter.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, now, nil
	}
	if err != nil {
		if s.remote && isDatabaseConnectionFailure(err) && s.cache != nil {
			if ready, snapshotErr := s.cache.HasSnapshot(ctx); snapshotErr == nil && ready {
				s.cache.SetDegradedError(err)
				return s.degradedRateLimitCount(key, now, window)
			}
		}
		return 0, 0, fmt.Errorf("read rate-limit counter: %w", err)
	}
	if s.remote {
		s.rememberDegradedRateLimitCounter(key, counter, now)
	}
	count, start := weightedRateLimitCounter(counter, now, window)
	return count, start, nil
}

func (s *Store) degradedRateLimitCount(key string, now, window int64) (int64, int64, error) {
	s.rateLimitMu.Lock()
	counter, found := s.rateLimitCounters[key]
	s.rateLimitMu.Unlock()
	if !found {
		return 0, now, nil
	}
	count, start := weightedRateLimitCounter(counter, now, window)
	return count, start, nil
}

func (s *Store) incrementDegradedRateLimit(ctx context.Context, key string, now, window int64) (int64, int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	s.rateLimitMu.Lock()
	defer s.rateLimitMu.Unlock()
	if s.rateLimitCounters == nil {
		s.rateLimitCounters = make(map[string]RateLimitCounter)
	}
	if err := ensureRateLimitCounterCapacity(s.rateLimitCounters, key, now, maxRateLimitCounters); err != nil {
		return 0, 0, err
	}
	counter := advanceRateLimitCounter(s.rateLimitCounters[key], now, window, true)
	s.rateLimitCounters[key] = counter
	count, start := weightedRateLimitCounter(counter, now, window)
	return count, start, nil
}

func (s *Store) rememberDegradedRateLimitCounter(key string, counter RateLimitCounter, now int64) {
	if rateLimitCounterExpired(counter, now) {
		return
	}
	s.rateLimitMu.Lock()
	defer s.rateLimitMu.Unlock()
	if s.rateLimitCounters == nil {
		s.rateLimitCounters = make(map[string]RateLimitCounter)
	}
	if ensureRateLimitCounterCapacity(s.rateLimitCounters, key, now, maxRateLimitCounters) == nil {
		s.rateLimitCounters[key] = counter
	}
}

func advanceRateLimitCounter(counter RateLimitCounter, now, window int64, increment bool) RateLimitCounter {
	if counter.WindowStart == 0 {
		counter.WindowStart = now
	}
	elapsed := now - counter.WindowStart
	if elapsed < 0 {
		counter = RateLimitCounter{WindowStart: now}
	} else if elapsed >= window {
		if elapsed >= 2*window {
			counter.Previous = 0
		} else {
			counter.Previous = counter.Count
		}
		counter.Count = 0
		counter.WindowStart += elapsed / window * window
	}
	if increment {
		counter.Count++
		counter.UpdatedAt = now
	}
	return counter
}

func weightedRateLimitCounter(counter RateLimitCounter, now, window int64) (int64, int64) {
	counter = advanceRateLimitCounter(counter, now, window, false)
	elapsed := now - counter.WindowStart
	return counter.Previous*(window-elapsed)/window + counter.Count, counter.WindowStart
}
