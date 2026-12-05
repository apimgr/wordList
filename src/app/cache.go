package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/redis/go-redis/v9"
)

type redisRateLimitCache struct {
	client *redis.Client
	prefix string
	ttl    time.Duration
}

type metadataCacheStore interface {
	GetMetadata(context.Context, string, any) (bool, error)
	SetMetadata(context.Context, string, any, time.Duration) error
}

type memoryMetadataCache struct {
	mu      sync.Mutex
	entries map[string]memoryMetadataEntry
}

type memoryMetadataEntry struct {
	value     []byte
	expiresAt time.Time
}

func newMemoryMetadataCache() *memoryMetadataCache {
	return &memoryMetadataCache{entries: make(map[string]memoryMetadataEntry)}
}

func (cache *memoryMetadataCache) SetMetadata(ctx context.Context, key string, value any, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	cache.mu.Lock()
	cache.entries[key] = memoryMetadataEntry{value: encoded, expiresAt: time.Now().Add(ttl)}
	cache.mu.Unlock()
	return nil
}

func (cache *memoryMetadataCache) GetMetadata(ctx context.Context, key string, value any) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	cache.mu.Lock()
	entry, found := cache.entries[key]
	if found && !time.Now().Before(entry.expiresAt) {
		delete(cache.entries, key)
		found = false
	}
	cache.mu.Unlock()
	if !found {
		return false, nil
	}
	if err := json.Unmarshal(entry.value, value); err != nil {
		return false, err
	}
	return true, nil
}

func (cache *redisRateLimitCache) SetMetadata(ctx context.Context, key string, value any, ttl time.Duration) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return cache.client.Set(ctx, cache.prefix+key, encoded, ttl).Err()
}

func (cache *redisRateLimitCache) GetMetadata(ctx context.Context, key string, value any) (bool, error) {
	encoded, err := cache.client.Get(ctx, cache.prefix+key).Bytes()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(encoded, value); err != nil {
		return false, err
	}
	return true, nil
}

var incrementRateLimitScript = redis.NewScript(`
local values = redis.call('HMGET', KEYS[1], 'count', 'previous', 'window_start')
local count = tonumber(values[1]) or 0
local previous = tonumber(values[2]) or 0
local start = tonumber(values[3])
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
if not start then
  count = 0
  previous = 0
  start = now
end
local elapsed = now - start
if elapsed < 0 then
  count = 0
  previous = 0
  start = now
  elapsed = 0
elseif elapsed >= window then
  if elapsed >= 2 * window then
    previous = 0
  else
    previous = count
  end
  count = 0
  start = start + math.floor(elapsed / window) * window
  elapsed = now - start
end
count = count + 1
redis.call('HSET', KEYS[1], 'count', count, 'previous', previous, 'window_start', start, 'updated_at', now)
local ttl = math.max(tonumber(ARGV[3]), 2 * window)
redis.call('EXPIRE', KEYS[1], ttl)
return {count, previous, start, now}
`)

func openRateLimitCache(cfg config.CacheConfig, configDir string) (database.RateLimitCounterCache, error) {
	if cfg.Type != "redis" && cfg.Type != "valkey" {
		return nil, nil
	}
	options := &redis.Options{
		Addr:         fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Username:     cfg.Username,
		Password:     cfg.Password,
		DB:           cfg.DB,
		PoolSize:     cfg.PoolSize,
		MinIdleConns: cfg.MinIdle,
		DialTimeout:  cfg.TimeoutDuration,
		ReadTimeout:  cfg.TimeoutDuration,
		WriteTimeout: cfg.TimeoutDuration,
	}
	unixHost := false
	if cfg.URL == "" && strings.HasPrefix(strings.ToLower(cfg.Host), "unix://") {
		parsed, err := url.Parse(cfg.Host)
		if err != nil || parsed.Scheme != "unix" || parsed.Host != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !filepath.IsAbs(parsed.Path) || filepath.Clean(parsed.Path) != parsed.Path {
			return nil, errors.New("invalid server.cache.host Unix socket")
		}
		options.Network = "unix"
		options.Addr = parsed.Path
		unixHost = true
	}
	if cfg.URL != "" {
		cacheURL := strings.TrimSpace(cfg.URL)
		if strings.HasPrefix(cacheURL, "unix://") {
			parsed, err := url.Parse(cacheURL)
			if err != nil {
				return nil, errors.New("invalid server.cache.url")
			}
			query, queryErr := url.ParseQuery(parsed.RawQuery)
			if queryErr != nil || parsed.Scheme != "unix" || parsed.Host != "" || !filepath.IsAbs(parsed.Path) || parsed.Fragment != "" || len(query) > 1 || (len(query) == 1 && (len(query["db"]) != 1)) {
				return nil, errors.New("invalid server.cache.url")
			}
			options.Network = "unix"
			options.Addr = parsed.Path
			options.DB = 0
			options.Username = ""
			options.Password = ""
			if values, exists := query["db"]; exists {
				if len(values) != 1 {
					return nil, errors.New("invalid server.cache.url")
				}
				database, parseErr := strconv.Atoi(values[0])
				if parseErr != nil || database < 0 {
					return nil, errors.New("invalid server.cache.url")
				}
				options.DB = database
			}
			if parsed.User != nil {
				options.Username = parsed.User.Username()
				options.Password, _ = parsed.User.Password()
			}
		} else {
			cacheURL = strings.Replace(cacheURL, "valkey://", "redis://", 1)
			cacheURL = strings.Replace(cacheURL, "valkeys://", "rediss://", 1)
			parsed, err := redis.ParseURL(cacheURL)
			if err != nil {
				return nil, errors.New("invalid server.cache.url")
			}
			options = parsed
			options.PoolSize = cfg.PoolSize
			options.MinIdleConns = cfg.MinIdle
			options.DialTimeout = cfg.TimeoutDuration
			options.ReadTimeout = cfg.TimeoutDuration
			options.WriteTimeout = cfg.TimeoutDuration
		}
	}
	if !unixHost && !strings.HasPrefix(cfg.URL, "unix://") && (cfg.TLS || strings.HasPrefix(cfg.URL, "rediss://") || strings.HasPrefix(cfg.URL, "valkeys://")) {
		tlsConfig, err := rateLimitCacheTLSConfig(cfg, configDir)
		if err != nil {
			return nil, err
		}
		options.TLSConfig = tlsConfig
	}
	return &redisRateLimitCache{client: redis.NewClient(options), prefix: cfg.Prefix, ttl: cfg.TTLDuration}, nil
}

func rateLimitCacheTLSConfig(cfg config.CacheConfig, configDir string) (*tls.Config, error) {
	result := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.TLSSkipVerify}
	sslDir := filepath.Join(configDir, "ssl")
	if cfg.TLSCA != "" {
		ca, err := os.ReadFile(filepath.Join(sslDir, cfg.TLSCA))
		if err != nil {
			return nil, fmt.Errorf("read server.cache.tls_ca: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("server.cache.tls_ca contains no certificates")
		}
		result.RootCAs = pool
	}
	if cfg.TLSCert != "" {
		certificate, err := tls.LoadX509KeyPair(filepath.Join(sslDir, cfg.TLSCert), filepath.Join(sslDir, cfg.TLSKey))
		if err != nil {
			return nil, fmt.Errorf("load server.cache client certificate: %w", err)
		}
		result.Certificates = []tls.Certificate{certificate}
	}
	return result, nil
}

func (cache *redisRateLimitCache) key(key string) string { return cache.prefix + "rate-limit:" + key }

func (cache *redisRateLimitCache) ownerTokenKey(hash string) string {
	return cache.prefix + "owner-token:" + hash
}

func (cache *redisRateLimitCache) ownerTokenIndexKey(ownerID string) string {
	return cache.prefix + "owner-tokens:" + ownerID
}

func (cache *redisRateLimitCache) GetOwnerToken(ctx context.Context, hash string) (database.OwnerTokenLookupEntry, bool, error) {
	encoded, err := cache.client.Get(ctx, cache.ownerTokenKey(hash)).Bytes()
	if errors.Is(err, redis.Nil) {
		return database.OwnerTokenLookupEntry{}, false, nil
	}
	if err != nil {
		return database.OwnerTokenLookupEntry{}, false, err
	}
	var entry database.OwnerTokenLookupEntry
	if err := json.Unmarshal(encoded, &entry); err != nil {
		return database.OwnerTokenLookupEntry{}, false, errors.New("invalid cached owner-token record")
	}
	return entry, true, nil
}

func (cache *redisRateLimitCache) SetOwnerToken(ctx context.Context, entry database.OwnerTokenLookupEntry, ttl time.Duration) error {
	if entry.Hash == "" || entry.Record.OwnerID == "" || ttl <= 0 {
		return errors.New("invalid owner-token cache entry")
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	key := cache.ownerTokenKey(entry.Hash)
	index := cache.ownerTokenIndexKey(entry.Record.OwnerID)
	_, err = cache.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Set(ctx, key, encoded, ttl)
		pipe.SAdd(ctx, index, key)
		pipe.Expire(ctx, index, ttl)
		return nil
	})
	return err
}

func (cache *redisRateLimitCache) InvalidateOwnerTokens(ctx context.Context, ownerID string) error {
	index := cache.ownerTokenIndexKey(ownerID)
	keys, err := cache.client.SMembers(ctx, index).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return err
	}
	keys = append(keys, index)
	return cache.client.Del(ctx, keys...).Err()
}

func (cache *redisRateLimitCache) Increment(ctx context.Context, key string, now, window int64) (database.RateLimitCounter, error) {
	ttl := int64(cache.ttl / time.Second)
	if ttl < 1 {
		ttl = 1
	}
	values, err := incrementRateLimitScript.Run(ctx, cache.client, []string{cache.key(key)}, now, window, ttl).Int64Slice()
	if err != nil {
		return database.RateLimitCounter{}, err
	}
	if len(values) != 4 {
		return database.RateLimitCounter{}, errors.New("invalid cache counter response")
	}
	return database.RateLimitCounter{Count: values[0], Previous: values[1], WindowStart: values[2], UpdatedAt: values[3]}, nil
}

func (cache *redisRateLimitCache) Read(ctx context.Context, key string) (database.RateLimitCounter, bool, error) {
	values, err := cache.client.HMGet(ctx, cache.key(key), "count", "previous", "window_start", "updated_at").Result()
	if err != nil {
		return database.RateLimitCounter{}, false, err
	}
	if len(values) != 4 || values[0] == nil {
		return database.RateLimitCounter{}, false, nil
	}
	parsed := [4]int64{}
	for i, value := range values {
		switch current := value.(type) {
		case string:
			parsed[i], err = strconv.ParseInt(current, 10, 64)
		case int64:
			parsed[i] = current
		default:
			err = errors.New("invalid cache counter value")
		}
		if err != nil {
			return database.RateLimitCounter{}, false, err
		}
	}
	return database.RateLimitCounter{Count: parsed[0], Previous: parsed[1], WindowStart: parsed[2], UpdatedAt: parsed[3]}, true, nil
}

func (cache *redisRateLimitCache) Ping(ctx context.Context) error {
	return cache.client.Ping(ctx).Err()
}

func (cache *redisRateLimitCache) Close() error { return cache.client.Close() }

type unavailableRateLimitCache struct{ err error }

func (cache unavailableRateLimitCache) Increment(context.Context, string, int64, int64) (database.RateLimitCounter, error) {
	return database.RateLimitCounter{}, cache.err
}

func (cache unavailableRateLimitCache) Read(context.Context, string) (database.RateLimitCounter, bool, error) {
	return database.RateLimitCounter{}, false, cache.err
}

func (cache unavailableRateLimitCache) Ping(context.Context) error { return cache.err }

func (cache unavailableRateLimitCache) Close() error { return nil }
