package app

import (
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestOpenRateLimitCacheSupportsUnixSocketURL(t *testing.T) {
	settings := config.CacheConfig{
		Type:            "valkey",
		URL:             "unix://:socket-secret@/run/valkey/valkey.sock?db=3",
		PoolSize:        10,
		MinIdle:         2,
		Timeout:         "5s",
		TimeoutDuration: 5 * time.Second,
		Prefix:          "test:",
		TTL:             "1h",
		TTLDuration:     time.Hour,
	}
	cache, err := openRateLimitCache(settings, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	backend, ok := cache.(*redisRateLimitCache)
	if !ok {
		t.Fatalf("cache implementation = %T", cache)
	}
	t.Cleanup(func() { _ = backend.Close() })
	options := backend.client.Options()
	if options.Network != "unix" || options.Addr != "/run/valkey/valkey.sock" || options.DB != 3 || options.Password != "socket-secret" || options.TLSConfig != nil {
		t.Fatalf("Unix socket cache options = %#v", options)
	}
}

func TestOpenRateLimitCacheUnixSocketHostKeepsCredentialsAndDatabase(t *testing.T) {
	settings := config.CacheConfig{
		Type: "valkey", Host: "unix:///run/valkey/valkey.sock", Port: 6380,
		Username: "cache-user", Password: "socket-secret", DB: 4,
		PoolSize: 10, MinIdle: 2, Timeout: "5s", TimeoutDuration: 5 * time.Second,
		Prefix: "test:", TTL: "1h", TTLDuration: time.Hour,
	}
	cache, err := openRateLimitCache(settings, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	backend, ok := cache.(*redisRateLimitCache)
	if !ok {
		t.Fatalf("cache implementation = %T", cache)
	}
	t.Cleanup(func() { _ = backend.Close() })
	options := backend.client.Options()
	if options.Network != "unix" || options.Addr != "/run/valkey/valkey.sock" || options.DB != 4 || options.Username != "cache-user" || options.Password != "socket-secret" || options.TLSConfig != nil {
		t.Fatalf("Unix socket host cache options = %#v", options)
	}
}
