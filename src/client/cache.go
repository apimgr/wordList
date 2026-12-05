package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type clientCacheEntry struct {
	SavedAt time.Time `json:"saved_at"`
	Body    []byte    `json:"body"`
}

func parseClientSize(value string) int64 {
	value = strings.TrimSpace(strings.ToUpper(value))
	multiplier := int64(1)
	for _, unit := range []struct {
		suffix string
		factor int64
	}{{"KIB", 1 << 10}, {"MIB", 1 << 20}, {"GIB", 1 << 30}, {"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}, {"B", 1}} {
		if strings.HasSuffix(value, unit.suffix) {
			multiplier = unit.factor
			value = strings.TrimSpace(strings.TrimSuffix(value, unit.suffix))
			break
		}
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number <= 0 || number > (1<<62)/multiplier {
		return 100 << 20
	}
	return number * multiplier
}

func cacheableClientPath(path string) bool {
	if strings.Contains(path, "passphrase") || strings.Contains(path, "random") {
		return false
	}
	for _, prefix := range []string{"/api/v1/words", "/api/v1/count", "/api/v1/search/", "/api/v1/dice/", "/api/v1/letters/", "/api/v1/lengths/", "/api/v2/words", "/api/v2/count", "/api/v2/search/", "/api/v2/dice/", "/api/v2/letters/", "/api/v2/lengths/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func clientCacheKey(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func clientResponseCacheKey(baseURL, path, language string) string {
	value := strings.Join([]string{strings.TrimRight(baseURL, "/"), path, strings.ToLower(language)}, "\x00")
	return clientCacheKey(value)
}

func clientCachePath(key string) string { return filepath.Join(clientCacheDir(), key+".json") }

func readClientCache(key string, ttl time.Duration) ([]byte, bool) {
	path := clientCachePath(key)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || time.Since(info.ModTime()) > ttl {
		return nil, false
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, false
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var entry clientCacheEntry
	if json.Unmarshal(encoded, &entry) != nil || time.Since(entry.SavedAt) > ttl {
		_ = os.Remove(path)
		return nil, false
	}
	return entry.Body, true
}

func writeClientCache(key string, body []byte, maxSize int64) {
	if int64(len(body)) > maxSize || os.MkdirAll(clientCacheDir(), 0700) != nil {
		return
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(clientCacheDir(), 0700)
	}
	entries, _ := filepath.Glob(filepath.Join(clientCacheDir(), "*.json"))
	var total int64
	for _, path := range entries {
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	if total+int64(len(body)) > maxSize {
		for _, path := range entries {
			_ = os.Remove(path)
		}
	}
	encoded, err := json.Marshal(clientCacheEntry{SavedAt: time.Now().UTC(), Body: body})
	if err != nil {
		return
	}
	file, err := os.OpenFile(clientCachePath(key), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	if runtime.GOOS != "windows" {
		_ = file.Chmod(0600)
	}
	_, _ = file.Write(encoded)
	_ = file.Close()
}
