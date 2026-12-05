package server

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
)

const authFailureKeyPrefix = "auth-failure:"
const failedAuthenticationResponseFloor = 100 * time.Millisecond

type authFailureBudgetError struct {
	retryAfter int64
	limit      int
}

func (e authFailureBudgetError) Error() string { return "authentication failure budget exceeded" }

func authFailureMiddleware(cfg *config.ServerConfig, store *database.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg == nil || store == nil || IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			limit := cfg.Server.RateLimit.AuthFailures.Requests
			window := int64(cfg.Server.RateLimit.AuthFailures.Window)
			operatorToken := ""
			if cfg.Secrets.OperatorTokenValid() {
				operatorToken = cfg.Secrets.Server.Token
			}
			if limit <= 0 || window <= 0 {
				next.ServeHTTP(w, r)
				return
			}
			key, err := authFailureCounterKey(r.Context(), store, authFailureIP(cfg, r))
			if err != nil {
				writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.authentication_rate_limiter_unavailable", nil)
				return
			}
			now := time.Now().UTC().Unix()
			count, start, err := authFailureCount(r.Context(), store, key, now, window)
			if err != nil {
				writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.authentication_rate_limiter_unavailable", nil)
				return
			}
			if count >= int64(limit) {
				w.Header().Set("Retry-After", fmt.Sprint(max(int64(1), start+window-now)))
				recordSecurityAudit(r, "security.rate_limit_exceeded", map[string]any{
					"endpoint": r.URL.Path,
					"class":    "authentication_failures",
					"limit":    limit,
				}, "failed authentication rate limit exceeded")
				writeAPIErrorKey(w, r, http.StatusTooManyRequests, "errors.failed_authentication_rate_limited", nil)
				return
			}
			parts := strings.Fields(r.Header.Get("Authorization"))
			if len(parts) > 0 && strings.EqualFold(parts[0], "Bearer") {
				token := ""
				if len(parts) == 2 {
					token = parts[1]
				}
				method, authenticated := authMetricResult(r.Context(), store, operatorToken, token)
				if registry := metricsRegistry(); registry != nil {
					status := "failed"
					if authenticated {
						status = "success"
					}
					registry.RecordAuth(method, status)
				}
				if !authenticated {
					if err := incrementAuthFailure(r.Context(), store, key, now, window); err != nil {
						writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.authentication_rate_limiter_unavailable", nil)
						return
					}
					recordSecurityAudit(r, "security.authentication_failed", map[string]any{"endpoint": r.URL.Path}, "invalid or expired bearer token")
					limited, retry, limit, err := authFailureBudgetExceeded(r.Context(), store, token, cfg, now, window)
					if err != nil {
						writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.authentication_rate_limiter_unavailable", nil)
						return
					}
					if limited {
						w.Header().Set("Retry-After", fmt.Sprint(max(int64(1), retry)))
						recordSecurityAudit(r, "security.rate_limit_exceeded", map[string]any{"endpoint": r.URL.Path, "class": "authentication_failures", "limit": limit}, "failed authentication rate limit exceeded")
						writeAPIErrorKey(w, r, http.StatusTooManyRequests, "errors.failed_authentication_rate_limited", nil)
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func failedAuthenticationTimingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Language", i18n.LanguageFromRequest(r))
		w.Header().Add("Vary", "Accept-Language")
		w.Header().Add("Vary", "Cookie")
		next.ServeHTTP(&failedAuthenticationTimingWriter{ResponseWriter: w, started: time.Now()}, r)
	})
}

type failedAuthenticationTimingWriter struct {
	http.ResponseWriter
	started     time.Time
	wroteHeader bool
}

func (w *failedAuthenticationTimingWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	if status == http.StatusUnauthorized {
		if remaining := failedAuthenticationResponseFloor - time.Since(w.started); remaining > 0 {
			time.Sleep(remaining)
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *failedAuthenticationTimingWriter) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *failedAuthenticationTimingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *failedAuthenticationTimingWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *failedAuthenticationTimingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("response writer does not support hijacking")
	}
	return hijacker.Hijack()
}

func (w *failedAuthenticationTimingWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func authFailureIP(cfg *config.ServerConfig, r *http.Request) string {
	if IsTorRequest(r) {
		if strings.HasPrefix(r.RemoteAddr, "tor:") {
			return r.RemoteAddr
		}
		return "tor"
	}
	if IsI2PRequest(r) {
		return "i2p"
	}
	if ip, ok := requestClientIP(cfg, r); ok {
		return ip.String()
	}
	return "unknown"
}

func authMetricResult(ctx context.Context, store *database.Store, operatorToken, token string) (string, bool) {
	provided := sha256.Sum256([]byte(token))
	expected := sha256.Sum256([]byte(operatorToken))
	if operatorToken != "" && subtle.ConstantTimeCompare(provided[:], expected[:]) == 1 {
		return "operator_token", true
	}
	if store == nil {
		return "api_token", false
	}
	ownerToken, err := store.AuthenticateToken(ctx, token)
	if err != nil {
		return "api_token", false
	}
	if ownerToken.Kind == "primary" {
		return "owner_token", true
	}
	return "api_token", true
}

func authFailureCount(ctx context.Context, store *database.Store, key string, now, window int64) (int64, int64, error) {
	return store.RateLimitCount(ctx, key, now, window)
}

func incrementAuthFailure(ctx context.Context, store *database.Store, key string, now, window int64) error {
	_, _, err := store.IncrementRateLimit(ctx, key, now, window)
	return err
}

func recordFailedAuthentication(r *http.Request, store *database.Store, cfg *config.ServerConfig, token string) error {
	if r == nil || store == nil || cfg == nil || IsAllowlisted(r.Context()) {
		return nil
	}
	limit := cfg.Server.RateLimit.AuthFailures.Requests
	window := int64(cfg.Server.RateLimit.AuthFailures.Window)
	if limit <= 0 || window <= 0 {
		return nil
	}
	now := time.Now().UTC().Unix()
	key, err := authFailureCounterKey(r.Context(), store, authFailureIP(cfg, r))
	if err != nil {
		return err
	}
	if err := incrementAuthFailure(r.Context(), store, key, now, window); err != nil {
		return err
	}
	recordSecurityAudit(r, "security.authentication_failed", map[string]any{"endpoint": r.URL.Path}, "invalid or non-primary owner token submitted for restoration")
	limited, retry, limit, err := authFailureBudgetExceeded(r.Context(), store, token, cfg, now, window)
	if err != nil {
		return err
	}
	if limited {
		recordSecurityAudit(r, "security.rate_limit_exceeded", map[string]any{
			"endpoint": r.URL.Path,
			"class":    "authentication_failures",
			"limit":    limit,
		}, "failed authentication rate limit exceeded")
		return authFailureBudgetError{retryAfter: max(int64(1), retry), limit: limit}
	}
	return nil
}

func authFailureCounterKey(ctx context.Context, store *database.Store, identity string) (string, error) {
	encoded, err := store.AppSecret(ctx, "installation_secret")
	if err != nil {
		return "", err
	}
	secret, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil || len(secret) != 32 {
		return "", fmt.Errorf("installation secret is unavailable for authentication counter")
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(identity))
	return authFailureKeyPrefix + fmt.Sprintf("%x", mac.Sum(nil)), nil
}

func authFailureBudgetExceeded(ctx context.Context, store *database.Store, token string, cfg *config.ServerConfig, now, window int64) (bool, int64, int, error) {
	settings := cfg.Server.RateLimit.AuthFailures
	keys := []struct {
		identity string
		limit    int
	}{{identity: "global", limit: settings.GlobalRequests}}
	if validOwnerTokenCandidate(token) {
		exists, err := store.HasOwnerTokenPrefix(ctx, token[:8])
		if err != nil {
			return false, 0, 0, err
		}
		if exists {
			keys = append(keys, struct {
				identity string
				limit    int
			}{identity: "prefix:" + token[:8], limit: settings.PrefixRequests})
		}
	}
	for _, item := range keys {
		if item.limit <= 0 {
			continue
		}
		key, err := authFailureCounterKey(ctx, store, item.identity)
		if err != nil {
			return false, 0, 0, err
		}
		count, start, err := store.IncrementRateLimit(ctx, key, now, window)
		if err != nil {
			return false, 0, 0, err
		}
		if count > int64(item.limit) {
			return true, start + window - now, item.limit, nil
		}
	}
	return false, 0, 0, nil
}

func validOwnerTokenCandidate(token string) bool {
	if len(token) != 36 || !strings.HasPrefix(token, "own_") {
		return false
	}
	for _, char := range token[4:] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", char) {
			return false
		}
	}
	return true
}
