package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/mode"
	"github.com/go-chi/chi/v5/middleware"
)

func debugRequestLog(cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !mode.IsDebugEnabled() {
				next.ServeHTTP(w, r)
				return
			}
			started := time.Now()
			wrapped := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			var requestBody []byte
			var responseBody *debugBodyWriter
			if cfg != nil && cfg.Server.Debug.LogBodies {
				limit := debugBodyLimit(cfg.Server.Debug.MaxBodyLogSize)
				if r.Body != nil && r.ContentLength > 0 && r.ContentLength <= limit {
					requestBody, _ = io.ReadAll(io.LimitReader(r.Body, limit+1))
					r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(requestBody), r.Body))
				}
				responseBody = &debugBodyWriter{WrapResponseWriter: wrapped, limit: limit}
				next.ServeHTTP(responseBody, r)
			} else {
				next.ServeHTTP(wrapped, r)
			}
			remoteAddress := requestIPForAudit(r)
			if strings.HasPrefix(r.RemoteAddr, "tor:") {
				remoteAddress = r.RemoteAddr
			} else if IsTorRequest(r) {
				remoteAddress = "tor"
			}
			query := safeLogQuery(r.URL.RawQuery)
			referer := safeLogReferer(r.Referer())
			slog.Debug("request",
				"method", r.Method,
				"path", r.URL.Path,
				"query", query,
				"status", wrapped.Status(),
				"duration_ms", time.Since(started).Milliseconds(),
				"size", wrapped.BytesWritten(),
				"remote_addr", remoteAddress,
				"user_agent", r.UserAgent(),
				"referer", referer,
				"request_headers", safeLogHeaders(r.Header),
				"response_headers", safeLogHeaders(wrapped.Header()),
				"request_id", middleware.GetReqID(r.Context()),
			)
			if cfg != nil && cfg.Server.Debug.LogBodies {
				if len(requestBody) > 0 {
					slog.Debug("request body", "content_type", r.Header.Get("Content-Type"), "size", r.ContentLength, "body", safeLogBody(requestBody, r.Header.Get("Content-Type")))
				}
				if responseBody != nil && responseBody.body.Len() > 0 {
					slog.Debug("response body", "content_type", wrapped.Header().Get("Content-Type"), "size", wrapped.BytesWritten(), "body", safeLogBody(responseBody.body.Bytes(), wrapped.Header().Get("Content-Type")))
				}
			}
		})
	}
}

type debugBodyWriter struct {
	middleware.WrapResponseWriter
	body  bytes.Buffer
	limit int64
}

func (writer *debugBodyWriter) Write(value []byte) (int, error) {
	if remaining := writer.limit - int64(writer.body.Len()); remaining > 0 {
		if remaining > int64(len(value)) {
			remaining = int64(len(value))
		}
		_, _ = writer.body.Write(value[:int(remaining)])
	}
	return writer.WrapResponseWriter.Write(value)
}

func safeLogBody(value []byte, contentType string) string {
	if len(value) == 0 {
		return ""
	}
	if strings.Contains(strings.ToLower(contentType), "json") {
		var decoded any
		if json.Unmarshal(value, &decoded) == nil {
			redacted := redactLogJSON(decoded)
			if encoded, err := json.Marshal(redacted); err == nil {
				return string(encoded)
			}
		}
	}
	return "[redacted]"
}

func redactLogJSON(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		redacted := make(map[string]any, len(typed))
		for key, child := range typed {
			if sensitiveLogKey(key) {
				redacted[key] = "[redacted]"
			} else {
				redacted[key] = redactLogJSON(child)
			}
		}
		return redacted
	case []any:
		redacted := make([]any, len(typed))
		for index := range typed {
			redacted[index] = redactLogJSON(typed[index])
		}
		return redacted
	default:
		return "[redacted]"
	}
}

func sensitiveLogKey(value string) bool {
	value = strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(value, "-", "_"), " ", "_"))
	for _, sensitive := range []string{"token", "auth", "password", "passwd", "secret", "credential", "private_key", "api_key", "apikey", "passphrase", "cookie", "session"} {
		if strings.Contains(value, sensitive) {
			return true
		}
	}
	return false
}

func debugBodyLimit(value string) int64 {
	value = strings.ToUpper(strings.TrimSpace(value))
	unit := int64(1)
	for _, suffix := range []struct {
		name string
		unit int64
	}{{"KIB", 1024}, {"KB", 1024}, {"K", 1024}, {"MIB", 1024 * 1024}, {"MB", 1024 * 1024}, {"M", 1024 * 1024}, {"B", 1}} {
		if strings.HasSuffix(value, suffix.name) {
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix.name))
			unit = suffix.unit
			break
		}
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount <= 0 || amount > (1<<62)/unit {
		return 10 * 1024
	}
	return amount * unit
}

func safeLogHeaders(header http.Header) string {
	keys := make([]string, 0, len(header))
	for key := range header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	redacted := make(map[string][]string, len(keys))
	for _, key := range keys {
		if sensitiveLogKey(key) {
			redacted[key] = []string{"[redacted]"}
			continue
		}
		values := header.Values(key)
		for index := range values {
			if strings.EqualFold(key, "Referer") {
				values[index] = safeLogReferer(values[index])
			} else {
				values[index] = cleanLogValue(values[index])
			}
		}
		redacted[key] = values
	}
	encoded, err := json.Marshal(redacted)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}
