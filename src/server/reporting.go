package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/go-chi/chi/v5"
)

type reportRateWindow struct {
	count, previous int64
	start           int64
}

var reportRateMu sync.Mutex
var reportRateWindows = map[string]reportRateWindow{}

const maxBrowserReportBytes = 1 << 20

func browserReportHandler(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "name")
		if !supportedBrowserReportRoute(name) {
			writeAPIErrorKey(w, r, http.StatusNotFound, "error.not_found", nil)
			return
		}
		if allowed, retryAfter, err := allowBrowserReport(r, cfg, store); err != nil {
			writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.rate_limiter_unavailable", nil)
			return
		} else if !allowed {
			w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || !browserReportMediaTypeAllowed(name, mediaType) {
			writeAPIErrorKey(w, r, http.StatusUnsupportedMediaType, "errors.unsupported_report_content_type", nil)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBrowserReportBytes+1))
		valid := err == nil && len(body) <= maxBrowserReportBytes && json.Valid(body) && validBrowserReport(body, mediaType)
		isCSP := name == "csp" || (mediaType == "application/reports+json" && hasCSPReport(body))
		if isCSP && valid && sampleCSPReport(effectiveCSPConfig(cfg).ReportsSampleRate) {
			ip := requestIPForAudit(r)
			blockedURI, directive := cspReportFields(body, mediaType)
			RecordAudit(audit.Event{
				Event: "security.csp_violation", Category: "security", Severity: "warn",
				Actor: audit.Actor{Type: "anonymous", IP: ip}, Result: "success", Source: auditSource(r), UserAgent: r.UserAgent(),
				Details: map[string]any{
					"blocked-uri":        safeReportedURI(blockedURI),
					"violated-directive": sanitizeSecurityLogValue(directive, 120),
				},
			})
		} else if valid && !isCSP {
			ip := requestIPForAudit(r)
			RecordAudit(audit.Event{
				Event: "security.browser_report", Category: "security", Severity: "info",
				Actor: audit.Actor{Type: "anonymous", IP: ip}, Result: "success", Source: auditSource(r), UserAgent: r.UserAgent(),
				Details: map[string]any{"route": name, "media_type": mediaType, "count": browserReportCount(body, mediaType)},
			})
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func supportedBrowserReportRoute(name string) bool {
	switch name {
	case "csp", "nel", "default", "deprecation", "intervention", "crash", "error":
		return true
	default:
		return false
	}
}

func browserReportMediaTypeAllowed(name, mediaType string) bool {
	if name == "error" {
		return mediaType == "application/json"
	}
	if name == "csp" {
		return mediaType == "application/csp-report" || mediaType == "application/reports+json"
	}
	return mediaType == "application/reports+json"
}

func sampleCSPReport(sampleRate float64) bool {
	if sampleRate >= 1 {
		return true
	}
	if sampleRate <= 0 {
		return false
	}
	const scale = 1_000_000_000
	threshold := int64(sampleRate * scale)
	value, err := rand.Int(rand.Reader, big.NewInt(scale))
	return err == nil && value.Int64() < threshold
}

func hasCSPReport(body []byte) bool {
	var reports []struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(body, &reports) != nil {
		return false
	}
	for _, report := range reports {
		if report.Type == "csp-violation" {
			return true
		}
	}
	return false
}

func validBrowserReport(body []byte, mediaType string) bool {
	if mediaType == "application/reports+json" {
		var reports []json.RawMessage
		if json.Unmarshal(body, &reports) != nil || len(reports) == 0 {
			return false
		}
		for _, report := range reports {
			var item map[string]json.RawMessage
			if json.Unmarshal(report, &item) != nil || item == nil {
				return false
			}
		}
		return true
	}
	var report map[string]json.RawMessage
	if json.Unmarshal(body, &report) != nil || report == nil {
		return false
	}
	return true
}

func browserReportCount(body []byte, mediaType string) int {
	if mediaType != "application/reports+json" {
		return 1
	}
	var reports []json.RawMessage
	if json.Unmarshal(body, &reports) != nil {
		return 0
	}
	return len(reports)
}

func allowBrowserReport(r *http.Request, cfg *config.ServerConfig, store *database.Store) (bool, int64, error) {
	minuteLimit, burstLimit := 60, 10
	if cfg != nil {
		unlockConfig := requestConfigReadLock(cfg, r)
		minuteLimit = cfg.Web.Reports.RateLimitPerMinute
		burstLimit = cfg.Web.Reports.RateLimitPerIPBurst
		unlockConfig()
		if minuteLimit <= 0 {
			minuteLimit = 60
		}
		if burstLimit <= 0 {
			burstLimit = 10
		}
	}
	ip := "unknown"
	if address, ok := requestClientIP(cfg, r); ok {
		ip = address.String()
	}
	key := browserReportIPKeyForRequest(cfg, ip, r)
	now := time.Now().Unix()
	minute, minuteStart, err := incrementReportCounter(r.Context(), store, "reports_minute:"+key, now, 60)
	if err != nil {
		return false, 0, err
	}
	burst, burstStart, err := incrementReportCounter(r.Context(), store, "reports_burst:"+key, now, 10)
	if err != nil {
		return false, 0, err
	}
	retry := int64(0)
	if minute > int64(minuteLimit) {
		retry = minuteStart + 60 - now
	}
	if burst > int64(burstLimit) && burstStart+10-now > retry {
		retry = burstStart + 10 - now
	}
	return retry <= 0, max(int64(1), retry), nil
}

func browserReportIPKey(cfg *config.ServerConfig, ip string) string {
	return browserReportIPKeyForRequest(cfg, ip, nil)
}

func browserReportIPKeyForRequest(cfg *config.ServerConfig, ip string, request *http.Request) string {
	secret := []byte("wordlist-browser-reports")
	if cfg != nil {
		unlockConfig := requestConfigReadLock(cfg, request)
		if len(cfg.Secrets.EncryptionKey) > 0 {
			secret = cfg.Secrets.EncryptionKey
		} else if cfg.Secrets.Server.Token != "" {
			secret = []byte(cfg.Secrets.Server.Token)
		}
		unlockConfig()
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(ip))
	return hex.EncodeToString(mac.Sum(nil))
}

func incrementReportCounter(ctx context.Context, store *database.Store, key string, now, window int64) (int64, int64, error) {
	if store != nil {
		return store.IncrementRateLimit(ctx, key, now, window)
	}
	reportRateMu.Lock()
	defer reportRateMu.Unlock()
	entry := reportRateWindows[key]
	if entry.start == 0 {
		entry = reportRateWindow{count: 1, start: now}
		reportRateWindows[key] = entry
		return 1, now, nil
	}
	elapsed := now - entry.start
	if elapsed < 0 {
		entry = reportRateWindow{start: now}
		elapsed = 0
	} else if elapsed >= window {
		if elapsed >= 2*window {
			entry.previous = 0
		} else {
			entry.previous = entry.count
		}
		entry.count = 0
		entry.start += elapsed / window * window
		elapsed = now - entry.start
	}
	entry.count++
	weighted := entry.previous*(window-elapsed)/window + entry.count
	reportRateWindows[key] = entry
	return weighted, entry.start, nil
}

func cspReportFields(body []byte, mediaType string) (string, string) {
	var report map[string]json.RawMessage
	if mediaType == "application/reports+json" {
		var reports []json.RawMessage
		if json.Unmarshal(body, &reports) != nil || len(reports) == 0 {
			return "", ""
		}
		var envelope map[string]json.RawMessage
		if json.Unmarshal(reports[0], &envelope) != nil {
			return "", ""
		}
		if json.Unmarshal(envelope["body"], &report) != nil {
			return "", ""
		}
	} else if json.Unmarshal(body, &report) == nil {
		if nested, ok := report["csp-report"]; ok {
			_ = json.Unmarshal(nested, &report)
		}
	}
	var blockedURI, directive string
	for key, target := range map[string]*string{"blocked-uri": &blockedURI, "blockedURL": &blockedURI, "effective-directive": &directive, "effectiveDirective": &directive, "violated-directive": &directive} {
		if raw := report[key]; raw != nil {
			_ = json.Unmarshal(raw, target)
		}
	}
	return blockedURI, directive
}

func safeReportedURI(value string) string {
	value = strings.TrimSpace(value)
	switch strings.ToLower(value) {
	case "inline":
		return "inline"
	case "eval":
		return "eval"
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "other"
	}
	switch strings.ToLower(parsed.Scheme) {
	case "data":
		return "data:"
	case "blob":
		return "blob:"
	case "http", "https":
		host := strings.ToLower(parsed.Hostname())
		if host == "" {
			return "other"
		}
		port := parsed.Port()
		scheme := strings.ToLower(parsed.Scheme)
		if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
			port = ""
		}
		origin := &url.URL{Scheme: scheme, Host: host}
		if port != "" {
			origin.Host = net.JoinHostPort(host, port)
		} else if strings.Contains(host, ":") {
			origin.Host = "[" + host + "]"
		}
		return sanitizeSecurityLogValue(origin.String(), 256)
	default:
		return "other"
	}
}
