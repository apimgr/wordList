package server

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/mode"
	"github.com/go-chi/chi/v5/middleware"
)

type cspDirectiveConfig struct {
	name         string
	defaultValue string
	extra        string
	override     string
}

func securityHeaders(cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			headers := w.Header()
			headers.Set("X-Content-Type-Options", "nosniff")
			headers.Set("X-Frame-Options", "SAMEORIGIN")
			headers.Set("X-XSS-Protection", "1; mode=block")
			headers.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			headers.Set("X-Permitted-Cross-Domain-Policies", "none")
			headers.Set("Origin-Agent-Cluster", "?1")
			coop, coep, corp := "unsafe-none", "unsafe-none", "cross-origin"
			headerConfig := config.SecurityHeadersConfig{COOP: "unsafe-none", COEP: "unsafe-none", CORP: "cross-origin",
				OriginAgentCluster: true, CrossDomainPolicies: "none", HonorSecGPC: true, SecFetchValidation: true,
				ServerTimingDebugOnly: true, NEL: config.NELConfig{Enabled: true, MaxAgeSeconds: 2592000, IncludeSubdomains: true, SampleRate: 1}}
			if cfg != nil {
				if cfg.Web.Headers != (config.SecurityHeadersConfig{}) {
					headerConfig = cfg.Web.Headers
				}
				coop, coep, corp = headerConfig.COOP, headerConfig.COEP, headerConfig.CORP
				if headerConfig.OriginAgentCluster {
					headers.Set("Origin-Agent-Cluster", "?1")
				} else {
					headers.Del("Origin-Agent-Cluster")
				}
				headers.Set("X-Permitted-Cross-Domain-Policies", headerConfig.CrossDomainPolicies)
				if headerConfig.DNSPrefetchControl != "" {
					headers.Set("X-DNS-Prefetch-Control", headerConfig.DNSPrefetchControl)
				} else {
					headers.Del("X-DNS-Prefetch-Control")
				}
			}
			headers.Set("Cross-Origin-Opener-Policy", nonEmpty(coop, "unsafe-none"))
			headers.Set("Cross-Origin-Embedder-Policy", nonEmpty(coep, "unsafe-none"))
			headers.Set("Cross-Origin-Resource-Policy", nonEmpty(corp, "cross-origin"))
			headers.Set("Permissions-Policy", projectPermissionsPolicy())
			if cfg != nil && cfg.Server.SSL.Enabled && cfg.Web.HSTS.Enabled && cfg.Web.HSTS.MaxAgeSeconds > 0 && !IsTorRequest(r) && !IsI2PRequest(r) {
				value := fmt.Sprintf("max-age=%d", cfg.Web.HSTS.MaxAgeSeconds)
				if cfg.Web.HSTS.IncludeSubdomains {
					value += "; includeSubDomains"
				}
				if cfg.Web.HSTS.Preload {
					value += "; preload"
				}
				headers.Set("Strict-Transport-Security", value)
			}
			requestID := uuidRequestID()
			if requestID == "" {
				requestID = middleware.GetReqID(r.Context())
			}
			if requestID != "" {
				headers.Set("X-Request-ID", requestID)
				r.Header.Set("X-Request-ID", requestID)
			}
			setReportingHeaders(headers, cfg, r)
			csp := effectiveCSPConfig(cfg)
			if csp.Enabled {
				policy := buildContentSecurityPolicy(cfg, r)
				key := "Content-Security-Policy"
				if csp.Mode == "report-only" || mode.IsAppModeDev() && csp.Mode != "enforce" {
					key = "Content-Security-Policy-Report-Only"
				}
				headers.Set(key, policy)
				headers.Del(otherCSPHeader(key))
			}
			requestWriter := &requestIDErrorWriter{ResponseWriter: w, requestID: requestID}
			next.ServeHTTP(requestWriter, r)
			requestWriter.finish()
		})
	}
}

type requestIDErrorWriter struct {
	http.ResponseWriter
	requestID string
	status    int
	buffer    bytes.Buffer
	buffering bool
	finished  bool
}

func (w *requestIDErrorWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.buffering = status >= http.StatusBadRequest && strings.Contains(strings.ToLower(w.Header().Get("Content-Type")), "application/json")
	if !w.buffering {
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *requestIDErrorWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.buffering {
		return w.buffer.Write(body)
	}
	return w.ResponseWriter.Write(body)
}

func (w *requestIDErrorWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *requestIDErrorWriter) Flush() {
	if w.buffering {
		w.finish()
		w.buffering = false
	}
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *requestIDErrorWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *requestIDErrorWriter) Push(target string, options *http.PushOptions) error {
	if pusher, ok := w.ResponseWriter.(http.Pusher); ok {
		return pusher.Push(target, options)
	}
	return http.ErrNotSupported
}

func (w *requestIDErrorWriter) finish() {
	if w.finished {
		return
	}
	w.finished = true
	if !w.buffering {
		return
	}
	w.Header().Del("Content-Length")
	var envelope map[string]any
	if err := json.Unmarshal(w.buffer.Bytes(), &envelope); err == nil && w.requestID != "" {
		envelope["request_id"] = w.requestID
		if encoded, marshalErr := json.Marshal(envelope); marshalErr == nil {
			w.ResponseWriter.WriteHeader(w.status)
			_, _ = w.ResponseWriter.Write(encoded)
			return
		}
	}
	w.ResponseWriter.WriteHeader(w.status)
	_, _ = w.ResponseWriter.Write(w.buffer.Bytes())
}

func uuidRequestID() string {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return ""
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(value[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

func otherCSPHeader(current string) string {
	if current == "Content-Security-Policy" {
		return "Content-Security-Policy-Report-Only"
	}
	return "Content-Security-Policy"
}

func projectPermissionsPolicy() string {
	locked := []string{"accelerometer", "camera", "display-capture", "geolocation", "gyroscope", "hid", "idle-detection", "magnetometer", "microphone", "midi", "screen-wake-lock", "serial", "usb", "xr-spatial-tracking"}
	used := []string{"autoplay", "encrypted-media", "fullscreen", "payment", "picture-in-picture", "publickey-credentials-get", "storage-access"}
	entries := make([]string, 0, len(locked)+len(used))
	for _, feature := range locked {
		entries = append(entries, feature+"=()")
	}
	for _, feature := range used {
		entries = append(entries, feature+"=(self)")
	}
	return strings.Join(entries, ", ")
}

func setReportingHeaders(headers http.Header, cfg *config.ServerConfig, r *http.Request) {
	apiVersion := "v1"
	if cfg != nil {
		apiVersion = configuredAPIVersion(cfg)
	}
	defaultURL := BuildURL(r, "/api/"+apiVersion+"/server/reports/default")
	nelURL := BuildURL(r, "/api/"+apiVersion+"/server/reports/nel")
	headers.Set("Reporting-Endpoints", `default="`+defaultURL+`", nel="`+nelURL+`"`)
	reportTo, _ := json.Marshal([]map[string]any{
		{"group": "default", "max_age": 10886400, "endpoints": []map[string]string{{"url": defaultURL}}},
		{"group": "nel", "max_age": 10886400, "endpoints": []map[string]string{{"url": nelURL}}},
	})
	headers.Set("Report-To", string(reportTo))
	nelConfig := config.NELConfig{Enabled: true, MaxAgeSeconds: 2592000, IncludeSubdomains: true, SampleRate: 1}
	if cfg != nil && cfg.Web.Headers != (config.SecurityHeadersConfig{}) {
		nelConfig = cfg.Web.Headers.NEL
	}
	if nelConfig.Enabled {
		nel, _ := json.Marshal(map[string]any{"report_to": "nel", "max_age": nelConfig.MaxAgeSeconds,
			"include_subdomains": nelConfig.IncludeSubdomains, "failure_fraction": nelConfig.SampleRate})
		headers.Set("NEL", string(nel))
	} else {
		headers.Del("NEL")
	}
}

func buildContentSecurityPolicy(cfg *config.ServerConfig, r *http.Request) string {
	csp := effectiveCSPConfig(cfg)
	learned := learnedCSPOrigins(cfg, r)
	connect := append([]string{"'self'"}, learned...)
	connect = append(connect, strings.Fields(csp.ConnectSrcExtra)...)
	frameAncestors := append([]string{"'self'"}, learned...)
	formAction := append([]string{"'self'"}, learned...)
	if hosts := trackingCSPHostsForRequest(cfg, r); len(hosts) != 0 {
		connect = append(connect, hosts...)
		if cfg.Server.Tracking.Type == "simple" {
			csp.ImgSrcExtra = strings.TrimSpace(csp.ImgSrcExtra + " https://queue.simpleanalyticscdn.com")
		}
		csp.ScriptSrcExtra = strings.TrimSpace(csp.ScriptSrcExtra + " " + strings.Join(hosts, " "))
	}
	directives := []cspDirectiveConfig{
		{"default-src", "'self'", csp.DefaultSrcExtra, csp.DefaultSrcOverride},
		{"script-src", "'self'", csp.ScriptSrcExtra, csp.ScriptSrcOverride},
		{"style-src", "'self' 'unsafe-inline'", csp.StyleSrcExtra, csp.StyleSrcOverride},
		{"img-src", "'self' data: blob: https:", csp.ImgSrcExtra, csp.ImgSrcOverride},
		{"font-src", "'self' data: https:", csp.FontSrcExtra, csp.FontSrcOverride},
		{"connect-src", strings.Join(connect, " "), "", csp.ConnectSrcOverride},
		{"media-src", "'self' blob:", csp.MediaSrcExtra, csp.MediaSrcOverride},
		{"worker-src", "'self' blob:", csp.WorkerSrcExtra, csp.WorkerSrcOverride},
		{"manifest-src", "'self'", csp.ManifestSrcExtra, csp.ManifestSrcOverride},
		{"frame-src", "'self'", csp.FrameSrcExtra, csp.FrameSrcOverride},
		{"frame-ancestors", strings.Join(frameAncestors, " "), csp.FrameAncestorsExtra, csp.FrameAncestorsOverride},
		{"base-uri", "'self'", csp.BaseUriExtra, csp.BaseUriOverride},
		{"form-action", strings.Join(formAction, " "), csp.FormActionExtra, csp.FormActionOverride},
		{"object-src", "'none'", csp.ObjectSrcExtra, csp.ObjectSrcOverride},
	}
	parts := make([]string, 0, len(directives)+4)
	for _, directive := range directives {
		value := directive.defaultValue
		if strings.TrimSpace(directive.override) != "" {
			value = strings.Join(strings.Fields(directive.override), " ")
		} else if strings.TrimSpace(directive.extra) != "" {
			value += " " + strings.Join(strings.Fields(directive.extra), " ")
		}
		parts = append(parts, directive.name+" "+value)
	}
	if effectiveRequestHTTPS(cfg, r) {
		parts = append(parts, "upgrade-insecure-requests")
	}
	if csp.ReportsEnabled {
		parts = append(parts, "report-to default", "report-uri /api/"+configuredAPIVersion(cfg)+"/server/reports/csp")
	}
	return strings.Join(parts, "; ")
}

func effectiveCSPConfig(cfg *config.ServerConfig) config.CSPConfig {
	if cfg == nil {
		return config.CSPConfig{Enabled: true, Mode: "auto", ReportsEnabled: true, ReportsSampleRate: 1}
	}
	if cfg.Web.CSP == (config.CSPConfig{}) {
		return config.CSPConfig{Enabled: true, Mode: "auto", ReportsEnabled: true, ReportsSampleRate: 1}
	}
	return cfg.Web.CSP
}

func learnedCSPOrigins(cfg *config.ServerConfig, r *http.Request) []string {
	set := map[string]struct{}{}
	addHost := func(scheme, host string) {
		host = strings.TrimSpace(host)
		if host == "" || strings.ContainsAny(host, " /\\\r\n\t") {
			return
		}
		if scheme == "" {
			scheme = "https"
		}
		set[scheme+"://"+host] = struct{}{}
	}
	if r != nil {
		scheme, host, _ := GetURLVars(r)
		addHost(scheme, host)
	}
	for _, domain := range configuredDomains() {
		addHost("https", domain)
	}
	if cfg != nil && cfg.Server.URLDetection.Learning && cfg.Server.URLDetection.LiveReload {
		for _, host := range learnedDomainHosts() {
			addHost("https", host)
		}
	}
	if cfg != nil {
		for _, origin := range cfg.Server.CORS.AllowedOrigins {
			parsed, err := url.Parse(strings.TrimSpace(origin))
			if err == nil && (parsed.Scheme == "https" || parsed.Scheme == "http") && parsed.Host != "" && parsed.User == nil && (parsed.Path == "" || parsed.Path == "/") && parsed.RawQuery == "" && parsed.Fragment == "" {
				set[parsed.Scheme+"://"+parsed.Host] = struct{}{}
			}
		}
	}
	result := make([]string, 0, len(set))
	for origin := range set {
		result = append(result, origin)
	}
	sort.Strings(result)
	return result
}

func effectiveRequestHTTPS(cfg *config.ServerConfig, r *http.Request) bool {
	if r == nil || IsTorRequest(r) || IsI2PRequest(r) {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return isTrustedProxy(cfg, r) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func nonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
