package server

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/metrics"
)

// MetricsHandlers contains the same service handlers mounted by all metrics aliases.
type MetricsHandlers struct {
	Prometheus http.Handler
	Grafana    http.Handler
	Loki       http.Handler
}

// NewMetricsHandlers builds authenticated per-service metrics endpoints.
func NewMetricsHandlers(cfg *config.ServerConfig, registry *metrics.Registry) MetricsHandlers {
	if registry == nil {
		registry = metrics.New(metrics.Options{})
	}
	if cfg == nil {
		cfg = &config.ServerConfig{}
	}
	return MetricsHandlers{
		Prometheus: metricsAuthHandler(cfg, "prometheus", registry.Handler()),
		Grafana:    metricsAuthHandler(cfg, "grafana", http.HandlerFunc(grafanaDashboardHandler)),
		Loki:       metricsAuthHandler(cfg, "loki", http.HandlerFunc(lokiDeliveryStatusHandler)),
	}
}

// Handler returns the service handler for Prometheus or Grafana.
func (handlers MetricsHandlers) Handler(service string) http.Handler {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "", "prometheus":
		return handlers.Prometheus
	case "grafana":
		return handlers.Grafana
	case "loki":
		return handlers.Loki
	default:
		return http.NotFoundHandler()
	}
}

func lokiDeliveryStatusHandler(writer http.ResponseWriter, _ *http.Request) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(writer).Encode(currentRemoteLokiStatus())
}

func metricsAuthHandler(cfg *config.ServerConfig, service string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			writer.Header().Set("Allow", "GET, HEAD")
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		ownsConfigLock := request.Context().Value(configReadLockContextKey{}) == true
		if !ownsConfigLock {
			cfg.ReadLock()
			defer cfg.ReadUnlock()
		}
		if !cfg.Server.Metrics.Enabled {
			http.NotFound(writer, request)
			return
		}
		if !cfg.Server.Metrics.Auth.AllowUnauthenticated {
			token := metricsTokenFromConfig(cfg, service)
			if token == "" {
				writer.WriteHeader(http.StatusForbidden)
				return
			}
			authorization := request.Header.Get("Authorization")
			want := "Bearer " + token
			if len(authorization) != len(want) || subtle.ConstantTimeCompare([]byte(authorization), []byte(want)) != 1 {
				writer.Header().Set("WWW-Authenticate", "Bearer")
				writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
				writer.WriteHeader(http.StatusUnauthorized)
				_, _ = writer.Write([]byte(i18n.Translate(i18n.LanguageFromRequest(request), "errors.unauthorized") + "\n"))
				return
			}
		}
		next.ServeHTTP(writer, request)
	})
}

func metricsTokenFromConfig(cfg *config.ServerConfig, service string) string {
	serverValues, _ := cfg.Secrets.Raw["server"].(map[string]interface{})
	metricsValues, _ := serverValues["metrics"].(map[string]interface{})
	authValues, _ := metricsValues["auth"].(map[string]interface{})
	tokens, _ := authValues["tokens"].(map[string]interface{})
	token, _ := tokens[service].(string)
	return token
}

func grafanaDashboardHandler(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(writer).Encode(grafanaDashboard)
}

var grafanaDashboard = map[string]any{
	"__inputs":     []map[string]any{{"name": "DS_PROMETHEUS", "label": "Prometheus", "description": "Metrics datasource", "type": "datasource", "pluginId": "prometheus", "pluginName": "Prometheus"}},
	"__requires":   []map[string]any{{"type": "grafana", "id": "grafana", "name": "Grafana", "version": "12.0.0"}, {"type": "datasource", "id": "prometheus", "name": "Prometheus", "version": "1.0.0"}},
	"annotations":  map[string]any{"list": []any{}},
	"editable":     true,
	"graphTooltip": 0,
	"panels": []map[string]any{
		grafanaPanel(1, "HTTP request rate", "sum(rate(wordlist_http_requests_total[$__rate_interval])) by (method, path)", "timeseries", 0, 0),
		grafanaPanel(2, "HTTP error rate", "sum(rate(wordlist_http_requests_total{status=~\"5..\"}[$__rate_interval]))", "timeseries", 12, 0),
		grafanaPanel(3, "HTTP p95 latency", "histogram_quantile(0.95, sum(rate(wordlist_http_request_duration_seconds_bucket[$__rate_interval])) by (le))", "timeseries", 0, 8),
		grafanaPanel(4, "Database query rate", "sum(rate(wordlist_db_queries_total[$__rate_interval])) by (operation, table)", "timeseries", 12, 8),
		grafanaPanel(5, "Database p95 query duration", "histogram_quantile(0.95, sum(rate(wordlist_db_query_duration_seconds_bucket[$__rate_interval])) by (le))", "timeseries", 0, 16),
		grafanaPanel(6, "Database connections", "wordlist_db_connections_open or wordlist_db_connections_in_use", "timeseries", 12, 16),
		grafanaPanel(7, "Cache hits and misses", "sum(rate(wordlist_cache_hits_total[$__rate_interval])) by (cache) or sum(rate(wordlist_cache_misses_total[$__rate_interval])) by (cache)", "timeseries", 0, 24),
		grafanaPanel(8, "Cache size", "wordlist_cache_size", "timeseries", 12, 24),
		grafanaPanel(9, "Scheduled task results", "sum(rate(wordlist_scheduler_tasks_total[$__rate_interval])) by (task, status)", "timeseries", 0, 32),
		grafanaPanel(10, "Scheduled task duration", "histogram_quantile(0.95, sum(rate(wordlist_scheduler_task_duration_seconds_bucket[$__rate_interval])) by (le, task))", "timeseries", 12, 32),
		grafanaPanel(11, "System CPU and memory", "wordlist_system_cpu_usage_percent or wordlist_system_memory_usage_percent", "timeseries", 0, 40),
		grafanaPanel(12, "System disk usage", "wordlist_system_disk_usage_percent", "timeseries", 12, 40),
		grafanaPanel(13, "Passphrases generated", "increase(wordlist_passphrases_generated_total[$__rate_interval])", "stat", 0, 48),
		grafanaPanel(14, "Word lookups", "increase(wordlist_word_lookups_total[$__rate_interval])", "stat", 12, 48),
		grafanaPanel(15, "Active HTTP requests", "wordlist_http_active_requests", "gauge", 0, 56),
	},
	"refresh":       "30s",
	"schemaVersion": 42,
	"tags":          []string{"wordList", "prometheus"},
	"templating":    map[string]any{"list": []map[string]any{{"current": map[string]any{"selected": true, "text": "Prometheus", "value": "${DS_PROMETHEUS}"}, "hide": 0, "includeAll": false, "label": "Datasource", "name": "datasource", "options": []any{}, "query": "prometheus", "refresh": 1, "type": "datasource"}}},
	"time":          map[string]string{"from": "now-6h", "to": "now"},
	"timezone":      "browser",
	"title":         "WordList Operations",
	"uid":           "wordlist-operations",
	"version":       1,
}

func grafanaPanel(id int, title, expression, visualization string, x, y int) map[string]any {
	return map[string]any{
		"datasource":  map[string]string{"type": "prometheus", "uid": "${DS_PROMETHEUS}"},
		"fieldConfig": map[string]any{"defaults": map[string]any{"color": map[string]string{"mode": "palette-classic"}, "mappings": []any{}, "thresholds": map[string]any{"mode": "absolute", "steps": []map[string]any{{"color": "green", "value": nil}}}}, "overrides": []any{}},
		"gridPos":     map[string]int{"h": 8, "w": 12, "x": x, "y": y},
		"id":          id,
		"options":     map[string]any{},
		"targets":     []map[string]any{{"datasource": map[string]string{"type": "prometheus", "uid": "${DS_PROMETHEUS}"}, "editorMode": "code", "expr": expression, "legendFormat": "{{method}} {{path}}", "refId": "A"}},
		"title":       title,
		"type":        visualization,
	}
}
