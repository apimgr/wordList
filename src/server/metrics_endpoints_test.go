package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/metrics"
)

func metricsTestConfig() *config.ServerConfig {
	return &config.ServerConfig{Server: config.ServerSectionConfig{Metrics: config.MetricsConfig{Enabled: true}}, Secrets: config.SecretsConfig{Raw: map[string]interface{}{
		"server": map[string]interface{}{"metrics": map[string]interface{}{"auth": map[string]interface{}{"tokens": map[string]interface{}{"prometheus": "prom-secret", "grafana": "graf-secret", "loki": "loki-secret"}}}},
	}}}
}

func TestMetricsHandlersRequirePerServiceBearerTokens(t *testing.T) {
	cfg := metricsTestConfig()
	handlers := NewMetricsHandlers(cfg, metrics.New(metrics.Options{}))
	tests := []struct {
		name    string
		handler http.Handler
		token   string
		want    int
	}{
		{name: "prometheus token", handler: handlers.Prometheus, token: "prom-secret", want: http.StatusOK},
		{name: "wrong service token", handler: handlers.Grafana, token: "prom-secret", want: http.StatusUnauthorized},
		{name: "loki token", handler: handlers.Loki, token: "loki-secret", want: http.StatusOK},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/metrics", nil)
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response := httptest.NewRecorder()
			test.handler.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d", response.Code, test.want)
			}
		})
	}
	queryTokenRequest := httptest.NewRequest(http.MethodGet, "/server/metrics?token=prom-secret", nil)
	queryTokenResponse := httptest.NewRecorder()
	handlers.Prometheus.ServeHTTP(queryTokenResponse, queryTokenRequest)
	if queryTokenResponse.Code != http.StatusUnauthorized {
		t.Fatalf("query-string token status = %d, want 401", queryTokenResponse.Code)
	}
	for _, service := range []string{"unsupported"} {
		response := httptest.NewRecorder()
		handlers.Handler(service).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/metrics/"+service, nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("unsupported service %q status = %d, want 404", service, response.Code)
		}
	}
}

func TestLokiStatusIsAuthenticatedAndContainsOnlyContractFields(t *testing.T) {
	cfg := metricsTestConfig()
	SetRemoteLokiStatus(func() any {
		return map[string]any{"enabled": true, "state": "sending", "queue_depth": 2, "last_success_at": nil, "last_failure_code": nil}
	})
	defer SetRemoteLokiStatus(nil)
	handler := NewMetricsHandlers(cfg, metrics.New(metrics.Options{})).Loki
	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/server/metrics/loki", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated Loki status = %d, want 401", unauthorized.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/metrics/loki", nil)
	request.Header.Set("Authorization", "Bearer loki-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("Loki status response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	wantKeys := []string{"enabled", "state", "queue_depth", "last_success_at", "last_failure_code"}
	if len(body) != len(wantKeys) {
		t.Fatalf("Loki status fields = %#v", body)
	}
	for _, key := range wantKeys {
		if _, ok := body[key]; !ok {
			t.Errorf("Loki status is missing %q", key)
		}
	}
}

func TestMetricsUnauthenticatedEscapeHatchAndDisabledEndpoint(t *testing.T) {
	cfg := metricsTestConfig()
	cfg.Server.Metrics.Auth.AllowUnauthenticated = true
	handlers := NewMetricsHandlers(cfg, metrics.New(metrics.Options{}))
	response := httptest.NewRecorder()
	handlers.Grafana.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/metrics/grafana", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("Grafana response: status=%d content-type=%q", response.Code, response.Header().Get("Content-Type"))
	}
	var dashboard map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &dashboard); err != nil {
		t.Fatalf("dashboard JSON: %v", err)
	}
	panels, ok := dashboard["panels"].([]any)
	if !ok || len(panels) < 15 {
		t.Fatalf("dashboard panels = %T (%d if array), want complete dashboard", dashboard["panels"], len(panels))
	}
	if dashboard["schemaVersion"] != float64(42) {
		t.Errorf("dashboard schemaVersion = %v, want 42", dashboard["schemaVersion"])
	}
	visualizations := make(map[string]bool)
	for _, rawPanel := range panels {
		panel, _ := rawPanel.(map[string]any)
		if visualization, ok := panel["type"].(string); ok {
			visualizations[visualization] = true
		}
	}
	for _, visualization := range []string{"timeseries", "stat", "gauge"} {
		if !visualizations[visualization] {
			t.Errorf("dashboard is missing %q visualization", visualization)
		}
	}
	requires, _ := dashboard["__requires"].([]any)
	if len(requires) == 0 {
		t.Fatal("dashboard has no import requirements")
	}
	grafanaVersion := ""
	for _, rawRequirement := range requires {
		requirement, _ := rawRequirement.(map[string]any)
		if requirement["id"] == "grafana" {
			grafanaVersion, _ = requirement["version"].(string)
		}
	}
	if grafanaVersion != "12.0.0" {
		t.Errorf("Grafana requirement version = %q, want 12.0.0", grafanaVersion)
	}
	for _, category := range []string{"http", "db", "cache", "scheduler", "system", "passphrases_generated", "word_lookups"} {
		found := false
		for _, rawPanel := range panels {
			panel, _ := rawPanel.(map[string]any)
			targets, _ := panel["targets"].([]any)
			for _, rawTarget := range targets {
				target, _ := rawTarget.(map[string]any)
				expression, _ := target["expr"].(string)
				if strings.Contains(expression, category) {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("dashboard does not cover %q metrics", category)
		}
	}

	cfg.Server.Metrics.Enabled = false
	disabled := NewMetricsHandlers(cfg, metrics.New(metrics.Options{}))
	response = httptest.NewRecorder()
	disabled.Prometheus.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/metrics", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled metrics status = %d, want 404", response.Code)
	}
}
