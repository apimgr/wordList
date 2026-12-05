package server

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/mode"
)

func TestDebugRequestLogUsesSlogAndCapturesResponse(t *testing.T) {
	previousMode := mode.GetAppMode()
	if err := mode.SetAppMode("debug"); err != nil {
		t.Fatal(err)
	}
	previousLogger := slog.Default()
	var output bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		_ = mode.SetAppMode(string(previousMode))
		slog.SetDefault(previousLogger)
	})
	handler := debugRequestLog(&config.ServerConfig{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "ok")
	}))
	request := httptest.NewRequest(http.MethodGet, "https://example.test/resource?view=short&token=own_secret-token-value", nil)
	request.RemoteAddr = "192.0.2.10:8080"
	request.Header.Set("Referer", "https://example.test/previous?password=referer-secret&source=page")
	handler.ServeHTTP(httptest.NewRecorder(), request)
	line := output.String()
	for _, expected := range []string{"level=DEBUG", "msg=request", "method=GET", "path=/resource", `query="token=%5Bredacted%5D&view=short"`, `referer="https://example.test/previous?password=%5Bredacted%5D&source=page"`, "status=201", "size=2", "remote_addr=192.0.2.10"} {
		if !strings.Contains(line, expected) {
			t.Errorf("debug request log %q does not contain %q", line, expected)
		}
	}
	for _, secret := range []string{"own_secret-token-value", "referer-secret"} {
		if strings.Contains(line, secret) {
			t.Errorf("debug request log disclosed credential %q: %s", secret, line)
		}
	}
}

func TestDebugRequestLogRedactsConfiguredBodyAndHeaders(t *testing.T) {
	previousMode := mode.GetAppMode()
	if err := mode.SetAppMode("debug"); err != nil {
		t.Fatal(err)
	}
	previousLogger := slog.Default()
	var output bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		_ = mode.SetAppMode(string(previousMode))
		slog.SetDefault(previousLogger)
	})

	cfg := &config.ServerConfig{}
	cfg.Server.Debug.LogBodies = true
	cfg.Server.Debug.MaxBodyLogSize = "1KB"
	body := `{"passphrase":"request-secret","message":"private-message"}`
	handler := debugRequestLog(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, err := io.ReadAll(r.Body)
		if err != nil || string(received) != body {
			t.Errorf("request body after debug capture = %q, error = %v", received, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"words":["response-secret"]}}`)
	}))
	request := httptest.NewRequest(http.MethodPost, "https://example.test/contact", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer header-secret")
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	line := output.String()
	for _, secret := range []string{"request-secret", "private-message", "response-secret", "header-secret"} {
		if strings.Contains(line, secret) {
			t.Errorf("debug log disclosed %q: %s", secret, line)
		}
	}
	for _, expected := range []string{"request body", "response body", `\"Authorization\":[\"[redacted]\"]`, "[redacted]"} {
		if !strings.Contains(line, expected) {
			t.Errorf("debug log %q does not contain %q", line, expected)
		}
	}
}

func TestDebugRouterHonorsPprofAndRuntimeSettings(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Secrets.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	cfg.Server.Debug.Pprof = false
	cfg.Server.Debug.RuntimeEndpoints = false
	router := debugRouter(cfg, nil, nil)
	for _, path := range []string{"/pprof", "/pprof/heap", "/vars", "/memory", "/goroutines"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer "+cfg.Secrets.Server.Token)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("disabled runtime route %q status = %d, want 404", path, response.Code)
		}
	}
	cfg.Server.Debug.Pprof = true
	cfg.Server.Debug.RuntimeEndpoints = true
	router = debugRouter(cfg, nil, nil)
	for _, path := range []string{"/pprof", "/pprof/heap", "/vars", "/memory", "/goroutines"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer "+cfg.Secrets.Server.Token)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("enabled runtime route %q status = %d, want 200", path, response.Code)
		}
	}
}
