package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestRequestConfigReadersReuseTheOuterLockDuringReload(t *testing.T) {
	tests := []struct {
		name string
		run  func(*config.ServerConfig, *http.Request)
	}{
		{
			name: "debug config",
			run: func(cfg *config.ServerConfig, request *http.Request) {
				debugConfigHandler(cfg).ServeHTTP(httptest.NewRecorder(), request)
			},
		},
		{
			name: "client IP",
			run: func(cfg *config.ServerConfig, request *http.Request) {
				clientIPMiddleware(cfg)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), request)
			},
		},
		{
			name: "rate limit",
			run: func(cfg *config.ServerConfig, request *http.Request) {
				rateLimitMiddleware(cfg, nil, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), request)
			},
		},
		{
			name: "browser reports",
			run: func(cfg *config.ServerConfig, request *http.Request) {
				if _, _, err := allowBrowserReport(request, cfg, nil); err != nil {
					t.Errorf("allowBrowserReport(): %v", err)
				}
			},
		},
		{
			name: "contact email language",
			run: func(cfg *config.ServerConfig, request *http.Request) {
				if got := contactOperatorEmailLanguageForRequest(cfg, request); got != "en" {
					t.Errorf("contactOperatorEmailLanguageForRequest() = %q, want en", got)
				}
			},
		},
		{
			name: "strict token limit",
			run: func(cfg *config.ServerConfig, request *http.Request) {
				if limit, window := strictTokenLimitConfig(request, cfg); limit <= 0 || window <= 0 {
					t.Errorf("strictTokenLimitConfig() = (%d, %d), want positive values", limit, window)
				}
			},
		},
		{
			name: "help page content",
			run: func(cfg *config.ServerConfig, request *http.Request) {
				if got := helpPageContent(cfg, request, "en"); got == "" {
					t.Error("helpPageContent() returned empty content")
				}
			},
		},
		{
			name: "help API content",
			run: func(cfg *config.ServerConfig, request *http.Request) {
				if got := helpAPIContent(cfg, request, "en", activeTorSnapshot(), activeI2PSnapshot()); got == "" {
					t.Error("helpAPIContent() returned empty content")
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.ServerConfig{}
			cfg.ApplyReload(&config.ServerConfig{})
			cfg.ReadLock()
			writerStarted := make(chan struct{})
			writerDone := make(chan struct{})
			go func() {
				close(writerStarted)
				cfg.ApplyReload(&config.ServerConfig{})
				close(writerDone)
			}()
			<-writerStarted
			time.Sleep(25 * time.Millisecond)

			request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
			request.RemoteAddr = "192.0.2.10:1234"
			request = request.WithContext(context.WithValue(request.Context(), configReadLockContextKey{}, true))
			requestDone := make(chan struct{})
			go func() {
				test.run(cfg, request)
				close(requestDone)
			}()
			select {
			case <-requestDone:
				cfg.ReadUnlock()
			case <-time.After(time.Second):
				cfg.ReadUnlock()
				<-requestDone
				<-writerDone
				t.Fatal("request helper deadlocked on a nested config read lock")
			}
			select {
			case <-writerDone:
			case <-time.After(time.Second):
				t.Fatal("configuration reload did not finish after request completion")
			}
		})
	}
}
