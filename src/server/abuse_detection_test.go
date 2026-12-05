package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
)

func TestRequestFloodCountsRateLimitedRequestsAndBlocksIP(t *testing.T) {
	parent := filepath.Join(os.TempDir(), "apimgr")
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(parent, "wordList-flood-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	store, err := database.OpenSQLite(filepath.Join(directory, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	cfg := &config.ServerConfig{}
	cfg.Server.RateLimit = config.RateLimitConfig{
		Read:        config.RateLimitClassConfig{Requests: 1, Window: 60},
		Write:       config.RateLimitClassConfig{Requests: 1, Window: 60},
		Health:      config.RateLimitClassConfig{Requests: 1, Window: 60},
		GlobalBurst: 100,
	}
	cfg.Server.Security.AbuseDetection = config.AbuseDetectionConfig{
		RequestFlood: config.RequestFloodConfig{
			Multiplier: 2, Window: "60s", WindowDuration: time.Minute,
			BlockDuration: "1h", BlockDurationValue: time.Hour,
		},
		AutoBlockIP: true,
	}
	handler := allowlistMiddleware(cfg)(blockedIPMiddleware(cfg, store)(rateLimitMiddleware(cfg, store, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))))
	for requestNumber := 1; requestNumber <= 3; requestNumber++ {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/words", nil)
		request.RemoteAddr = "192.0.2.44:1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if requestNumber == 1 && response.Code != http.StatusNoContent {
			t.Fatalf("first request status=%d, want 204", response.Code)
		}
		if requestNumber > 1 && response.Code != http.StatusTooManyRequests {
			t.Fatalf("request %d status=%d, want 429", requestNumber, response.Code)
		}
	}
	block, err := store.ActiveIPBlock(context.Background(), "192.0.2.44", time.Now().UTC())
	if err != nil || block.Reason != "request flood" || block.OffenseCount != 1 || block.ExpiresAt == nil {
		t.Fatalf("flood block=%#v, err=%v", block, err)
	}
	blocked := httptest.NewRequest(http.MethodGet, "/api/v1/words", nil)
	blocked.RemoteAddr = "192.0.2.44:1234"
	blockedResponse := httptest.NewRecorder()
	handler.ServeHTTP(blockedResponse, blocked)
	if blockedResponse.Code != http.StatusForbidden {
		t.Fatalf("blocked follow-up status=%d, want 403", blockedResponse.Code)
	}
}

func TestAPIAbuseCountsRejectedTokenRequestsWithinSixtySeconds(t *testing.T) {
	parent := filepath.Join(os.TempDir(), "apimgr")
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(parent, "wordList-api-abuse-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	store, err := database.OpenSQLite(filepath.Join(directory, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var alerts []SecurityAlert
	SetSecurityAlertSender(func(alert SecurityAlert) { alerts = append(alerts, alert) })
	t.Cleanup(func() { SetSecurityAlertSender(nil) })
	mu := &sync.Mutex{}
	alerted := map[string]time.Time{}
	abuse := config.AbuseDetectionConfig{RequestFlood: config.RequestFloodConfig{Multiplier: 10}, AutoAlert: true}
	settings := config.RateLimitClassConfig{Requests: 1, Window: 60}
	now := time.Now().UTC()
	for requestNumber := 1; requestNumber <= 12; requestNumber++ {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/words", nil)
		request.RemoteAddr = "192.0.2.45:1234"
		if err := detectAPIAbuse(request.Context(), store, request, "token:owner-token-id", "read", settings, abuse, now, mu, alerted); err != nil {
			t.Fatal(err)
		}
	}
	if len(alerts) != 1 || alerts[0].Event != "API abuse detected" || alerts[0].IP != "192.0.2.45" {
		t.Fatalf("API abuse alerts = %#v", alerts)
	}
}

func TestConcurrentRequestFloodCreatesPersistentBlock(t *testing.T) {
	parent := filepath.Join(os.TempDir(), "apimgr")
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(parent, "wordList-concurrent-flood-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	databasePath := filepath.Join(directory, "server.db")
	store, err := database.OpenSQLite(databasePath, 4)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg := &config.ServerConfig{}
	cfg.Server.RateLimit = config.RateLimitConfig{
		Read:        config.RateLimitClassConfig{Requests: 1, Window: 60},
		Write:       config.RateLimitClassConfig{Requests: 1, Window: 60},
		Health:      config.RateLimitClassConfig{Requests: 1, Window: 60},
		GlobalBurst: 1000,
	}
	cfg.Server.Security.AbuseDetection = config.AbuseDetectionConfig{
		RequestFlood: config.RequestFloodConfig{Multiplier: 2, WindowDuration: time.Minute, BlockDuration: "1h", BlockDurationValue: time.Hour},
		AutoBlockIP:  true,
	}
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := allowlistMiddleware(cfg)(blockedIPMiddleware(cfg, store)(rateLimitMiddleware(cfg, store, nil)(endpoint)))
	const requests = 24
	var workers sync.WaitGroup
	errCh := make(chan error, requests)
	for range requests {
		workers.Add(1)
		go func() {
			defer workers.Done()
			request := httptest.NewRequest(http.MethodGet, "/api/v1/words", nil).WithContext(ctx)
			request.RemoteAddr = "192.0.2.46:1234"
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if ctx.Err() != nil {
				errCh <- ctx.Err()
			}
		}()
	}
	workers.Wait()
	close(errCh)
	for requestErr := range errCh {
		t.Fatal(requestErr)
	}
	block, err := store.ActiveIPBlock(ctx, "192.0.2.46", time.Now().UTC())
	if err != nil || block.OffenseCount < 1 {
		t.Fatalf("concurrent flood block=%#v, err=%v", block, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = database.OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	blocked := httptest.NewRequest(http.MethodGet, "/api/v1/words", nil)
	blocked.RemoteAddr = "192.0.2.46:1234"
	blockedResponse := httptest.NewRecorder()
	allowlistMiddleware(cfg)(blockedIPMiddleware(cfg, store)(endpoint)).ServeHTTP(blockedResponse, blocked)
	if blockedResponse.Code != http.StatusForbidden {
		t.Fatalf("persisted flood block status=%d, want 403", blockedResponse.Code)
	}
}

func TestConcurrentTokenAbuseCounterSurvivesDatabaseReopen(t *testing.T) {
	parent := filepath.Join(os.TempDir(), "apimgr")
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(parent, "wordList-token-abuse-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	databasePath := filepath.Join(directory, "server.db")
	store, err := database.OpenSQLite(databasePath, 4)
	if err != nil {
		t.Fatal(err)
	}
	var alertsMu sync.Mutex
	var alerts []SecurityAlert
	SetSecurityAlertSender(func(alert SecurityAlert) {
		alertsMu.Lock()
		alerts = append(alerts, alert)
		alertsMu.Unlock()
	})
	t.Cleanup(func() { SetSecurityAlertSender(nil) })
	abuse := config.AbuseDetectionConfig{RequestFlood: config.RequestFloodConfig{Multiplier: 2}, AutoAlert: true}
	class := config.RateLimitClassConfig{Requests: 1, Window: 60}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/words", nil)
	request.RemoteAddr = "192.0.2.47:1234"
	now := time.Now().UTC()
	var counterMu sync.Mutex
	alerted := make(map[string]time.Time)
	const requests = 16
	var workers sync.WaitGroup
	errCh := make(chan error, requests)
	for range requests {
		workers.Add(1)
		go func() {
			defer workers.Done()
			errCh <- detectAPIAbuse(request.Context(), store, request, "token:owner-token-id", "read", class, abuse, now, &counterMu, alerted)
		}()
	}
	workers.Wait()
	close(errCh)
	for requestErr := range errCh {
		if requestErr != nil {
			t.Fatal(requestErr)
		}
	}
	alertsMu.Lock()
	firstRunAlerts := len(alerts)
	alertsMu.Unlock()
	if firstRunAlerts != 1 {
		t.Fatalf("concurrent API-abuse alerts=%d, want one", firstRunAlerts)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = database.OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := detectAPIAbuse(request.Context(), store, request, "token:owner-token-id", "read", class, abuse, now.Add(time.Second), &sync.Mutex{}, make(map[string]time.Time)); err != nil {
		t.Fatal(err)
	}
	alertsMu.Lock()
	defer alertsMu.Unlock()
	if len(alerts) != 2 {
		t.Fatalf("API-abuse alerts after database reopen=%d, want 2", len(alerts))
	}
}
