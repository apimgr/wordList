package server

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
)

func TestMaintenanceMonitorCapsRetriesAndPublishesHealth(t *testing.T) {
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatalf("open audit logger: %v", err)
	}
	SetAuditLogger(logger)
	SetAuditCategories(true, true, true, true)
	t.Cleanup(func() {
		SetAuditLogger(nil)
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})
	previous := activeMaintenance.Load()
	t.Cleanup(func() { SetMaintenanceHealth(previous) })
	var events []string
	monitor := NewMaintenanceMonitor(nil, MaintenanceOptions{RetryInterval: 45 * time.Second, MaxAttempts: 2}, func(reason string, _ bool, _ time.Duration, _ int) {
		events = append(events, reason)
	})
	monitor.probe(context.Background())
	state := activeMaintenance.Load()
	if state == nil || state.Reason != "database_connection" || !state.SelfHealing.Enabled || state.SelfHealing.Attempts != 1 || state.SelfHealing.NextAttempt == nil || state.RetryAfter != 45*time.Second {
		t.Fatalf("first maintenance state = %+v", state)
	}
	monitor.probe(context.Background())
	state = activeMaintenance.Load()
	if state == nil || !state.SelfHealing.Exhausted || state.SelfHealing.Enabled || state.SelfHealing.Attempts != 2 || state.SelfHealing.NextAttempt != nil {
		t.Fatalf("exhausted maintenance state = %+v", state)
	}
	monitor.probe(context.Background())
	if activeMaintenance.Load().SelfHealing.Attempts != 2 {
		t.Fatal("exhausted maintenance monitor continued retrying")
	}
	if len(events) != 2 || events[0] != "database_connection" || events[1] != "self_healing_exhausted" {
		t.Fatalf("maintenance notifications = %v", events)
	}
	file, err := os.Open(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Errorf("close audit log: %v", err)
		}
	}()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var event audit.Entry
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatalf("decode audit event: %v", err)
		}
		if strings.HasPrefix(event.Event, "server.") && event.Source != "scheduler" {
			t.Errorf("maintenance audit event %q source = %q, want scheduler", event.Event, event.Source)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
}

func TestDatabaseSyncMiddlewareReturnsMaintenanceRetry(t *testing.T) {
	called := false
	handler := databaseSyncHandler(func() bool { return true })(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", nil))
	if called || response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "5" {
		t.Fatalf("request reached handler=%v status=%d Retry-After=%q", called, response.Code, response.Header().Get("Retry-After"))
	}
	var body struct {
		Error   string `json:"error"`
		Details struct {
			Reason string `json:"reason"`
		} `json:"details"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Error != "MAINTENANCE" || body.Details.Reason != "database_sync" {
		t.Fatalf("maintenance response=%#v", body)
	}
}

func TestMaintenanceMonitorFailsClosedOnDatabaseIntegrityAnomaly(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "server.db")
	fixture, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"CREATE TABLE integrity_parent (id INTEGER PRIMARY KEY)",
		"CREATE TABLE integrity_child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES integrity_parent(id))",
		"INSERT INTO integrity_child(id, parent_id) VALUES (1, 99)",
	} {
		if _, err := fixture.Exec(statement); err != nil {
			_ = fixture.Close()
			t.Fatalf("prepare integrity fixture: %v", err)
		}
	}
	if err := fixture.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(databasePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	previous := activeMaintenance.Load()
	t.Cleanup(func() { SetMaintenanceHealth(previous) })
	monitor := NewMaintenanceMonitor(store, MaintenanceOptions{RetryInterval: time.Second}, nil)
	monitor.probe(context.Background())
	state := activeMaintenance.Load()
	if state == nil || state.Reason != "database_integrity" {
		t.Fatalf("maintenance state = %+v, want database_integrity", state)
	}
	if err := store.Write(context.Background(), func(*sql.Tx) error { return nil }); err != database.ErrIntegrityAnomaly {
		t.Fatalf("Write() during integrity maintenance = %v, want ErrIntegrityAnomaly", err)
	}

	repair, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repair.Exec("DELETE FROM integrity_child WHERE id=1"); err != nil {
		_ = repair.Close()
		t.Fatal(err)
	}
	if err := repair.Close(); err != nil {
		t.Fatal(err)
	}
	monitor.probe(context.Background())
	if state := activeMaintenance.Load(); state != nil {
		t.Fatalf("maintenance state after repair = %+v, want nil", state)
	}
	if err := store.Write(context.Background(), func(*sql.Tx) error { return nil }); err != nil {
		t.Fatalf("Write() after integrity recovery = %v", err)
	}
}

func TestMaintenanceMiddlewareRejectsWritesAndUnusableReads(t *testing.T) {
	previous := activeMaintenance.Load()
	t.Cleanup(func() { SetMaintenanceHealth(previous) })
	SetMaintenanceHealth(&MaintenanceHealthState{
		Reason: "database_connection", Message: "Database connection failed", Since: time.Now(),
		SelfHealing: SelfHealingHealthInfo{Enabled: true}, RetryAfter: 45 * time.Second,
	})
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})
	handler := MaintenanceMiddleware(next)

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			called = false
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(method, "/api/v1/words", nil))
			if called {
				t.Fatal("request reached handler while database was unavailable")
			}
			if recorder.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", recorder.Code)
			}
			if recorder.Header().Get("Retry-After") != "45" || recorder.Header().Get("X-Maintenance-Mode") != "true" || recorder.Header().Get("X-Maintenance-Reason") != "database_connection" {
				t.Fatalf("maintenance headers = %v", recorder.Header())
			}
			var body struct {
				OK      bool   `json:"ok"`
				Error   string `json:"error"`
				Details struct {
					Reason      string `json:"reason"`
					SelfHealing bool   `json:"self_healing"`
				} `json:"details"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.OK || body.Error != "MAINTENANCE" || body.Details.Reason != "database_connection" || !body.Details.SelfHealing {
				t.Fatalf("maintenance body = %+v", body)
			}
		})
	}
}

func TestMaintenanceMiddlewareDoesNotAdvertiseRetryWhenExhausted(t *testing.T) {
	previous := activeMaintenance.Load()
	t.Cleanup(func() { SetMaintenanceHealth(previous) })
	SetMaintenanceHealth(&MaintenanceHealthState{
		Reason: "database_connection", Message: "Database connection failed",
		SelfHealing: SelfHealingHealthInfo{Exhausted: true},
	})
	recorder := httptest.NewRecorder()
	MaintenanceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("write reached handler after self-healing was exhausted")
	})).ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/api/v1/words", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
	if recorder.Header().Get("Retry-After") != "" {
		t.Fatalf("exhausted maintenance advertised Retry-After %q", recorder.Header().Get("Retry-After"))
	}
}

func TestMaintenanceMiddlewareServesCachedReadsOnly(t *testing.T) {
	previous := activeMaintenance.Load()
	t.Cleanup(func() { SetMaintenanceHealth(previous) })
	SetMaintenanceHealth(&MaintenanceHealthState{Reason: "database_connection", Message: "Database connection failed"})
	for _, test := range []struct {
		path string
		want int
	}{{path: "/api/v1/random", want: http.StatusNoContent}, {path: "/api/v1/server/preferences/tokens", want: http.StatusServiceUnavailable}} {
		recorder := httptest.NewRecorder()
		MaintenanceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, test.path, nil))
		if recorder.Code != test.want {
			t.Errorf("GET %s status = %d, want %d", test.path, recorder.Code, test.want)
		}
	}
}

func TestCachedReadMaintenanceRequestRequiresAllowedReadPath(t *testing.T) {
	previous := activeMaintenance.Load()
	t.Cleanup(func() { SetMaintenanceHealth(previous) })
	SetMaintenanceHealth(&MaintenanceHealthState{Reason: "database_connection"})
	for _, test := range []struct {
		method string
		path   string
		want   bool
	}{
		{method: http.MethodGet, path: "/api/v1/random", want: true},
		{method: http.MethodHead, path: "/server/help", want: true},
		{method: http.MethodPost, path: "/api/v1/random", want: false},
		{method: http.MethodGet, path: "/api/v1/server/preferences/tokens", want: false},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		if got := isCachedReadMaintenanceRequest(request); got != test.want {
			t.Errorf("isCachedReadMaintenanceRequest(%s %s) = %t, want %t", test.method, test.path, got, test.want)
		}
	}
}

func TestMaintenanceMiddlewareKeepsHealthEndpointsAccessible(t *testing.T) {
	previous := activeMaintenance.Load()
	t.Cleanup(func() { SetMaintenanceHealth(previous) })
	SetMaintenanceHealth(&MaintenanceHealthState{Reason: "database_connection", Message: "Database unavailable"})
	for _, path := range []string{"/healthz", "/api/v1/server/healthz"} {
		recorder := httptest.NewRecorder()
		MaintenanceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, path, nil))
		if recorder.Code != http.StatusOK {
			t.Errorf("%s returned %d, want health handler access", path, recorder.Code)
		}
	}
}

func TestMaintenanceMiddlewareAllowsReadsWhenDeclaredUsable(t *testing.T) {
	previous := activeMaintenance.Load()
	t.Cleanup(func() { SetMaintenanceHealth(previous) })
	SetMaintenanceHealth(&MaintenanceHealthState{Reason: "file_write", Message: "Filesystem write failed", Readable: true})
	called := false
	recorder := httptest.NewRecorder()
	MaintenanceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/words", nil))
	if !called || recorder.Code != http.StatusOK {
		t.Fatalf("read handler called=%t status=%d", called, recorder.Code)
	}
}

func TestMaintenanceMonitorEntersIntegrityModeForPendingAnomaly(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "anomaly.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	previous := activeMaintenance.Load()
	t.Cleanup(func() { SetMaintenanceHealth(previous) })
	store.SetIntegrityAnomaly(true)
	monitor := NewMaintenanceMonitor(store, MaintenanceOptions{}, nil)
	monitor.probe(context.Background())
	state := activeMaintenance.Load()
	if state == nil || state.Reason != "database_integrity" {
		t.Fatalf("maintenance state = %+v, want database_integrity", state)
	}
}

func TestMaintenanceMessagesAndHealthGuidanceUseRequestLanguage(t *testing.T) {
	previous := activeMaintenance.Load()
	t.Cleanup(func() { SetMaintenanceHealth(previous) })
	SetMaintenanceHealth(&MaintenanceHealthState{
		Reason: "database_connection", Message: "Database connection failed", Guidance: databaseMaintenanceGuidance(),
	})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/words?lang=es", nil)
	response := httptest.NewRecorder()
	MaintenanceMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("maintenance middleware allowed a write")
	})).ServeHTTP(response, request)
	var body struct {
		Message string `json:"message"`
	}
	if response.Code != http.StatusServiceUnavailable || json.Unmarshal(response.Body.Bytes(), &body) != nil {
		t.Fatalf("localized maintenance response = %d %q", response.Code, response.Body.String())
	}
	wantMessage := i18n.TranslateFormat("es", "error.maintenance_mode", map[string]string{
		"reason": i18n.Translate("es", "error.maintenance_database_failure"),
	})
	if body.Message != wantMessage {
		t.Fatalf("maintenance message = %q, want %q", body.Message, wantMessage)
	}

	healthResponse := healthResponse{
		Status: "maintenance",
		Maintenance: &maintenanceInfo{
			Reason: "database_connection", Message: "Database connection failed", Guidance: databaseMaintenanceGuidance(),
		},
	}
	healthRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz?lang=es", nil)
	healthRecorder := httptest.NewRecorder()
	writeHealthResponse(healthRecorder, healthRequest, healthResponse)
	var healthBody struct {
		Maintenance struct {
			Message  string   `json:"message"`
			Guidance []string `json:"guidance"`
		} `json:"maintenance"`
	}
	if json.Unmarshal(healthRecorder.Body.Bytes(), &healthBody) != nil || healthBody.Maintenance.Message != i18n.Translate("es", "error.maintenance_database_failure") {
		t.Fatalf("localized health maintenance message = %d %q", healthRecorder.Code, healthRecorder.Body.String())
	}
	if len(healthBody.Maintenance.Guidance) != 3 || healthBody.Maintenance.Guidance[0] != i18n.Translate("es", "error.maintenance_guidance_database_status") {
		t.Fatalf("localized health maintenance guidance = %#v", healthBody.Maintenance.Guidance)
	}
	if got := localizedMaintenanceMessage("fr", "Database integrity check failed"); got != i18n.Translate("fr", "error.maintenance_database_integrity_failure") {
		t.Fatalf("localized integrity maintenance message = %q", got)
	}
	integrityGuidance := databaseIntegrityMaintenanceGuidance()
	if len(integrityGuidance) != 2 || localizedMaintenanceGuidance("fr", integrityGuidance[0]) != i18n.Translate("fr", "error.maintenance_guidance_database_integrity_logs") || localizedMaintenanceGuidance("fr", integrityGuidance[1]) != i18n.Translate("fr", "error.maintenance_guidance_database_integrity_restore") {
		t.Fatalf("localized integrity maintenance guidance = %#v", integrityGuidance)
	}
	localizedHealth := healthResponseForRequest(context.Background(), &config.ServerConfig{}, "test", nil, "es")
	if localizedHealth.Project.Tagline != i18n.Translate("es", "page.about_lead") || localizedHealth.Project.Description != i18n.Translate("es", "page.about_body") {
		t.Fatalf("localized health project copy = %#v", localizedHealth.Project)
	}
}
