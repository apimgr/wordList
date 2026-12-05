package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/maintenance"
)

// MaintenanceOptions controls bounded retry pacing. A zero maximum retries forever.
type MaintenanceOptions struct {
	RetryInterval   time.Duration
	MaxAttempts     int
	Cleanup         func(context.Context) error
	FilesystemProbe func(context.Context) error
}

// MaintenanceMonitor watches a critical dependency and publishes maintenance state
// while it is unavailable. The database probe also exercises both read and write handles.
type MaintenanceMonitor struct {
	store   *database.Store
	options MaintenanceOptions
	onState func(reason string, recovered bool, elapsed time.Duration, attempts int)
	mu      sync.Mutex
	probeMu sync.Mutex
	state   *MaintenanceHealthState
}

// NewMaintenanceMonitor creates the process-wide critical dependency monitor.
func NewMaintenanceMonitor(store *database.Store, options MaintenanceOptions, onState func(reason string, recovered bool, elapsed time.Duration, attempts int)) *MaintenanceMonitor {
	options = normalizedMaintenanceOptions(options)
	return &MaintenanceMonitor{store: store, options: options, onState: onState}
}

func normalizedMaintenanceOptions(options MaintenanceOptions) MaintenanceOptions {
	if options.RetryInterval <= 0 {
		options.RetryInterval = 30 * time.Second
	}
	if options.MaxAttempts < 0 {
		options.MaxAttempts = 0
	}
	return options
}

// Reconfigure updates retry policy and probes without resetting an active recovery count.
func (monitor *MaintenanceMonitor) Reconfigure(options MaintenanceOptions) {
	if monitor == nil {
		return
	}
	monitor.mu.Lock()
	monitor.options = normalizedMaintenanceOptions(options)
	monitor.mu.Unlock()
}

// Start probes immediately and then retries an unavailable database at the configured interval.
func (monitor *MaintenanceMonitor) Start(ctx context.Context) {
	if monitor == nil {
		return
	}
	go func() {
		monitor.probe(ctx)
		for {
			monitor.mu.Lock()
			interval := monitor.options.RetryInterval
			monitor.mu.Unlock()
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				monitor.probe(ctx)
			}
		}
	}()
}

// Check runs one bounded maintenance probe for the built-in database scheduler task.
func (monitor *MaintenanceMonitor) Check(ctx context.Context) {
	if monitor != nil {
		monitor.probe(ctx)
	}
}

func (monitor *MaintenanceMonitor) probe(ctx context.Context) {
	if !monitor.probeMu.TryLock() {
		return
	}
	defer monitor.probeMu.Unlock()
	monitor.mu.Lock()
	exhausted := monitor.state != nil && monitor.state.SelfHealing.Exhausted
	inMaintenance := monitor.state != nil
	options := monitor.options
	monitor.mu.Unlock()
	if exhausted {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	databaseErr := errors.New("database store is unavailable")
	integrityFailure := false
	var integrityAnomaly *database.IntegrityAnomaly
	if monitor.store != nil {
		if pending := monitor.store.CurrentIntegrityAnomaly(); pending != nil && !inMaintenance {
			integrityAnomaly = pending
			integrityFailure = true
			databaseErr = pending
		} else {
			databaseErr = monitor.store.Probe(probeCtx)
			if databaseErr == nil {
				if err := monitor.store.CheckIntegrity(probeCtx); err != nil {
					databaseErr = err
					if errors.As(err, &integrityAnomaly) {
						integrityFailure = true
						log.Printf("ERROR maintenance: database integrity anomaly detected: %s", integrityAnomaly.Error())
					}
				} else {
					probeName := "maintenance_probe_" + strconv.FormatInt(time.Now().UnixNano(), 10)
					databaseErr = monitor.store.Write(probeCtx, func(tx *sql.Tx) error {
						if _, err := tx.ExecContext(probeCtx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?)`, probeName, "probe", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
							return err
						}
						_, err := tx.ExecContext(probeCtx, `DELETE FROM app_secrets WHERE name=?`, probeName)
						return err
					})
				}
			}
		}
		if !integrityFailure && errors.As(databaseErr, &integrityAnomaly) {
			integrityFailure = true
		}
	}
	filesystemErr := error(nil)
	if options.FilesystemProbe != nil {
		filesystemErr = options.FilesystemProbe(probeCtx)
	}
	err := errors.Join(databaseErr, filesystemErr)
	if err != nil && options.Cleanup != nil {
		if cleanupErr := options.Cleanup(probeCtx); cleanupErr != nil {
			log.Printf("WARN maintenance: storage cleanup failed: %v", cleanupErr)
		}
	}
	if filesystemErr != nil {
		log.Printf("WARN maintenance: filesystem probe failed: %s", filesystemErr.Error())
	}
	cancel()

	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	if err == nil {
		if monitor.state != nil {
			if monitor.state.SelfHealing.Exhausted {
				return
			}
			previous := monitor.state
			elapsed := time.Since(previous.Since)
			attempts := previous.SelfHealing.Attempts
			log.Printf("maintenance: critical dependencies recovered after %s; exiting read-only mode", elapsed.Round(time.Second))
			monitor.state = nil
			SetMaintenanceHealth(nil)
			RecordAudit(audit.Event{Event: "server.maintenance_exited", Category: "server", Severity: "info", Actor: audit.Actor{Type: "system"}, Result: "success", Source: "scheduler", Details: map[string]any{"reason": previous.Reason, "duration_seconds": int64(elapsed.Seconds()), "attempts": attempts}})
			if monitor.onState != nil {
				monitor.onState(previous.Reason, true, elapsed, attempts)
			}
		}
		return
	}
	if monitor.state != nil && monitor.state.SelfHealing.Exhausted {
		return
	}
	entered := monitor.state == nil
	integrityEntry := false
	if entered {
		now := time.Now().UTC()
		reason, message, guidance := "database_connection", "Database connection failed", databaseMaintenanceGuidance()
		if integrityFailure {
			reason, message, guidance = "database_integrity", "Database integrity check failed", databaseIntegrityMaintenanceGuidance()
		} else if databaseErr == nil && filesystemErr != nil {
			reason, guidance = maintenance.FailureReason(filesystemErr), filesystemMaintenanceGuidance()
			if reason == "filesystem_read" {
				message = "A required filesystem file is unreadable"
			} else {
				message = "A required filesystem path is unavailable"
			}
		}
		if filesystemErr != nil && databaseErr != nil {
			guidance = append(guidance, filesystemMaintenanceGuidance()...)
		}
		monitor.state = &MaintenanceHealthState{Reason: reason, Message: message, Guidance: guidance, Since: now, RetryAfter: options.RetryInterval, Readable: databaseErr == nil}
		integrityEntry = integrityFailure && integrityAnomaly != nil
		log.Printf("ERROR maintenance: critical dependency failed; entering maintenance mode (reason=%s)", reason)
		for _, action := range guidance {
			log.Printf("maintenance guidance: %s", action)
		}
		RecordAudit(audit.Event{Event: "server.maintenance_entered", Category: "server", Severity: "error", Actor: audit.Actor{Type: "system"}, Result: "failure", Source: "scheduler", Reason: reason, Details: map[string]any{"reason": reason}})
	} else if integrityFailure && monitor.state.Reason != "database_integrity" {
		monitor.state.Reason = "database_integrity"
		monitor.state.Message = "Database integrity check failed"
		monitor.state.Guidance = databaseIntegrityMaintenanceGuidance()
		if filesystemErr != nil {
			monitor.state.Guidance = append(monitor.state.Guidance, filesystemMaintenanceGuidance()...)
		}
		monitor.state.Readable = false
		integrityEntry = integrityAnomaly != nil
		log.Printf("ERROR maintenance: database integrity failure detected while another maintenance condition was active")
	}
	if integrityEntry {
		RecordDatabaseAnomaly(integrityAnomaly, "scheduler")
	}
	state := *monitor.state
	state.RetryAfter = options.RetryInterval
	state.SelfHealing.Attempts++
	last := time.Now().UTC().Format(time.RFC3339)
	state.SelfHealing.LastAttempt = &last
	state.SelfHealing.Enabled = options.MaxAttempts == 0 || state.SelfHealing.Attempts < options.MaxAttempts
	state.SelfHealing.Exhausted = !state.SelfHealing.Enabled
	if state.SelfHealing.Enabled {
		next := time.Now().UTC().Add(options.RetryInterval).Format(time.RFC3339)
		state.SelfHealing.NextAttempt = &next
	} else {
		state.SelfHealing.NextAttempt = nil
		log.Printf("ERROR maintenance: self-healing exhausted after %d attempts; operator action and service restart are required", state.SelfHealing.Attempts)
		RecordAudit(audit.Event{Event: "server.self_healing_exhausted", Category: "server", Severity: "critical", Actor: audit.Actor{Type: "system"}, Result: "failure", Source: "scheduler", Reason: state.Reason, Details: map[string]any{"reason": state.Reason, "attempts": state.SelfHealing.Attempts}})
	}
	monitor.state = &state
	SetMaintenanceHealth(&state)
	log.Printf("ERROR maintenance: retrying critical dependency recovery (attempt=%d reason=%s)", state.SelfHealing.Attempts, state.Reason)
	if entered && monitor.onState != nil {
		monitor.onState(state.Reason, false, time.Since(state.Since), state.SelfHealing.Attempts)
	}
	if integrityEntry && !entered && monitor.onState != nil {
		monitor.onState(state.Reason, false, time.Since(state.Since), state.SelfHealing.Attempts)
	}
	if state.SelfHealing.Exhausted && monitor.onState != nil {
		monitor.onState("self_healing_exhausted", false, time.Since(state.Since), state.SelfHealing.Attempts)
	}
}

func databaseMaintenanceGuidance() []string {
	return []string{
		"Run `wordList db status` and inspect the server log for database errors.",
		"Verify the configured SQLite path is readable and writable, or verify the remote database host and credentials.",
		"Check available disk space and the ownership and permissions of the database directory.",
	}
}

func databaseIntegrityMaintenanceGuidance() []string {
	return []string{
		"Inspect the database integrity and foreign-key check failure in the server logs.",
		"Review and restore the database from a verified backup before returning it to service.",
	}
}

// DatabaseIntegrityMaintenanceGuidance returns operator actions for an integrity anomaly.
func DatabaseIntegrityMaintenanceGuidance() []string {
	return databaseIntegrityMaintenanceGuidance()
}

// RecordDatabaseAnomaly writes a sanitized critical event and applies alert switches.
func RecordDatabaseAnomaly(anomaly *database.IntegrityAnomaly, source string) {
	if anomaly == nil {
		return
	}
	RecordAudit(audit.Event{
		Event: "security.database_anomaly", Category: "security", Severity: "critical",
		Actor: audit.Actor{Type: "system"}, Result: "failure", Source: source,
		Details: map[string]any{"check": anomaly.Check, "table": anomaly.Table, "parent": anomaly.Parent, "count": anomaly.Count},
	})
	sendSecurityAlert(SecurityAlert{Event: "Database integrity anomaly", Details: anomaly.Error()})
}

func filesystemMaintenanceGuidance() []string {
	return []string{
		"Check free space with `df -h` and inspect the reported path with `stat`.",
		"Verify the service account owns the required directory and has the configured private permissions.",
		"Check whether the filesystem is mounted read-only and review system security policy logs.",
	}
}

func localizedMaintenanceMessage(language, message string) string {
	key := "error.maintenance_filesystem_unavailable"
	switch message {
	case "Database connection failed":
		key = "error.maintenance_database_failure"
	case "Database integrity check failed":
		key = "error.maintenance_database_integrity_failure"
	case "A required filesystem file is unreadable":
		key = "error.maintenance_filesystem_read"
	case "A required filesystem path is unavailable":
		key = "error.maintenance_filesystem_unavailable"
	}
	return i18n.Translate(language, key)
}

func localizedMaintenanceGuidance(language, guidance string) string {
	key := "error.maintenance_filesystem_unavailable"
	switch guidance {
	case "Run `wordList db status` and inspect the server log for database errors.":
		key = "error.maintenance_guidance_database_status"
	case "Verify the configured SQLite path is readable and writable, or verify the remote database host and credentials.":
		key = "error.maintenance_guidance_database_storage"
	case "Check available disk space and the ownership and permissions of the database directory.":
		key = "error.maintenance_guidance_database_disk"
	case "Inspect the database integrity and foreign-key check failure in the server logs.":
		key = "error.maintenance_guidance_database_integrity_logs"
	case "Review and restore the database from a verified backup before returning it to service.":
		key = "error.maintenance_guidance_database_integrity_restore"
	case "Check free space with `df -h` and inspect the reported path with `stat`.":
		key = "error.maintenance_guidance_filesystem_space"
	case "Verify the service account owns the required directory and has the configured private permissions.":
		key = "error.maintenance_guidance_filesystem_permissions"
	case "Check whether the filesystem is mounted read-only and review system security policy logs.":
		key = "error.maintenance_guidance_filesystem_mount"
	}
	return i18n.Translate(language, key)
}

func localizedMaintenanceResponse(response healthResponse, language string) healthResponse {
	if response.Maintenance == nil {
		return response
	}
	maintenance := *response.Maintenance
	maintenance.Message = localizedMaintenanceMessage(language, maintenance.Message)
	maintenance.Guidance = append([]string(nil), maintenance.Guidance...)
	for index, guidance := range maintenance.Guidance {
		maintenance.Guidance[index] = localizedMaintenanceGuidance(language, guidance)
	}
	response.Maintenance = &maintenance
	return response
}

// MaintenanceMiddleware rejects writes while a critical failure is active and
// keeps the health endpoints available for recovery guidance.
func MaintenanceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := activeMaintenance.Load()
		if state == nil || isHealthRequest(r.URL.Path) || state.Readable && isReadMethod(r.Method) || isCachedReadMaintenanceRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if state.SelfHealing.Enabled {
			retryAfter := state.RetryAfter
			if retryAfter <= 0 {
				retryAfter = 30 * time.Second
			}
			seconds := int((retryAfter + time.Second - 1) / time.Second)
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
		}
		w.Header().Set("X-Maintenance-Mode", "true")
		w.Header().Set("X-Maintenance-Reason", state.Reason)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		language := i18n.LanguageFromRequest(r)
		maintenanceMessage := localizedMaintenanceMessage(language, state.Message)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":      false,
			"error":   "MAINTENANCE",
			"message": i18n.TranslateFormat(language, "error.maintenance_mode", map[string]string{"reason": maintenanceMessage}),
			"details": map[string]any{"reason": state.Reason, "self_healing": state.SelfHealing.Enabled},
		})
	})
}

func databaseSyncMiddleware(store *database.Store) func(http.Handler) http.Handler {
	return databaseSyncHandler(func() bool { return store != nil && store.DatabaseSyncing() })
}

func databaseSyncHandler(isSyncing func() bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isSyncing == nil || !isSyncing() || isReadMethod(r.Method) || isHealthRequest(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Retry-After", "5")
			w.Header().Set("X-Maintenance-Mode", "true")
			w.Header().Set("X-Maintenance-Reason", "database_sync")
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			language := i18n.LanguageFromRequest(r)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "MAINTENANCE", "message": i18n.TranslateFormat(language, "error.maintenance_mode", map[string]string{"reason": "database synchronization"}), "details": map[string]any{"reason": "database_sync", "self_healing": false}})
		})
	}
}

func isCachedReadMaintenanceRequest(r *http.Request) bool {
	state := activeMaintenance.Load()
	return state != nil && state.Reason == "database_connection" && isReadMethod(r.Method) && maintenanceCachedReadAllowed(r.URL.Path)
}

func isReadMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func maintenanceCachedReadAllowed(path string) bool {
	apiPath := path
	for _, apiVersion := range []string{"v1", "v2"} {
		prefix := "/api/" + apiVersion
		if path == prefix || path == prefix+"/" {
			return true
		}
		if strings.HasPrefix(path, prefix+"/") {
			apiPath = strings.TrimPrefix(path, prefix)
			break
		}
	}
	for _, prefix := range []string{
		"/static/", "/locales/", "/random", "/passphrase", "/search/", "/words",
		"/dice/", "/letters/", "/lengths/",
	} {
		if strings.HasPrefix(apiPath, prefix) {
			return true
		}
	}
	switch apiPath {
	case "/", "/robots.txt", "/sitemap.xml", "/feed.xml", "/rss.xml", "/llms.txt", "/.well-known/llms.txt",
		"/manifest.json", "/sw.js", "/api/swagger", "/api/graphql",
		"/server/about", "/server/help", "/server/help/mcp", "/server/privacy", "/server/terms", "/server/swagger",
		"/server/about/", "/server/help/", "/server/help/mcp/", "/server/privacy/", "/server/terms/", "/server/swagger/":
		return true
	default:
		return false
	}
}

func isHealthRequest(path string) bool {
	return path == "/healthz" || path == "/api/healthz" || strings.HasSuffix(path, "/server/healthz")
}
