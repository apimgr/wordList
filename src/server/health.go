package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/wordList/src/backup"
	commonformat "github.com/apimgr/wordList/src/common/format"
	commonhttp "github.com/apimgr/wordList/src/common/httputil"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/health"
	"github.com/apimgr/wordList/src/mode"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/words"
)

type projectInfo struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

type buildInfo struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

type maintenanceInfo struct {
	Reason      string                `json:"reason"`
	Message     string                `json:"message"`
	Guidance    []string              `json:"guidance"`
	Since       string                `json:"since"`
	SelfHealing SelfHealingHealthInfo `json:"self_healing"`
}

// SelfHealingHealthInfo describes public-safe recovery counters.
type SelfHealingHealthInfo struct {
	Enabled     bool    `json:"enabled"`
	Exhausted   bool    `json:"exhausted"`
	Attempts    int     `json:"attempts"`
	LastAttempt *string `json:"last_attempt"`
	NextAttempt *string `json:"next_attempt"`
}

type torHealthInfo struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
}

type i2pHealthInfo struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	Provider string `json:"provider"`
}

type featureInfo struct {
	Database             cacheFeatureInfo `json:"database"`
	Tor                  torHealthInfo    `json:"tor"`
	I2P                  i2pHealthInfo    `json:"i2p"`
	Cache                cacheFeatureInfo `json:"cache"`
	GeoIP                string           `json:"geoip"`
	PassphraseGeneration bool             `json:"passphrase_generation"`
	WordList             bool             `json:"word_list"`
}

type cacheFeatureInfo struct {
	Fallback bool `json:"fallback"`
}

type extraCheck struct {
	Key      string
	Status   string
	Critical bool
}

type checksInfo struct {
	Database  string
	Cache     string
	Disk      string
	Scheduler string
	Tor       string
	I2P       string
	Extras    []extraCheck
}

func (checks checksInfo) MarshalJSON() ([]byte, error) {
	var output strings.Builder
	output.WriteByte('{')
	first := true
	write := func(key, value string) error {
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return err
		}
		encodedValue, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if !first {
			output.WriteByte(',')
		}
		first = false
		output.Write(encodedKey)
		output.WriteByte(':')
		output.Write(encodedValue)
		return nil
	}
	for _, check := range []struct{ key, value string }{{"database", checks.Database}, {"cache", checks.Cache}, {"disk", checks.Disk}, {"scheduler", checks.Scheduler}, {"tor", checks.Tor}, {"i2p", checks.I2P}} {
		if check.value == "" {
			continue
		}
		if err := write(check.key, check.value); err != nil {
			return nil, err
		}
	}
	for _, check := range checks.Extras {
		if err := write(check.Key, check.Status); err != nil {
			return nil, err
		}
	}
	output.WriteByte('}')
	return []byte(output.String()), nil
}

type statsInfo struct {
	RequestsTotal int64
	Requests24h   int64
	ActiveConns   int
	Extras        []struct {
		Key   string
		Value int64
	}
}

func (stats statsInfo) MarshalJSON() ([]byte, error) {
	var output strings.Builder
	output.WriteString(`{"requests_total":`)
	output.WriteString(strconv.FormatInt(max(stats.RequestsTotal, 0), 10))
	output.WriteString(`,"requests_24h":`)
	output.WriteString(strconv.FormatInt(max(stats.Requests24h, 0), 10))
	output.WriteString(`,"active_connections":`)
	output.WriteString(strconv.Itoa(max(stats.ActiveConns, 0)))
	for _, stat := range stats.Extras {
		key, err := json.Marshal(stat.Key)
		if err != nil {
			return nil, err
		}
		output.WriteByte(',')
		output.Write(key)
		output.WriteByte(':')
		output.WriteString(strconv.FormatInt(max(stat.Value, 0), 10))
	}
	output.WriteByte('}')
	return []byte(output.String()), nil
}

type healthResponse struct {
	Project         projectInfo      `json:"project"`
	Status          string           `json:"status"`
	PendingRestart  bool             `json:"pending_restart,omitempty"`
	RestartReason   []string         `json:"restart_reason,omitempty"`
	DegradedReasons []string         `json:"degraded_reasons,omitempty"`
	Maintenance     *maintenanceInfo `json:"maintenance,omitempty"`
	Version         string           `json:"version"`
	GoVersion       string           `json:"go_version"`
	Build           buildInfo        `json:"build"`
	Uptime          string           `json:"uptime"`
	uptimeDuration  time.Duration
	Mode            string      `json:"mode"`
	Timestamp       time.Time   `json:"timestamp"`
	Features        featureInfo `json:"features"`
	Checks          checksInfo  `json:"checks"`
	Stats           statsInfo   `json:"stats"`
}

// MaintenanceHealthState contains only fields safe to expose publicly.
type MaintenanceHealthState struct {
	Reason      string
	Message     string
	Guidance    []string
	Since       time.Time
	SelfHealing SelfHealingHealthInfo
	RetryAfter  time.Duration
	Readable    bool
}

var (
	healthStatsMu       sync.RWMutex
	healthStats         *health.StatsCollector
	schedulerProbe      atomic.Value
	shutdownStarted     atomic.Bool
	activeMaintenance   atomic.Pointer[MaintenanceHealthState]
	registeredChecks    sync.Map
	coreChecksMu        sync.RWMutex
	coreChecksSnapshot  checksInfo
	healthSnapshotBuild sync.Mutex
	healthSnapshotMu    sync.RWMutex
	healthSnapshot      healthSnapshotRecord
	healthRefreshMu     sync.RWMutex
	healthRefresh       func(context.Context)
)

type healthSnapshotRecord struct {
	config      *config.ServerConfig
	version     string
	store       *database.Store
	response    healthResponse
	initialized bool
}

// SetSchedulerHealthProbe installs the scheduler heartbeat check.
func SetSchedulerHealthProbe(probe func() bool) {
	if probe != nil {
		schedulerProbe.Store(probe)
	}
}

// normalizedI2PStatus maps provider lifecycle to the stable four-word public contract.
func normalizedI2PStatus(state string) string {
	switch state {
	case "starting", "building":
		return "starting"
	case "running":
		return "healthy"
	case "error":
		return "unavailable"
	default:
		return "disabled"
	}
}

// torLifecycleState maps the public status word to Tor's lifecycle value.
func torLifecycleState(status string) string {
	switch status {
	case "disabled", "starting":
		return status
	case "healthy":
		return "running"
	case "unavailable":
		return "error"
	default:
		return "disabled"
	}
}

// CheckCoreHealth verifies the primary database and embedded word list.
func CheckCoreHealth(ctx context.Context, store *database.Store) error {
	checks := coreHealthChecks(ctx, store)
	if checks.Database != "ok" {
		return fmt.Errorf("database health check failed")
	}
	if words.Count() == 0 {
		return fmt.Errorf("data_wordlist health check failed")
	}
	return nil
}

// SetShuttingDown marks the process as shutting down for health responses.
func SetShuttingDown(shuttingDown bool) {
	shutdownStarted.Store(shuttingDown)
	refreshCurrentHealthSnapshot(context.Background())
}

// SetMaintenanceHealth publishes only public-safe maintenance status fields.
func SetMaintenanceHealth(state *MaintenanceHealthState) {
	if state != nil && state.RetryAfter <= 0 {
		state.RetryAfter = 30 * time.Second
	}
	activeMaintenance.Store(state)
	refreshCurrentHealthSnapshot(context.Background())
}

// FlushHealthStats persists request counters in one bounded batch.
func FlushHealthStats(ctx context.Context) error {
	healthStatsMu.RLock()
	collector := healthStats
	healthStatsMu.RUnlock()
	if collector == nil {
		return nil
	}
	return collector.Flush(ctx, time.Now().UTC())
}

// RefreshHealthChecks re-runs registered dependency probes outside HTTP request handling.
func RefreshHealthChecks(ctx context.Context) {
	health.Refresh(ctx)
	refreshCurrentHealthSnapshot(ctx)
}

// RefreshCoreHealthChecks refreshes bounded probes outside request handling.
func RefreshCoreHealthChecks(ctx context.Context, store *database.Store) {
	snapshot := coreHealthChecks(ctx, store)
	coreChecksMu.Lock()
	coreChecksSnapshot = snapshot
	coreChecksMu.Unlock()
	refreshCurrentHealthSnapshot(ctx)
}

// RegisterHealthCheck registers a cached, public-safe dependency check.
func RegisterHealthCheck(key string, critical bool, enabled func() bool, probe func(context.Context) string) error {
	if _, loaded := registeredChecks.LoadOrStore(key, struct{}{}); loaded {
		return nil
	}
	if err := health.RegisterWhen(key, critical, enabled, probe); err != nil {
		registeredChecks.Delete(key)
		return err
	}
	return nil
}

// RegisterHealthStat registers a public-safe aggregate statistic.
func RegisterHealthStat(key string, value func() int64) error { return health.RegisterStat(key, value) }

func healthHandler(cfg *config.ServerConfig, version string, stores ...*database.Store) http.HandlerFunc {
	var store *database.Store
	if len(stores) > 0 {
		store = stores[0]
	}
	refresh := func(ctx context.Context) { refreshHealthSnapshot(ctx, cfg, version, store) }
	healthRefreshMu.Lock()
	healthRefresh = refresh
	healthRefreshMu.Unlock()
	refresh(context.Background())
	return func(w http.ResponseWriter, r *http.Request) {
		writeHealthResponse(w, r, healthResponseForRequest(r.Context(), cfg, version, store, i18n.LanguageFromRequest(r)))
	}
}

func refreshHealthSnapshot(ctx context.Context, cfg *config.ServerConfig, version string, store *database.Store) {
	healthSnapshotBuild.Lock()
	defer healthSnapshotBuild.Unlock()
	response := buildHealthResponse(ctx, cfg, version, store)
	healthSnapshotMu.Lock()
	healthSnapshot = healthSnapshotRecord{config: cfg, version: version, store: store, response: response, initialized: true}
	healthSnapshotMu.Unlock()
}

func refreshCurrentHealthSnapshot(ctx context.Context) {
	healthRefreshMu.RLock()
	refresh := healthRefresh
	healthRefreshMu.RUnlock()
	if refresh != nil {
		refresh(ctx)
	}
}

func healthResponseForRequest(ctx context.Context, cfg *config.ServerConfig, version string, store *database.Store, languages ...string) healthResponse {
	healthSnapshotMu.RLock()
	record := healthSnapshot
	healthSnapshotMu.RUnlock()
	if !record.initialized || record.config != cfg || record.version != version || record.store != store {
		refreshHealthSnapshot(ctx, cfg, version, store)
		healthSnapshotMu.RLock()
		record = healthSnapshot
		healthSnapshotMu.RUnlock()
	}
	response := record.response
	language := "en"
	if len(languages) > 0 && strings.TrimSpace(languages[0]) != "" {
		language = i18n.ResolveLanguage(languages[0], "")
	}
	siteConfig := cfg
	if siteConfig == nil {
		siteConfig = &config.ServerConfig{}
	}
	response.Project.Tagline = cfgSiteTagline(siteConfig, language)
	response.Project.Description = cfgSiteDescription(siteConfig, language)
	healthStatsMu.RLock()
	collector := healthStats
	healthStatsMu.RUnlock()
	if collector != nil {
		_, _, response.Stats.ActiveConns = collector.Snapshot(time.Now().UTC())
	}
	return response
}

func writeHealthResponse(w http.ResponseWriter, r *http.Request, response healthResponse) {
	response = localizedMaintenanceResponse(response, i18n.LanguageFromRequest(r))
	apiRoute := strings.HasPrefix(r.URL.Path, "/api/")
	accept := r.Header.Get("Accept")
	format := "json"
	if strings.HasSuffix(r.URL.Path, ".txt") {
		format = "text"
	} else if commonhttp.AcceptsExplicit(accept, "application/json") {
		format = "json"
	} else if commonhttp.AcceptsExplicit(accept, "text/plain") {
		format = "text"
	} else if !apiRoute && !commonhttp.AcceptsExplicit(accept, "application/json") && !commonhttp.AcceptsExplicit(accept, "text/html") && prefersPlainText(r) {
		format = "text"
	}
	if format == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(healthStatusCode(response.Status))
		if apiRoute {
			writeAPIHealthText(w, response)
		} else {
			writeFrontendHealthText(w, response, i18n.LanguageFromRequest(r), r)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(healthStatusCode(response.Status))
	writeJSON(w, response)
}

func buildHealthResponse(ctx context.Context, cfg *config.ServerConfig, version string, store *database.Store) healthResponse {
	now := time.Now().UTC().Truncate(time.Second)
	uptime := time.Since(serverStartedAt)
	if cfg == nil {
		cfg = &config.ServerConfig{}
	}
	healthConfig.Store(cfg)
	registerRuntimeHealthChecks(cfg)
	coreChecksMu.RLock()
	checks := coreChecksSnapshot
	coreChecksMu.RUnlock()
	torState := activeTorSnapshot()
	i2pState := activeI2PSnapshot()
	torStatus := torState.Status
	if !torState.Enabled {
		torStatus = "disabled"
	} else if torState.Running {
		torStatus = "healthy"
	}
	if torStatus != "disabled" && torStatus != "starting" && torStatus != "healthy" && torStatus != "unavailable" {
		torStatus = "disabled"
	}
	i2pStatus := normalizedI2PStatus(i2pState.Status)
	if torState.Enabled {
		if torStatus == "unavailable" {
			checks.Tor = "degraded"
		} else {
			checks.Tor = "ok"
		}
	}
	if i2pStatus != "disabled" {
		if i2pStatus == "unavailable" {
			checks.I2P = "degraded"
		} else {
			checks.I2P = "ok"
		}
	}
	for _, item := range health.Checks() {
		checks.Extras = append(checks.Extras, extraCheck{Key: item.Key, Status: item.Status, Critical: item.Critical})
	}
	if cfg.Secrets.DNSCredentialMigrationDegraded {
		checks.Extras = append(checks.Extras, extraCheck{Key: "configuration", Status: "degraded"})
	}
	if cfg.Secrets.SecretsUnreadable || cfg.Secrets.OperatorTokenInvalid {
		checks.Extras = append(checks.Extras, extraCheck{Key: "secrets", Status: "degraded"})
	}
	stats := statsInfo{}
	healthStatsMu.RLock()
	collector := healthStats
	healthStatsMu.RUnlock()
	if collector != nil {
		stats.RequestsTotal, stats.Requests24h, stats.ActiveConns = collector.Snapshot(now)
	}
	for _, item := range health.Stats() {
		stats.Extras = append(stats.Extras, struct {
			Key   string
			Value int64
		}{Key: item.Key, Value: item.Value})
	}
	features := featureInfo{
		Database: cacheFeatureInfo{Fallback: store != nil && store.DatabaseDegraded()},
		Tor:      torHealthInfo{Enabled: torState.Enabled, Running: torState.Enabled && torState.Running, State: torLifecycleState(torStatus), Status: torStatus},
		I2P:      i2pHealthInfo{Enabled: i2pStatus != "disabled", Running: i2pStatus == "healthy", State: safeI2PState(i2pState.Status), Status: i2pStatus, Provider: i2pState.Provider},
		Cache:    cacheFeatureInfo{Fallback: store != nil && store.RateLimitCacheFallback()},
		GeoIP:    "active", PassphraseGeneration: words.Count() > 0, WordList: words.Count() > 0,
	}
	if !cfg.Server.Tor.Expose || !torState.Running {
		features.Tor.Hostname = ""
	} else {
		features.Tor.Hostname = torState.Hostname
	}
	if features.I2P.Enabled && cfg.Server.I2P.Expose && features.I2P.Running {
		features.I2P.Hostname = i2pState.Address
	}
	if !features.I2P.Enabled {
		features.I2P.State, features.I2P.Status, features.I2P.Provider = "disabled", "disabled", "none"
	}
	status := overallHealthStatus(checks, features, cfg, configPending(cfg))
	pending := configPending(cfg)
	response := healthResponse{
		Project: projectInfo{Name: cfgSiteTitle(cfg), Tagline: cfgSiteTagline(cfg, "en"), Description: cfgSiteDescription(cfg, "en")},
		Status:  status, PendingRestart: pending, RestartReason: configRestartSettings(cfg),
		Version: version, GoVersion: runtime.Version(), Build: buildInfo{Commit: buildCommit, Date: normalizedBuildDate(buildDate)},
		Uptime: compactUptime(uptime), uptimeDuration: uptime, Mode: cfg.Server.Mode, Timestamp: now,
		Features: features, Checks: checks, Stats: stats,
	}
	if response.Mode == "" {
		response.Mode = mode.GetAppMode().String()
	}
	if pending && status == "healthy" {
		response.Status = "restart_required"
	}
	if response.Status == "degraded" {
		if cfg.Secrets.OperatorTokenInvalid {
			response.DegradedReasons = append(response.DegradedReasons, "server_token_invalid")
		}
		if cfg.Secrets.SecretsUnreadable {
			response.DegradedReasons = append(response.DegradedReasons, "secrets_unreadable")
		}
	}
	if state := activeMaintenance.Load(); state != nil {
		response.Maintenance = &maintenanceInfo{Reason: state.Reason, Message: state.Message, Guidance: append([]string(nil), state.Guidance...), Since: state.Since.UTC().Format(time.RFC3339), SelfHealing: state.SelfHealing}
		response.Status = "maintenance"
	}
	if shutdownStarted.Load() {
		response.Status = "shutting_down"
	}
	return response
}

func coreHealthChecks(ctx context.Context, store *database.Store) checksInfo {
	databaseStatus := "error"
	dbCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	if store != nil && store.DatabaseDegraded() {
		databaseStatus = "degraded"
	} else if store != nil && store.Probe(dbCtx) == nil {
		databaseStatus = "ok"
	}
	cancel()
	cacheStatus := "ok"
	cacheCtx, cancel := context.WithTimeout(ctx, time.Second)
	if store != nil && store.RateLimitCacheConfigured() {
		if err := store.ProbeRateLimitCache(cacheCtx); err != nil && !store.RateLimitCacheFallback() {
			cacheStatus = "degraded"
		}
	}
	cancel()
	diskStatus := checkDiskHealth()
	schedulerStatus := "error"
	if value := schedulerProbe.Load(); value != nil {
		if probe, ok := value.(func() bool); ok && probe() {
			schedulerStatus = "ok"
		}
	}
	return checksInfo{Database: databaseStatus, Cache: cacheStatus, Disk: diskStatus, Scheduler: schedulerStatus}
}

func checkDiskHealth() string {
	probe, err := os.CreateTemp(paths.DataDir(), ".healthz-probe-*")
	if err != nil {
		return "error"
	}
	name := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(name)
		return "error"
	}
	if err := os.Remove(name); err != nil {
		return "error"
	}
	_, free, err := backup.VolumeStats(paths.DataDir())
	if err != nil || free < 64<<20 {
		return "error"
	}
	return "ok"
}

func overallHealthStatus(checks checksInfo, features featureInfo, cfg *config.ServerConfig, pending bool) string {
	if shutdownStarted.Load() {
		return "shutting_down"
	}
	if activeMaintenance.Load() != nil {
		return "maintenance"
	}
	if checks.Database == "error" || checks.Disk == "error" {
		return "unhealthy"
	}
	if checks.Database == "degraded" {
		return "degraded"
	}
	critical := false
	for _, entry := range checks.Extras {
		if entry.Status == "error" && entry.Critical {
			critical = true
		}
	}
	if critical {
		return "unhealthy"
	}
	if checks.Cache == "error" || checks.Scheduler == "error" || checks.Tor == "degraded" || checks.I2P == "degraded" {
		return "degraded"
	}
	for _, item := range checks.Extras {
		if item.Status != "ok" {
			return "degraded"
		}
	}
	if features.Tor.Enabled && features.Tor.Status == "unavailable" || features.I2P.Enabled && features.I2P.Status == "unavailable" {
		return "degraded"
	}
	if pending || configPending(cfg) {
		return "restart_required"
	}
	return "healthy"
}

func healthStatusCode(status string) int {
	if status == "unhealthy" || status == "maintenance" || status == "shutting_down" {
		return http.StatusServiceUnavailable
	}
	return http.StatusOK
}

func compactUptime(duration time.Duration) string {
	seconds := int64(duration.Seconds())
	if seconds < 60 {
		return fmt.Sprintf("%ds", max(seconds, 0))
	}
	minutes := seconds / 60
	days, hours := minutes/1440, minutes%1440/60
	minutes %= 60
	parts := make([]string, 0, 3)
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	return strings.Join(parts, " ")
}

func normalizedBuildDate(value string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return parsed.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func safeI2PState(value string) string {
	switch value {
	case "no_provider", "starting", "building", "running", "error":
		return value
	default:
		return "disabled"
	}
}

func configPending(cfg *config.ServerConfig) bool { return cfg != nil && cfg.PendingRestart() }
func configRestartSettings(cfg *config.ServerConfig) []string {
	if cfg == nil {
		return nil
	}
	return cfg.RestartSettings()
}

func writeAPIHealthText(writer io.Writer, response healthResponse) {
	_, _ = fmt.Fprintf(writer, "project.name: %s\nproject.tagline: %s\nproject.description: %s\nstatus: %s\n", response.Project.Name, response.Project.Tagline, response.Project.Description, response.Status)
	if len(response.DegradedReasons) > 0 {
		_, _ = fmt.Fprintf(writer, "degraded_reasons: %s\n", strings.Join(response.DegradedReasons, ", "))
	}
	if response.PendingRestart {
		_, _ = fmt.Fprintf(writer, "pending_restart: true\nrestart_reason: %s\n", strings.Join(response.RestartReason, ","))
	}
	if response.Maintenance != nil {
		_, _ = fmt.Fprintf(writer, "maintenance.reason: %s\nmaintenance.message: %s\nmaintenance.since: %s\nmaintenance.self_healing.enabled: %t\nmaintenance.self_healing.exhausted: %t\nmaintenance.self_healing.attempts: %d\n", response.Maintenance.Reason, response.Maintenance.Message, response.Maintenance.Since, response.Maintenance.SelfHealing.Enabled, response.Maintenance.SelfHealing.Exhausted, response.Maintenance.SelfHealing.Attempts)
		for index, guidance := range response.Maintenance.Guidance {
			_, _ = fmt.Fprintf(writer, "maintenance.guidance.%d: %s\n", index+1, guidance)
		}
		if response.Maintenance.SelfHealing.LastAttempt == nil {
			_, _ = io.WriteString(writer, "maintenance.self_healing.last_attempt: null\n")
		} else {
			_, _ = fmt.Fprintf(writer, "maintenance.self_healing.last_attempt: %s\n", *response.Maintenance.SelfHealing.LastAttempt)
		}
		if response.Maintenance.SelfHealing.NextAttempt == nil {
			_, _ = io.WriteString(writer, "maintenance.self_healing.next_attempt: null\n")
		} else {
			_, _ = fmt.Fprintf(writer, "maintenance.self_healing.next_attempt: %s\n", *response.Maintenance.SelfHealing.NextAttempt)
		}
	}
	_, _ = fmt.Fprintf(writer, "version: %s\ngo_version: %s\nbuild.commit: %s\nbuild.date: %s\nuptime: %s\nmode: %s\ntimestamp: %s\n", response.Version, response.GoVersion, response.Build.Commit, response.Build.Date, response.Uptime, response.Mode, response.Timestamp.Format(time.RFC3339))
	writeFeatureText(writer, response.Features)
	writeCheckText(writer, response.Checks)
	_, _ = fmt.Fprintf(writer, "stats.requests_total: %d\nstats.requests_24h: %d\nstats.active_connections: %d\n", response.Stats.RequestsTotal, response.Stats.Requests24h, response.Stats.ActiveConns)
	for _, stat := range response.Stats.Extras {
		_, _ = fmt.Fprintf(writer, "stats.%s: %d\n", stat.Key, stat.Value)
	}
}

func writeFrontendHealthText(writer io.Writer, response healthResponse, lang string, request *http.Request) {
	label := func(key string) string { return i18n.Translate(lang, "health.frontend."+key) }
	_, _ = fmt.Fprintf(writer, "%s - %s\n\n%s: %s\n%s: %s\n%s: %s (%s)\n%s: %s\n%s: %s\n%s: %s\n%s: %s\n\n", response.Project.Name, response.Project.Tagline, label("status"), healthStateLabel(lang, response.Status), label("version"), response.Version, label("build"), response.Build.Commit, humanHealthTimestamp(response.Build.Date, lang, request), label("go"), response.GoVersion, label("uptime"), commonformat.Duration(time.Since(serverStartedAt), lang), label("mode"), response.Mode, label("checked"), formatTimeForRequest(request, response.Timestamp, lang))
	for _, reason := range response.DegradedReasons {
		_, _ = fmt.Fprintf(writer, "  %s\n", i18n.Translate(lang, "health.degraded_reason."+reason))
	}
	_, _ = fmt.Fprintf(writer, "%s\n", label("features"))
	writeFrontendFeatures(writer, response.Features, lang)
	_, _ = fmt.Fprintf(writer, "\n%s\n", label("checks"))
	writeFrontendChecks(writer, response.Checks, lang)
	_, _ = fmt.Fprintf(writer, "\n%s\n", label("statistics"))
	_, _ = fmt.Fprintf(writer, "  %s: %s\n  %s: %s\n  %s: %s\n", healthStatLabel(lang, "requests_total"), commonformat.Count(response.Stats.RequestsTotal, lang), healthStatLabel(lang, "requests_24h"), commonformat.Count(response.Stats.Requests24h, lang), healthStatLabel(lang, "active_connections"), commonformat.Count(int64(response.Stats.ActiveConns), lang))
	for _, stat := range response.Stats.Extras {
		_, _ = fmt.Fprintf(writer, "  %s: %s\n", healthStatLabel(lang, stat.Key), commonformat.Count(stat.Value, lang))
	}
}

func writeFeatureText(writer io.Writer, features featureInfo) {
	_, _ = fmt.Fprintf(writer, "features.tor: %s", features.Tor.Status)
	if features.Tor.Hostname != "" {
		_, _ = fmt.Fprintf(writer, " %s", features.Tor.Hostname)
	}
	_, _ = fmt.Fprintln(writer)
	_, _ = fmt.Fprintf(writer, "features.i2p: %s", features.I2P.Status)
	if features.I2P.Hostname != "" {
		_, _ = fmt.Fprintf(writer, " %s", features.I2P.Hostname)
	}
	if features.I2P.Provider != "" {
		_, _ = fmt.Fprintf(writer, " provider=%s state=%s", features.I2P.Provider, features.I2P.State)
	}
	_, _ = fmt.Fprintf(writer, "\nfeatures.database.fallback: %t\nfeatures.cache.fallback: %t\nfeatures.geoip: %s\nfeatures.passphrase_generation: %t\nfeatures.word_list: %t\n", features.Database.Fallback, features.Cache.Fallback, features.GeoIP, features.PassphraseGeneration, features.WordList)
}

func writeCheckText(writer io.Writer, checks checksInfo) {
	for _, check := range checkValues(checks) {
		_, _ = fmt.Fprintf(writer, "checks.%s: %s\n", check.Key, check.Status)
	}
}

func writeFrontendFeatures(writer io.Writer, features featureInfo, lang string) {
	for _, feature := range []struct{ key, status, address string }{
		{"tor", features.Tor.Status, features.Tor.Hostname}, {"i2p", features.I2P.Status, features.I2P.Hostname},
		{"cache.fallback", boolText(features.Cache.Fallback), ""}, {"geoip", features.GeoIP, ""}, {"passphrase_generation", boolText(features.PassphraseGeneration), ""}, {"word_list", boolText(features.WordList), ""},
	} {
		label := i18n.Translate(lang, "health.feature."+feature.key)
		status := i18n.Translate(lang, "health.feature_state."+feature.status)
		_, _ = fmt.Fprintf(writer, "  %s: %s", label, status)
		if feature.address != "" {
			_, _ = fmt.Fprintf(writer, " - %s", feature.address)
		}
		_, _ = fmt.Fprintln(writer)
	}
}

func writeFrontendChecks(writer io.Writer, checks checksInfo, lang string) {
	for _, check := range checkValues(checks) {
		status := i18n.Translate(lang, "health.check_status."+check.Status)
		_, _ = fmt.Fprintf(writer, "  %s: %s\n", healthCheckLabel(lang, check.Key), status)
	}
}

func checkValues(checks checksInfo) []extraCheck {
	result := make([]extraCheck, 0, 6+len(checks.Extras))
	for _, check := range []extraCheck{
		{Key: "database", Status: checks.Database},
		{Key: "cache", Status: checks.Cache},
		{Key: "disk", Status: checks.Disk},
		{Key: "scheduler", Status: checks.Scheduler},
		{Key: "tor", Status: checks.Tor},
		{Key: "i2p", Status: checks.I2P},
	} {
		if check.Status != "" {
			result = append(result, check)
		}
	}
	return append(result, checks.Extras...)
}

func humanHealthTimestamp(value, lang string, request *http.Request) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return formatTimeForRequest(request, parsed, lang)
}

func boolText(value bool) string {
	if value {
		return "enabled"
	}
	return "disabled"
}

func healthStatLabel(lang, key string) string {
	label := i18n.Translate(lang, "health.stat."+key)
	if label == "health.stat."+key {
		return i18n.TranslateFormat(lang, "health.stat.unknown", map[string]string{"key": key})
	}
	return label
}

func init() {
	if err := health.Register("data_wordlist", true, func(context.Context) string {
		if words.Count() == 0 {
			return "error"
		}
		return "ok"
	}); err != nil {
		log.Printf("health dataset registration failed key=%q", "data_wordlist")
	}
	if err := health.RegisterStat("words_total", func() int64 { return int64(words.Count()) }); err != nil {
		log.Printf("health statistic registration failed key=%q", "words_total")
	}
	for _, check := range []struct{ key, file string }{
		{key: "geoip_asn", file: "origin-asn.mmdb"},
		{key: "geoip_country", file: "user-country.mmdb"},
		{key: "geoip_city_ipv4", file: "dbip-city-ipv4.mmdb"},
		{key: "geoip_city_ipv6", file: "dbip-city-ipv6.mmdb"},
	} {
		if err := RegisterHealthCheck(check.key, false, nil, geoIPCheck(check.file)); err != nil {
			log.Printf("health dataset registration failed key=%q err=%v", check.key, err)
		}
	}
}

var healthConfig atomic.Pointer[config.ServerConfig]

func currentHealthConfig() *config.ServerConfig {
	if cfg := healthConfig.Load(); cfg != nil {
		return cfg
	}
	return &config.ServerConfig{}
}

func configuredHealthFeature(enabled func(*config.ServerConfig) bool) bool {
	cfg := currentHealthConfig()
	cfg.ReadLock()
	defer cfg.ReadUnlock()
	return enabled(cfg)
}

func registerRuntimeHealthChecks(cfg *config.ServerConfig) {
	blocklistIDs := []string{"firehol_level1"}
	for _, source := range cfg.Server.Security.Blocklists.ExtraSources {
		blocklistIDs = append(blocklistIDs, source.ID)
	}
	if manager := blocklistManager(); manager != nil {
		for _, source := range manager.Sources() {
			blocklistIDs = append(blocklistIDs, source.ID)
		}
	}
	seen := make(map[string]bool)
	for _, id := range blocklistIDs {
		key := "blocklist_" + id
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if err := RegisterHealthCheck(key, false, blocklistSourceEnabled(id), blocklistSourceCheck(id)); err != nil {
			log.Printf("health blocklist registration failed key=%q", key)
		}
	}
	if err := RegisterHealthCheck("cve_nvd", false, nil, cveSourceCheck("cve_nvd")); err != nil {
		log.Printf("health dataset registration failed key=%q", "cve_nvd")
	}
	if err := RegisterHealthCheck("trivy_db", false, func() bool {
		return configuredHealthFeature(func(current *config.ServerConfig) bool { return current.Data.Trivy.Enabled })
	}, cveSourceCheck("trivy_db")); err != nil {
		log.Printf("health dataset registration failed key=%q", "trivy_db")
	}
}

func blocklistSourceEnabled(id string) func() bool {
	return func() bool {
		cfg := currentHealthConfig()
		cfg.ReadLock()
		defer cfg.ReadUnlock()
		if !cfg.Server.Security.Blocklists.Enabled {
			return false
		}
		if id == "firehol_level1" {
			return true
		}
		for _, source := range cfg.Server.Security.Blocklists.ExtraSources {
			if source.ID == id {
				return source.Enabled
			}
		}
		if manager := blocklistManager(); manager != nil {
			for _, source := range manager.Status() {
				if source.ID == id {
					return source.Enabled
				}
			}
		}
		return false
	}
}

func blocklistSourceCheck(id string) func(context.Context) string {
	return func(context.Context) string {
		manager := blocklistManager()
		if manager == nil {
			return "error"
		}
		for _, status := range manager.Status() {
			if status.ID != id || !status.Enabled {
				continue
			}
			if !status.Available {
				return "error"
			}
			if status.Degraded || status.Stale {
				return "degraded"
			}
			return "ok"
		}
		return "error"
	}
}

func cveSourceCheck(name string) func(context.Context) string {
	return func(context.Context) string {
		manager := cveManager()
		if manager == nil {
			return "error"
		}
		for _, status := range manager.Health() {
			if status.Name == name {
				switch status.Status {
				case "ok", "degraded", "error":
					return status.Status
				default:
					return "error"
				}
			}
		}
		return "error"
	}
}

func geoIPCheck(databaseName string) func(context.Context) string {
	return func(context.Context) string {
		manager := geoIPManager()
		if manager == nil {
			return "degraded"
		}
		for _, status := range manager.Status() {
			if string(status.Database) == databaseName {
				if !status.Available {
					return "degraded"
				}
				if status.Degraded {
					return "degraded"
				}
				return "ok"
			}
		}
		return "degraded"
	}
}
