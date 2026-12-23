package config

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/paths"
	"gopkg.in/yaml.v3"
)

func TestAuthFailureRateLimitValidationBounds(t *testing.T) {
	cfg := RateLimitConfig{AuthFailures: AuthFailureRateLimitConfig{Requests: 1000001, Window: 86401, PrefixRequests: 0, GlobalRequests: 1000001}}
	validateRateLimit(&cfg)
	if cfg.AuthFailures != (AuthFailureRateLimitConfig{Requests: 5, Window: 900, PrefixRequests: 20, GlobalRequests: 1000}) {
		t.Fatalf("invalid auth-failure settings were not reset to bounded defaults: %#v", cfg.AuthFailures)
	}
	cfg.AuthFailures = AuthFailureRateLimitConfig{Requests: 1000000, Window: 86400, PrefixRequests: 1000000, GlobalRequests: 1}
	validateRateLimit(&cfg)
	if cfg.AuthFailures != (AuthFailureRateLimitConfig{Requests: 1000000, Window: 86400, PrefixRequests: 1000000, GlobalRequests: 1}) {
		t.Fatalf("valid auth-failure upper bounds were changed: %#v", cfg.AuthFailures)
	}
}

func TestSecurityHeaderConfigParsesAndValidates(t *testing.T) {
	cfg := defaultConfig()
	document := map[string]any{"web": map[string]any{
		"hsts": map[string]any{"enabled": true, "max_age_seconds": 40000000, "include_subdomains": false, "preload": false},
		"csp": map[string]any{"enabled": true, "mode": "report-only", "reports_enabled": false,
			"reports_sample_rate": 0.25, "script_src_override": "'self' https://scripts.example.test"},
		"headers": map[string]any{"coop": "same-origin", "nel": map[string]any{"enabled": false}},
	}}
	if err := decodeConfigMap(document, cfg); err != nil {
		t.Fatalf("decode security header config: %v", err)
	}
	validateSecurityHeaderConfig(&cfg.Web)
	if cfg.Web.HSTS.MaxAgeSeconds != 40000000 || cfg.Web.HSTS.IncludeSubdomains || cfg.Web.HSTS.Preload {
		t.Errorf("HSTS config = %#v", cfg.Web.HSTS)
	}
	if cfg.Web.CSP.Mode != "report-only" || cfg.Web.CSP.ReportsEnabled || cfg.Web.CSP.ReportsSampleRate != 0.25 || cfg.Web.CSP.ScriptSrcOverride != "'self' https://scripts.example.test" {
		t.Errorf("CSP config = %#v", cfg.Web.CSP)
	}
	if cfg.Web.Headers.COOP != "same-origin" || cfg.Web.Headers.NEL.Enabled {
		t.Errorf("security headers config = %#v", cfg.Web.Headers)
	}
	cfg.Web.HSTS.MaxAgeSeconds = -1
	cfg.Web.CSP.Mode = "invalid"
	cfg.Web.CSP.ReportsSampleRate = 2
	cfg.Web.CSP.ScriptSrcExtra = "https://safe.example.test; object-src 'self'"
	cfg.Web.Headers.COOP = "invalid"
	validateSecurityHeaderConfig(&cfg.Web)
	if cfg.Web.HSTS.MaxAgeSeconds != 63072000 || cfg.Web.CSP.Mode != "auto" || cfg.Web.CSP.ReportsSampleRate != 1 || cfg.Web.CSP.ScriptSrcExtra != "" || cfg.Web.Headers.COOP != "unsafe-none" {
		t.Errorf("invalid security header settings were not reset: web=%#v", cfg.Web)
	}
}

func TestCSPReportSampleRateRejectsNonFiniteValues(t *testing.T) {
	for _, rate := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		cfg := WebConfig{CSP: CSPConfig{ReportsSampleRate: rate}}
		validateSecurityHeaderConfig(&cfg)
		if cfg.CSP.ReportsSampleRate != 1 {
			t.Errorf("non-finite sample rate %v was retained: %v", rate, cfg.CSP.ReportsSampleRate)
		}
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := defaultConfig()
	if !cfg.Server.URLDetection.Learning || cfg.Server.URLDetection.MinSamples != 3 || cfg.Server.URLDetection.SampleWindow != "5m" || !cfg.Server.URLDetection.LogChanges || !cfg.Server.URLDetection.LiveReload {
		t.Errorf("default URL detection config = %#v", cfg.Server.URLDetection)
	}
	if cfg.Server.SEO.TitleSeparator != " - " || !cfg.Server.SEO.OpenGraph.Enabled || !cfg.Server.SEO.Twitter.Enabled || cfg.Server.SEO.Twitter.Card != "summary_large_image" || cfg.Server.SEO.Sitemap.MaxURLs != 50000 || cfg.Server.SEO.Feed.MaxItems != 50 {
		t.Errorf("default SEO config = %#v", cfg.Server.SEO)
	}
	port, err := strconv.Atoi(cfg.Server.Port)
	if paths.IsApplicationContainer() && port != 80 {
		t.Errorf("container default port = %q, want 80", cfg.Server.Port)
	}
	if !paths.IsApplicationContainer() && (err != nil || port < 64000 || port > 64999) {
		t.Errorf("host default port = %q, want random port in 64000-64999", cfg.Server.Port)
	}
	if cfg.Server.Mode != "production" {
		t.Errorf("default mode = %q", cfg.Server.Mode)
	}
	if !cfg.Server.Debug.Pprof || !cfg.Server.Debug.LogQueries || !cfg.Server.Debug.LogCache || cfg.Server.Debug.LogBodies || cfg.Server.Debug.MaxBodyLogSize != "10KB" || cfg.Server.Debug.BlockProfileRate != 1 || cfg.Server.Debug.MutexProfileFraction != 1 || !cfg.Server.Debug.RuntimeEndpoints {
		t.Errorf("default debug config = %#v", cfg.Server.Debug)
	}
	if cfg.Server.APIVersion != "v1" {
		t.Errorf("default API version = %q, want v1", cfg.Server.APIVersion)
	}
	if cfg.Server.CSRF.Enabled == nil || !*cfg.Server.CSRF.Enabled || cfg.Server.CSRF.Secure != "auto" || cfg.Server.CSRF.ExemptPaths == nil {
		t.Errorf("default CSRF config = %#v", cfg.Server.CSRF)
	}
	if cfg.Server.TrustedProxies.ClientIPHeader != "auto" {
		t.Errorf("default trusted-proxy client IP header = %q", cfg.Server.TrustedProxies.ClientIPHeader)
	}
	if cfg.Server.Healthz.Root.Enabled {
		t.Error("root health alias must be disabled by default")
	}
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != "30s" || cfg.Server.Maintenance.SelfHealing.RetryIntervalDuration != 30*time.Second || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 0 || cfg.Server.Maintenance.Cleanup.DiskThreshold != 90 || cfg.Server.Maintenance.Cleanup.LogRetentionDays != 7 || !cfg.Server.Maintenance.Notify.OnEnter || !cfg.Server.Maintenance.Notify.OnExit {
		t.Errorf("default maintenance config = %#v", cfg.Server.Maintenance)
	}
	if cfg.Server.Update.Branch != "stable" || cfg.Server.Update.AutoInstall || cfg.Server.Update.DeferDays != 0 {
		t.Errorf("default update config = %#v", cfg.Server.Update)
	}
	if len(cfg.Server.GeoIP.AllowCountries) != 0 || len(cfg.Server.GeoIP.DenyCountries) != 0 || cfg.Server.GeoIP.UnknownBehavior != "allow" || cfg.Server.GeoIP.TorBehavior != "allow" || len(cfg.Server.GeoIP.Presets) != 0 || cfg.Server.GeoIP.ContentRestrictions == nil {
		t.Errorf("default GeoIP config = %#v", cfg.Server.GeoIP)
	}
	if !cfg.Server.Metrics.Enabled || !cfg.Server.Metrics.Root.Enabled || !cfg.Server.Metrics.IncludeRuntime || !cfg.Server.Metrics.IncludeSystem {
		t.Errorf("default metrics config = %#v", cfg.Server.Metrics)
	}
	metrics := cfg.Server.Metrics
	metrics.DurationBuckets = []float64{1, 0.5}
	metrics.SizeBuckets = nil
	validateMetrics(&metrics)
	if len(metrics.DurationBuckets) != len(cfg.Server.Metrics.DurationBuckets) || len(metrics.SizeBuckets) != len(cfg.Server.Metrics.SizeBuckets) {
		t.Errorf("validated metrics config = %#v", metrics)
	}
	if cfg.Server.Notifications.Email.Events.UpdateAvailable || cfg.Server.Notifications.Email.Events.IPBlocked || !cfg.Server.Notifications.Email.Events.SchedulerError || !cfg.Server.Notifications.Email.Events.BackupFailed || !cfg.Server.Notifications.Email.Events.SSLExpiring || !cfg.Server.Notifications.Email.Events.SSLRenewalFailed || !cfg.Server.Notifications.Email.Events.SecurityAlert || !cfg.Server.Notifications.Email.Events.UpdateInstalled || !cfg.Server.Notifications.Email.Events.UpdateFailed || !cfg.Server.Notifications.Email.Events.UpdateStaged {
		t.Errorf("default email event switches = %#v", cfg.Server.Notifications.Email.Events)
	}
	if cfg.Server.Notifications.WebUI.Position != "top-right" || cfg.Server.Notifications.WebUI.Duration != 3 || cfg.Server.Notifications.WebUI.WarningDuration != 5 {
		t.Errorf("default WebUI notification config = %#v", cfg.Server.Notifications.WebUI)
	}
	if cfg.WebUI.Theme != "dark" {
		t.Errorf("default theme = %q", cfg.WebUI.Theme)
	}
	if !cfg.Web.Announcements.Enabled || len(cfg.Web.Announcements.Messages) != 0 {
		t.Errorf("default announcements config = %#v", cfg.Web.Announcements)
	}
	if cfg.Server.I18N.DefaultLanguage != "en" || !reflect.DeepEqual(cfg.Server.I18N.AvailableLanguages, i18n.Codes()) {
		t.Errorf("default i18n config = %#v", cfg.Server.I18N)
	}
	if cfg.Server.Tokens.MaxLinked != 25 || cfg.Server.Tokens.CookieMaxAge != "1y" || cfg.Server.Tokens.CookieMaxAgeSec != 365*24*60*60 {
		t.Errorf("default token config = %#v", cfg.Server.Tokens)
	}
	if cfg.Server.RateLimit.Read.Requests != 120 || cfg.Server.RateLimit.Write.Requests != 10 || cfg.Server.RateLimit.Health.Requests != 120 || cfg.Server.RateLimit.GlobalBurst != 240 || cfg.Server.RateLimit.Strict.Requests != 10 || cfg.Server.RateLimit.Strict.Window != 900 || cfg.Server.RateLimit.AuthFailures.Requests != 5 || cfg.Server.RateLimit.AuthFailures.Window != 900 || cfg.Server.RateLimit.AuthFailures.PrefixRequests != 20 || cfg.Server.RateLimit.AuthFailures.GlobalRequests != 1000 {
		t.Errorf("default security rate limits = %#v", cfg.Server.RateLimit)
	}
	logs := cfg.Server.Logs
	validateLogs(&logs)
	if !logs.Audit.Enabled || logs.Audit.Filename != "audit.log" || logs.Audit.Format != "json" || logs.Audit.Rotate != "daily" || logs.Audit.Keep != "none" || logs.Audit.Compress || !logs.Audit.IncludeUserAgent {
		t.Errorf("default audit log config = %#v", logs.Audit)
	}
	if logs.Level != "" || logs.Defaults.Rotate != "weekly,50MB" || logs.Defaults.Keep != "none" || logs.Access.Filename != "access.log" || logs.Access.Format != "apache" || logs.Access.Rotate != "monthly" || logs.Server.Filename != "server.log" || logs.Error.Filename != "error.log" || logs.Security.Filename != "security.log" || logs.Security.Format != "fail2ban" || logs.Debug.Filename != "debug.log" || logs.Debug.Enabled {
		t.Errorf("default logs config = %#v", logs)
	}
	if cfg.Server.Scheduler.Timezone != "America/New_York" || cfg.Server.Scheduler.CatchUpDuration != 0 {
		t.Errorf("default scheduler config before validation = %#v", cfg.Server.Scheduler)
	}
	if !cfg.Server.Notifications.DiskLow.Enabled || cfg.Server.Notifications.DiskLow.ThresholdPercent != 85 || cfg.Server.Notifications.DiskLow.Repeat != "24h" {
		t.Errorf("default disk-low notification config = %#v", cfg.Server.Notifications.DiskLow)
	}
	if !cfg.Server.Notifications.DatabaseError.Enabled || cfg.Server.Notifications.DatabaseError.Failures != 3 || cfg.Server.Notifications.DatabaseError.Repeat != "24h" {
		t.Errorf("default database-error notification config = %#v", cfg.Server.Notifications.DatabaseError)
	}
	if cfg.Server.Tor.MaxCircuits != 32 || cfg.Server.Tor.StartupTimeout != 60 || cfg.Server.Tor.BootstrapTimeout != 180 || !cfg.Server.Tor.SafeLogging || cfg.Server.Tor.VirtualPort != 80 {
		t.Errorf("default Tor config = %#v", cfg.Server.Tor)
	}
	if cfg.Server.I2P.Enabled != paths.IsApplicationContainer() || cfg.Server.I2P.SAMAddress != "127.0.0.1:7656" || cfg.Server.I2P.VirtualPort != 80 || cfg.Server.I2P.BootstrapTimeout != 300 {
		t.Errorf("default I2P config = %#v", cfg.Server.I2P)
	}
	validateScheduler(&cfg.Server.Scheduler)
	if cfg.Server.Scheduler.CatchUpDuration != time.Hour || !cfg.Server.Scheduler.Tasks["notification_queue"].Enabled || cfg.Server.Scheduler.Tasks["notification_queue"].Schedule != "@every 1m" || !cfg.Server.Scheduler.Tasks["health_probe"].Enabled || cfg.Server.Scheduler.Tasks["health_probe"].Schedule != "@every 30s" || !cfg.Server.Scheduler.Tasks["database_check"].Enabled || cfg.Server.Scheduler.Tasks["database_check"].Schedule != "@every 1m" || !cfg.Server.Scheduler.Tasks["public_ip_refresh"].Enabled || cfg.Server.Scheduler.Tasks["public_ip_refresh"].Schedule != "@every 12h" || !cfg.Server.Scheduler.Tasks["log_rotation"].Enabled || cfg.Server.Scheduler.Tasks["log_rotation"].Schedule != "0 0 * * *" || !cfg.Server.Scheduler.Tasks["tor_health"].Enabled || !cfg.Server.Scheduler.Tasks["i2p_health"].Enabled || !cfg.Server.Scheduler.Tasks["backup_daily"].Enabled || cfg.Server.Scheduler.Tasks["backup_hourly"].Enabled || !cfg.Server.Scheduler.Tasks["disk_check"].Enabled || cfg.Server.Scheduler.Tasks["disk_check"].Schedule != "@every 5m" || !cfg.Server.Scheduler.Tasks["update_check"].Enabled || cfg.Server.Scheduler.Tasks["update_check"].Schedule != "0 6 * * *" {
		t.Errorf("validated scheduler defaults = %#v", cfg.Server.Scheduler)
	}
	if cfg.Server.Privacy.Data.Sold || !cfg.Server.Privacy.Data.StoredOnServer || !cfg.Server.Privacy.Retention.ExportAvailable || !cfg.Server.Privacy.Retention.DeletionAvailable {
		t.Errorf("default privacy config = %#v", cfg.Server.Privacy)
	}
}

func TestChangedConfigKeysReportsOnlySortedKeyNames(t *testing.T) {
	previous := map[string]any{
		"server": map[string]any{
			"port":    "8080",
			"token":   "old-secret-value",
			"removed": true,
		},
	}
	next := map[string]any{
		"server": map[string]any{
			"port":  "9090",
			"token": "new-secret-value",
			"added": true,
		},
	}
	want := []string{"server.added", "server.port", "server.removed", "server.token"}
	got := changedConfigKeys(previous, next)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changedConfigKeys() = %#v, want %#v", got, want)
	}
	joined := strings.Join(got, ",")
	if strings.Contains(joined, "secret") || strings.Contains(joined, "8080") || strings.Contains(joined, "9090") {
		t.Fatalf("changed keys exposed configuration values: %q", joined)
	}
}

func TestValidateURLDetection(t *testing.T) {
	cfg := URLDetectionConfig{MinSamples: 0, SampleWindow: "-1s"}
	validateURLDetection(&cfg)
	if cfg.MinSamples != 3 || cfg.SampleWindow != "5m" {
		t.Fatalf("invalid URL detection settings normalized to %#v", cfg)
	}
}

func TestValidateDebugSettings(t *testing.T) {
	valid := DebugConfig{Pprof: false, LogQueries: false, LogCache: false, LogBodies: true, MaxBodyLogSize: "1MiB", BlockProfileRate: 0, MutexProfileFraction: 0, RuntimeEndpoints: false}
	validateDebug(&valid)
	if valid.Pprof || valid.LogQueries || valid.LogCache || !valid.LogBodies || valid.MaxBodyLogSize != "1MiB" || valid.BlockProfileRate != 0 || valid.MutexProfileFraction != 0 || valid.RuntimeEndpoints {
		t.Fatalf("valid debug settings were changed: %#v", valid)
	}
	invalid := DebugConfig{MaxBodyLogSize: "../secret", BlockProfileRate: -1, MutexProfileFraction: 1000001}
	validateDebug(&invalid)
	defaults := defaultConfig().Server.Debug
	if invalid.MaxBodyLogSize != defaults.MaxBodyLogSize || invalid.BlockProfileRate != defaults.BlockProfileRate || invalid.MutexProfileFraction != defaults.MutexProfileFraction {
		t.Fatalf("invalid debug settings did not use defaults: %#v", invalid)
	}
}

func TestValidateSEOConfiguration(t *testing.T) {
	cfg := SEOConfig{
		Canonical:      "http://insecure.example/path",
		TitleSeparator: "123456789",
		OGImage:        "javascript:alert(1)",
		OpenGraph:      OpenGraphConfig{Type: "Bad Type"},
		Twitter:        TwitterCardConfig{Card: "summary_card"},
		MetaTags: map[string]string{
			"theme-color": " #123456 ",
			"description": "ignored duplicate",
			"Uppercase":   "invalid",
		},
		Verification: VerificationConfig{
			Google: "contains spaces",
			Custom: []VerificationMetaConfig{
				{Name: "safe-tag", Content: "valid"},
				{Name: "bad tag", Content: "invalid"},
			},
		},
		Sitemap: SitemapConfig{MaxURLs: 50001},
		Feed:    FeedConfig{MaxItems: 201},
	}
	validateSEO(&cfg)
	if cfg.Canonical != "" || cfg.TitleSeparator != " - " || cfg.OpenGraph.Type != "website" || cfg.Twitter.Card != "summary_large_image" {
		t.Fatalf("invalid SEO values were not replaced with defaults: %#v", cfg)
	}
	if cfg.OGImage != "" {
		t.Fatalf("invalid OG image source was retained: %q", cfg.OGImage)
	}
	if len(cfg.MetaTags) != 1 || cfg.MetaTags["theme-color"] != "#123456" {
		t.Fatalf("invalid or reserved metadata names were not filtered: %#v", cfg.MetaTags)
	}
	if cfg.Verification.Google != "" || len(cfg.Verification.Custom) != 1 || cfg.Verification.Custom[0].Name != "safe-tag" {
		t.Fatalf("verification values were not validated: %#v", cfg.Verification)
	}
	if cfg.Sitemap.MaxURLs != 50000 || cfg.Feed.MaxItems != 50 {
		t.Fatalf("invalid sitemap/feed bounds were not replaced: sitemap=%#v feed=%#v", cfg.Sitemap, cfg.Feed)
	}
}

func TestValidateBrandingThemeAndAccent(t *testing.T) {
	ui := WebUIConfig{Theme: "system", Accent: "blue"}
	validateAccent(&ui)
	if ui.Theme != "dark" || ui.Accent != "" {
		t.Fatalf("invalid theme/accent were not reset: %#v", ui)
	}
	ui = WebUIConfig{Theme: "light", Accent: "#A1B2C3"}
	validateAccent(&ui)
	if ui.Theme != "light" || ui.Accent != "#a1b2c3" {
		t.Fatalf("valid theme/accent were changed unexpectedly: %#v", ui)
	}
}

func TestMigrateConfigurationAreasDoesNotWriteWhenNothingMoves(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "server.yml")
	original := []byte("server:\n  port: '64851'\n")
	if err := os.WriteFile(configFile, original, 0600); err != nil {
		t.Fatal(err)
	}

	migrateConfigAreaFiles(configFile)

	actual, err := os.ReadFile(configFile)
	if err != nil || !bytes.Equal(actual, original) {
		t.Fatalf("no-op migration changed server.yml: %q, error %v", actual, err)
	}
	if _, err := os.Stat(configFile + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("no-op migration created a backup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("no-op migration created the area directory: %v", err)
	}
}

func TestLoadAppliesLegacyAliasRulesToTheMergedConfiguration(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  title: Server title\n"), 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "20-legacy-seo.yml"), []byte("server:\n  seo:\n    default_title: Drop-in SEO title\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("LoadFromFiles(): %v", err)
	}
	if cfg.Server.Branding.Title != "Server title" {
		t.Fatalf("merged legacy title = %q, want the server.title value because SEO title is a fallback", cfg.Server.Branding.Title)
	}
}

func TestMigrateLegacyServerAliasPreservesCanonicalDropInWinner(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "server.yml")
	originalServer := []byte("server:\n  port: 64851\n  title: Server title\n")
	if err := os.WriteFile(configFile, originalServer, 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(areaDir, "20-canonical.yml")
	dropInOriginal := []byte("server:\n  branding:\n    title: Drop-in title\n")
	if err := os.WriteFile(dropInPath, dropInOriginal, 0600); err != nil {
		t.Fatal(err)
	}

	migrateConfigAreaFiles(configFile)

	if _, err := os.Stat(filepath.Join(areaDir, "branding.yml")); !os.IsNotExist(err) {
		t.Fatalf("migration materialized a lower-priority area value: %v", err)
	}
	server, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	var serverDocument map[string]any
	if err := yaml.Unmarshal(server, &serverDocument); err != nil {
		t.Fatal(err)
	}
	if configMapValue(serverDocument, "server", "title") != nil {
		t.Fatalf("server.yml retained the migrated legacy alias: %s", server)
	}
	dropIn, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dropIn, dropInOriginal) {
		t.Fatalf("canonical drop-in changed: %s", dropIn)
	}
	var dropInDocument map[string]any
	if err := yaml.Unmarshal(dropIn, &dropInDocument); err != nil {
		t.Fatal(err)
	}
	migrateLegacySettings(serverDocument)
	migrateLegacySettings(dropInDocument)
	merged := cloneConfigMap(serverDocument)
	mergeConfigMap(merged, dropInDocument, nil)
	if got := configMapValue(merged, "server", "branding", "title"); got != "Drop-in title" {
		t.Fatalf("effective migrated title = %v, want drop-in value", got)
	}
	backup, err := os.ReadFile(configFile + ".bak")
	if err != nil || !bytes.Equal(backup, originalServer) {
		t.Fatalf("server backup = %q, error %v", backup, err)
	}
}

func TestMigrateLegacySettingsKeepsCanonicalDropInWinner(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "server.yml")
	originalServer := []byte("server:\n  port: 64851\n")
	if err := os.WriteFile(configFile, originalServer, 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(areaDir, "10-legacy.yml")
	canonicalPath := filepath.Join(areaDir, "20-canonical.yml")
	legacyOriginal := []byte("server:\n  title: Legacy title\n")
	if err := os.WriteFile(legacyPath, legacyOriginal, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canonicalPath, []byte("server:\n  branding:\n    title: Canonical title\n"), 0600); err != nil {
		t.Fatal(err)
	}

	migrateConfigAreaFiles(configFile)

	legacy, err := os.ReadFile(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	var legacyDocument map[string]any
	if err := yaml.Unmarshal(legacy, &legacyDocument); err != nil {
		t.Fatal(err)
	}
	if configMapValue(legacyDocument, "server", "title") != nil || configMapValue(legacyDocument, "server", "branding", "title") != "Legacy title" {
		t.Fatalf("legacy alias was not migrated in its source file: %s", legacy)
	}
	backup, err := os.ReadFile(legacyPath + ".bak")
	if err != nil || !bytes.Equal(backup, legacyOriginal) {
		t.Fatalf("legacy source backup = %q, error %v", backup, err)
	}
	canonical, err := os.ReadFile(canonicalPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(canonical), "title: Canonical title") {
		t.Fatalf("later canonical drop-in was changed: %s", canonical)
	}
	var canonicalDocument map[string]any
	if err := yaml.Unmarshal(canonical, &canonicalDocument); err != nil {
		t.Fatal(err)
	}
	migrateLegacySettings(legacyDocument)
	migrateLegacySettings(canonicalDocument)
	merged := cloneConfigMap(legacyDocument)
	mergeConfigMap(merged, canonicalDocument, nil)
	if got := configMapValue(merged, "server", "branding", "title"); got != "Canonical title" {
		t.Fatalf("effective merged branding title = %v, want later canonical value", got)
	}
	serverData, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(serverData, originalServer) {
		t.Fatalf("lower-priority legacy alias was changed despite a canonical winner: %s", serverData)
	}
	if _, err := os.Stat(configFile + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("ineffective migration created a backup: %v", err)
	}
}

func TestMigrateLegacySettingsPersistsDropInAliasWithBackup(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "server.yml")
	originalServer := []byte("server:\n  port: 64851\n")
	if err := os.WriteFile(configFile, originalServer, 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(areaDir, "10-legacy.yml")
	legacyOriginal := []byte("server:\n  title: Legacy title\n")
	if err := os.WriteFile(legacyPath, legacyOriginal, 0600); err != nil {
		t.Fatal(err)
	}

	migrateConfigAreaFiles(configFile)

	legacy, err := os.ReadFile(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(legacy, &document); err != nil {
		t.Fatal(err)
	}
	if configMapValue(document, "server", "title") != nil || configMapValue(document, "server", "branding", "title") != "Legacy title" {
		t.Fatalf("legacy drop-in alias was not moved to its canonical path: %s", legacy)
	}
	if _, err := os.Stat(configFile + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("migration with no server changes created a backup: %v", err)
	}
	backup, err := os.ReadFile(legacyPath + ".bak")
	if err != nil || !bytes.Equal(backup, legacyOriginal) {
		t.Fatalf("drop-in backup = %q, error %v; want original source", backup, err)
	}
	backupInfo, err := os.Stat(legacyPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if backupInfo.Mode().Perm() != 0600 {
		t.Fatalf("drop-in backup mode = %v, error %v; want 0600", backupInfo.Mode().Perm(), err)
	}
}

func TestMigrateLegacyDropInsPersistWithBackups(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "server.yml")
	originalServer := []byte("server:\n  port: 64851\n")
	if err := os.WriteFile(configFile, originalServer, 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	originals := map[string][]byte{
		"10-title.yml":       []byte("server:\n  title: Legacy title\n"),
		"20-description.yml": []byte("server:\n  description: Legacy description\n"),
	}
	for name, data := range originals {
		if err := os.WriteFile(filepath.Join(areaDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	migrateConfigAreaFiles(configFile)
	for name, original := range originals {
		data, err := os.ReadFile(filepath.Join(areaDir, name))
		if err != nil {
			t.Fatal(err)
		}
		var document map[string]any
		if err := yaml.Unmarshal(data, &document); err != nil {
			t.Fatal(err)
		}
		key := "title"
		if name == "20-description.yml" {
			key = "description"
		}
		if configMapValue(document, "server", key) != nil || configMapValue(document, "server", "branding", key) == nil {
			t.Errorf("drop-in %s did not persist its legacy alias: %s", name, data)
		}
		backup, err := os.ReadFile(filepath.Join(areaDir, name+".bak"))
		if err != nil || !bytes.Equal(backup, original) {
			t.Errorf("drop-in backup %s = %q, error %v", name, backup, err)
		}
	}
	if _, err := os.Stat(configFile + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("drop-in-only migration created a server backup: %v", err)
	}
}

func TestMigrateLegacyDropInsResumesAfterPartialWrite(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "server.yml")
	originalServer := []byte("server:\n  port: 64851\n")
	if err := os.WriteFile(configFile, originalServer, 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	originals := map[string][]byte{
		"10-title.yml":       []byte("server:\n  title: Legacy title\n"),
		"20-description.yml": []byte("server:\n  description: Legacy description\n"),
	}
	for name, data := range originals {
		if err := os.WriteFile(filepath.Join(areaDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	failureInjected := false
	writer := func(path string, data []byte) error {
		if !failureInjected && filepath.Base(path) == "20-description.yml" {
			failureInjected = true
			return os.ErrPermission
		}
		return writePrivateConfigAtomically(path, data)
	}

	migrateConfigAreaFilesWithWriter(configFile, writer)
	if !failureInjected {
		t.Fatal("injected drop-in write failure did not occur")
	}
	for name, original := range originals {
		backup, err := os.ReadFile(filepath.Join(areaDir, name+".bak"))
		if err != nil || !bytes.Equal(backup, original) {
			t.Fatalf("drop-in backup %s = %q, error %v", name, backup, err)
		}
	}

	migrateConfigAreaFiles(configFile)

	for path, want := range map[string]string{
		filepath.Join(areaDir, "10-title.yml"):       "Legacy title",
		filepath.Join(areaDir, "20-description.yml"): "Legacy description",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var document map[string]any
		if err := yaml.Unmarshal(data, &document); err != nil {
			t.Fatal(err)
		}
		key := map[string]string{"Legacy title": "title", "Legacy description": "description"}[want]
		if got := configMapValue(document, "server", "branding", key); got != want {
			t.Errorf("recovered drop-in %s value = %v, want %q", filepath.Base(path), got, want)
		}
	}
}

func TestMigrateLegacyBrandingKeys(t *testing.T) {
	document := map[string]any{
		"server": map[string]any{
			"title":       "Legacy title",
			"description": "Legacy description",
			"seo": map[string]any{
				"default_title": "Older title",
				"twitter":       map[string]any{"site": "@legacy"},
				"opengraph":     map[string]any{"image": "https://example.test/image.png", "description": "ignored"},
				"feed":          map[string]any{"enabled": false, "title": "Legacy feed"},
			},
			"branding": map[string]any{"title": "Canonical title", "footer_text": "<script>bad</script>"},
		},
		"web": map[string]any{"ui": map[string]any{"theme": "light", "primary_color": "#123456"}},
	}
	migrateLegacyBrandingSettings(document)
	server := document["server"].(map[string]any)
	branding := server["branding"].(map[string]any)
	seo := server["seo"].(map[string]any)
	if branding["title"] != "Canonical title" || branding["description"] != "Legacy description" {
		t.Fatalf("legacy branding migration lost canonical values: %#v", branding)
	}
	if branding["footer_text"] != nil {
		t.Fatalf("legacy footer text was not moved: %#v", branding)
	}
	content := branding["content"].(map[string]any)
	footer := content["footer"].(map[string]any)
	if footer["body"] != "<p>&lt;script&gt;bad&lt;/script&gt;</p>" {
		t.Fatalf("legacy footer was not escaped: %#v", footer)
	}
	if seo["twitter_handle"] != "@legacy" || seo["og_image"] != "https://example.test/image.png" {
		t.Fatalf("legacy SEO migration = %#v", seo)
	}
	if _, exists := seo["enabled"]; exists {
		t.Fatal("removed SEO enable flag was retained")
	}
	ui := document["web"].(map[string]any)["ui"].(map[string]any)
	if ui["theme"] != "light" || ui["accent"] != "#123456" || ui["primary_color"] != nil {
		t.Fatalf("legacy UI settings were not migrated: %#v", ui)
	}
}

func TestMigrateLegacyBrandingEveryLegacyRow(t *testing.T) {
	document := map[string]any{
		"server": map[string]any{
			"seo": map[string]any{
				"default_title":       "SEO title",
				"default_description": "SEO description",
				"sitemap":             map[string]any{"enabled": false},
				"feed":                map[string]any{"enabled": false},
				"opengraph":           map[string]any{"description": "removed description"},
			},
			"branding": map[string]any{
				"logo_url": "https://example.test/legacy-logo.png", "favicon_url": "https://example.test/legacy-icon.png",
				"primary_color": "#123456", "theme_color": "#abcdef", "source_code_url": "https://example.test/source",
			},
			"pages": map[string]any{
				"about":   map[string]any{"content": "# About"},
				"privacy": map[string]any{"content": "# Privacy"},
				"terms":   map[string]any{"content": "# Terms"},
			},
		},
		"web": map[string]any{
			"favicon_url": "https://example.test/web-icon.png",
			"ui":          map[string]any{"logo": "https://example.test/ui-logo.png", "favicon": "https://example.test/ui-icon.png"},
			"footer":      map[string]any{"custom_html": "<strong>Footer</strong>"},
		},
	}

	migrateLegacyBrandingSettings(document)
	checks := map[string]any{
		"server.branding.title":                  "SEO title",
		"server.branding.description":            "SEO description",
		"server.branding.logo":                   "https://example.test/legacy-logo.png",
		"server.branding.favicon":                "https://example.test/legacy-icon.png",
		"server.branding.content.about.format":   "md",
		"server.branding.content.about.body":     "# About",
		"server.branding.content.privacy.format": "md",
		"server.branding.content.privacy.body":   "# Privacy",
		"server.branding.content.terms.format":   "md",
		"server.branding.content.terms.body":     "# Terms",
		"server.branding.content.footer.format":  "html",
		"server.branding.content.footer.body":    "<strong>Footer</strong>",
		"web.ui.accent":                          "#123456",
	}
	for path, want := range checks {
		if got := configMapValue(document, strings.Split(path, ".")...); !reflect.DeepEqual(got, want) {
			t.Errorf("migrated %s = %#v, want %#v", path, got, want)
		}
	}
	if configMapValue(document, "server", "seo", "sitemap", "enabled") != nil || configMapValue(document, "server", "seo", "feed", "enabled") != nil || configMapValue(document, "server", "seo", "opengraph", "description") != nil {
		t.Fatal("removed legacy SEO settings remain")
	}
	if configMapValue(document, "server", "branding", "theme_color") != nil || configMapValue(document, "server", "branding", "source_code_url") != nil {
		t.Fatal("removed legacy branding settings remain")
	}
	if configMapValue(document, "web", "favicon_url") != nil || configMapValue(document, "web", "ui", "favicon") != nil || configMapValue(document, "web", "ui", "logo") != nil || configMapValue(document, "web", "footer", "custom_html") != nil {
		t.Fatal("legacy web branding values remain after migration")
	}
}

func TestMigrateLegacyDatabaseSettings(t *testing.T) {
	document := map[string]any{
		"database": map[string]any{
			"type":    "libsql",
			"primary": map[string]any{"host": "legacy.example", "token": "legacy-token"},
		},
		"server": map[string]any{"database": map[string]any{"driver": "sqlite", "host": "canonical.example"}},
	}
	migrateLegacyDatabaseSettings(document)
	database, _ := configMapValue(document, "server", "database").(map[string]any)
	if database["driver"] != "sqlite" || database["host"] != "canonical.example" || database["token"] != "legacy-token" {
		t.Fatalf("legacy database migration did not preserve canonical precedence: %#v", database)
	}
	if _, exists := document["database"]; exists {
		t.Fatal("legacy top-level database section remains")
	}
}

func TestMigrateLegacySettings(t *testing.T) {
	document := map[string]any{
		"server": map[string]any{
			"web": map[string]any{
				"cors":           map[string]any{"allowed_origins": []any{"https://legacy.example"}},
				"cookie_consent": map[string]any{"message": "Legacy notice", "policy_url": "https://policy.example", "enabled": false},
			},
			"security_headers": map[string]any{"hsts": true, "hsts_max_age": 3600, "frame_options": "DENY"},
			"security": map[string]any{
				"hsts":    map[string]any{"enabled": false, "max_age_seconds": 7200},
				"nel":     map[string]any{"enabled": true},
				"headers": map[string]any{"clear_site_data": map[string]any{"enabled": true}, "x_content_type_options": false},
			},
			"schedule": map[string]any{
				"geoip_update": "0 3 * * 0", "backup_daily": "0 2 * * *",
				"cve_update": "weekly", "unknown_task": "0 1 * * *",
				"ssl_renewal": map[string]any{"schedule": "0 3 * * *"},
			},
			"scheduler": map[string]any{"tasks": map[string]any{
				"backup_daily": map[string]any{"enabled": true, "schedule": "0 4 * * *"},
			}},
			"admin": map[string]any{"email": "admin@example.test", "path": "/admin", "password": "legacy", "custom": "preserved"},
			"ssl": map[string]any{"letsencrypt": map[string]any{
				"provider": "cloudflare", "validated_at": "old", "domain": "old.example", "domains": []any{"old.example"},
			}},
			"port":       8080,
			"https_port": 8443,
		},
		"web": map[string]any{
			"cors": map[string]any{"allowed_origins": []any{"https://canonical.example"}},
			"hsts": map[string]any{"enabled": false, "max_age_seconds": 7200},
		},
	}
	migrateLegacySettings(document)
	if _, exists := configMapValue(document, "server", "web").(map[string]any); exists {
		t.Fatal("legacy server.web section remains")
	}
	if got := configMapValue(document, "web", "cors", "allowed_origins"); !reflect.DeepEqual(got, []any{"https://canonical.example"}) {
		t.Fatalf("canonical CORS value lost precedence: %#v", got)
	}
	if configMapValue(document, "server", "privacy", "consent", "message") != "Legacy notice" || configMapValue(document, "server", "privacy", "consent", "policy", "url") != "https://policy.example" {
		t.Fatal("legacy cookie-consent settings were not migrated")
	}
	if configMapValue(document, "web", "hsts", "enabled") != false || configMapValue(document, "web", "hsts", "max_age_seconds") != 7200 {
		t.Fatal("canonical HSTS values lost precedence")
	}
	if configMapValue(document, "web", "headers", "nel", "enabled") != true || configMapValue(document, "web", "headers", "clear_site_data", "enabled") != true {
		t.Fatal("legacy security response headers were not migrated")
	}
	if configMapValue(document, "server", "security", "headers", "x_content_type_options") != nil {
		t.Fatal("fixed legacy security header setting was retained")
	}
	if configMapValue(document, "server", "scheduler", "tasks", "geoip_update") != nil {
		t.Fatal("default-valued built-in scheduler task was written during migration")
	}
	if configMapValue(document, "server", "scheduler", "tasks", "backup_daily", "schedule") != "0 4 * * *" || configMapValue(document, "server", "scheduler", "tasks", "backup_daily", "enabled") != true || configMapValue(document, "server", "contact", "admin", "email") != "admin@example.test" {
		t.Fatal("legacy scheduler or admin setting was not migrated")
	}
	if configMapValue(document, "server", "schedule", "cve_update") != "weekly" || configMapValue(document, "server", "schedule", "unknown_task") != "0 1 * * *" || configMapValue(document, "server", "schedule", "ssl_renewal", "schedule") != "0 3 * * *" {
		t.Fatal("unknown or malformed legacy scheduler entries were not preserved")
	}
	if configMapValue(document, "server", "admin", "custom") != "preserved" {
		t.Fatal("unrecognized admin setting was not preserved")
	}
	for _, removed := range []string{"email", "path", "password", "token", "username", "two_factor"} {
		if configMapValue(document, "server", "admin", removed) != nil {
			t.Errorf("legacy admin setting %q was retained", removed)
		}
	}
	if configMapValue(document, "server", "port") != "8080,8443" {
		t.Fatalf("legacy HTTPS port was not folded into server.port: %#v", configMapValue(document, "server", "port"))
	}
	if configMapValue(document, "server", "ssl", "letsencrypt", "dns_provider") != "cloudflare" {
		t.Fatal("legacy DNS provider was not migrated")
	}
	for _, removed := range []string{"provider", "validated_at", "domain", "domains"} {
		if configMapValue(document, "server", "ssl", "letsencrypt", removed) != nil {
			t.Errorf("legacy Let's Encrypt setting %q was retained", removed)
		}
	}
}

func TestMigrateSchedulerTaskSettingsPrunesKeysAndDefaults(t *testing.T) {
	document := map[string]any{"server": map[string]any{"scheduler": map[string]any{"tasks": map[string]any{
		"backup_daily": map[string]any{
			"enabled": true, "schedule": "0 2 * * *", "timeout": "1h", "legacy_option": true,
		},
		"geoip_update": map[string]any{
			"enabled": true, "schedule": "0 4 * * 0", "retry_on_fail": true,
			"timeout": "2h", "legacy_option": "remove me",
		},
		"custom_job": map[string]any{
			"enabled": true, "schedule": "@every 10m", "custom_option": "preserve task",
		},
	}}}}

	migrateLegacySettings(document)

	if configMapValue(document, "server", "scheduler", "tasks", "backup_daily") != nil {
		t.Fatal("default-valued built-in task was retained")
	}
	if configMapValue(document, "server", "scheduler", "tasks", "geoip_update", "legacy_option") != nil {
		t.Fatal("unsupported built-in task key was retained")
	}
	if configMapValue(document, "server", "scheduler", "tasks", "geoip_update", "schedule") != "0 4 * * 0" || configMapValue(document, "server", "scheduler", "tasks", "geoip_update", "retry_on_fail") != true || configMapValue(document, "server", "scheduler", "tasks", "geoip_update", "timeout") != "2h" {
		t.Fatal("built-in task overrides were not preserved")
	}
	if configMapValue(document, "server", "scheduler", "tasks", "custom_job", "custom_option") != nil || configMapValue(document, "server", "scheduler", "tasks", "custom_job", "schedule") != "@every 10m" {
		t.Fatal("custom task ID was not preserved with only supported keys")
	}
}

func TestMigrateLegacyDNS01Provider(t *testing.T) {
	document := map[string]any{"server": map[string]any{"ssl": map[string]any{"dns01": map[string]any{"provider": "cloudflare"}}}}
	migrateLegacySettings(document)
	if got := configMapValue(document, "server", "ssl", "letsencrypt", "dns_provider"); got != "cloudflare" {
		t.Fatalf("legacy DNS-01 provider = %#v, want cloudflare", got)
	}
	if configMapValue(document, "server", "ssl", "dns01") != nil {
		t.Fatal("empty legacy DNS-01 section was not removed")
	}
}

func TestMigrateLegacyDNSProvidersPreservesConflictingAliases(t *testing.T) {
	document := map[string]any{"server": map[string]any{"ssl": map[string]any{
		"dns01":       map[string]any{"provider": "cloudflare"},
		"letsencrypt": map[string]any{"provider": "route53"},
	}}}
	migrateLegacySettings(document)
	if configMapValue(document, "server", "ssl", "dns01", "provider") != "cloudflare" || configMapValue(document, "server", "ssl", "letsencrypt", "provider") != "route53" {
		t.Fatal("conflicting legacy DNS providers were not preserved")
	}
	if configMapValue(document, "server", "ssl", "letsencrypt", "dns_provider") != nil {
		t.Fatal("a canonical provider was selected from conflicting legacy aliases")
	}
}

func TestMigrateLegacyRemovedSettings(t *testing.T) {
	document := map[string]any{
		"server": map[string]any{
			"privacy":          map[string]any{"content": map[string]any{"terms": "old"}, "consent": map[string]any{"enabled": true}},
			"mcp":              map[string]any{"enabled": true},
			"rate_limit":       map[string]any{"enabled": false, "requests": 200, "window": "1m", "read": map[string]any{"requests": 20}},
			"scheduler":        map[string]any{"enabled": false, "tasks": map[string]any{"backup_daily": map[string]any{"enabled": true}}},
			"maintenance_mode": true,
			"i18n":             map[string]any{"auto_detect": true, "rtl_languages": []any{"ar"}, "show_selector": false, "translations_dir": "/legacy", "default_language": "en"},
			"geoip":            map[string]any{"enabled": true, "dir": "/legacy", "databases": []any{"asn"}, "country_mode": "allow"},
			"database":         map[string]any{"sqlite": map[string]any{"path": "legacy.db"}, "driver": "libsql", "cache": map[string]any{"enabled": false, "offline_mode": true, "path": "legacy-cache.db"}},
			"metrics":          map[string]any{"endpoint": "/old", "enabled": true},
			"notifications":    map[string]any{"email_enabled": true, "webhook_enabled": true, "enabled": true},
			"secret_key":       "old-secret",
		},
		"web": map[string]any{
			"llms":               map[string]any{"enabled": false},
			"robots":             map[string]any{"ai_bots": false, "user_agent": "*"},
			"honor_dnt":          true,
			"permissions_policy": "camera=()",
		},
	}

	removeLegacySettings(document)

	for _, legacyPath := range [][]string{
		{"server", "privacy", "content"}, {"server", "mcp"}, {"server", "rate_limit", "enabled"},
		{"server", "rate_limit", "requests"}, {"server", "rate_limit", "window"},
		{"server", "scheduler", "enabled"}, {"server", "maintenance_mode"}, {"server", "i18n", "auto_detect"},
		{"server", "i18n", "rtl_languages"}, {"server", "i18n", "show_selector"}, {"server", "i18n", "translations_dir"},
		{"server", "geoip", "enabled"}, {"server", "geoip", "dir"}, {"server", "geoip", "databases"}, {"server", "geoip", "country_mode"},
		{"server", "database", "sqlite"}, {"server", "database", "cache", "enabled"}, {"server", "database", "cache", "offline_mode"}, {"server", "metrics", "endpoint"},
		{"server", "notifications", "email_enabled"}, {"server", "notifications", "webhook_enabled"}, {"server", "secret_key"},
		{"web", "llms", "enabled"}, {"web", "robots", "ai_bots"}, {"web", "permissions_policy"}, {"web", "honor_dnt"},
	} {
		if got := configMapValue(document, legacyPath...); got != nil {
			t.Errorf("removed setting %v remains: %#v", legacyPath, got)
		}
	}
	if configMapValue(document, "server", "privacy", "consent", "enabled") != true || configMapValue(document, "server", "scheduler", "tasks", "backup_daily", "enabled") != true || configMapValue(document, "server", "i18n", "default_language") != "en" || configMapValue(document, "server", "metrics", "enabled") != true || configMapValue(document, "server", "rate_limit", "read", "requests") != 20 || configMapValue(document, "server", "database", "driver") != "libsql" || configMapValue(document, "server", "database", "cache", "path") != "legacy-cache.db" || configMapValue(document, "web", "robots", "user_agent") != "*" {
		t.Fatal("current settings neighboring removed keys were changed")
	}
}

func TestMigrateLegacyWebSettingsPreservesDataWhenCanonicalSectionIsInvalid(t *testing.T) {
	legacy := map[string]any{"cors": map[string]any{"enabled": true}}
	document := map[string]any{
		"server": map[string]any{"web": legacy},
		"web":    "invalid",
	}

	migrateLegacyWebSettings(document)

	if !reflect.DeepEqual(configMapValue(document, "server", "web"), legacy) {
		t.Fatalf("legacy web settings were lost: %#v", document)
	}
	if document["web"] != "invalid" {
		t.Fatalf("invalid canonical web value was changed: %#v", document["web"])
	}
}

func TestValidateCSRFConfiguration(t *testing.T) {
	settings := CSRFConfig{Secure: "invalid", ExemptPaths: []string{"/hooks/*", "/api/*", "relative", "/bad["}}
	validateCSRF(&settings)
	if settings.Enabled == nil || !*settings.Enabled || settings.Secure != "auto" || !reflect.DeepEqual(settings.ExemptPaths, []string{"/hooks/*"}) {
		t.Fatalf("validated CSRF settings = %#v", settings)
	}
	settings = CSRFConfig{Enabled: func() *bool { value := false; return &value }(), Secure: "false"}
	validateCSRF(&settings)
	if settings.Enabled == nil || *settings.Enabled || settings.Secure != "false" {
		t.Fatalf("explicit CSRF disable was not preserved: %#v", settings)
	}
}

func TestMigrateLegacyCSRFSettings(t *testing.T) {
	document := map[string]any{
		"server": map[string]any{
			"csrf":     map[string]any{"enabled": false, "secure": "false"},
			"security": map[string]any{"csrf": map[string]any{"enabled": true, "exempt_paths": []any{"/legacy/*"}}},
		},
		"web": map[string]any{"csrf": map[string]any{"secure": "true"}},
	}
	migrateLegacyCSRFSettings(document)
	csrf, _ := configMapValue(document, "server", "csrf").(map[string]any)
	if csrf["enabled"] != false || csrf["secure"] != "false" || !reflect.DeepEqual(csrf["exempt_paths"], []any{"/legacy/*"}) {
		t.Fatalf("migrated CSRF settings = %#v", csrf)
	}
	if configMapValue(document, "server", "security", "csrf") != nil || configMapValue(document, "web", "csrf") != nil {
		t.Fatal("legacy CSRF settings were not removed")
	}
}

func TestValidateWebSecurityExpiry(t *testing.T) {
	if err := validateWebSecurityExpiry("{1year}"); err != nil {
		t.Fatalf("default expiry placeholder rejected: %v", err)
	}
	if err := validateWebSecurityExpiry(time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339)); err != nil {
		t.Fatalf("future RFC3339 expiry rejected: %v", err)
	}
	for _, value := range []string{"yesterday", "2020-01-01T00:00:00Z"} {
		if err := validateWebSecurityExpiry(value); err == nil {
			t.Errorf("invalid/expired security expiry %q was accepted", value)
		}
	}
}

func TestValidateAPIVersionDefaultsUnsupportedValues(t *testing.T) {
	for _, value := range []string{"", "v3", "../v1"} {
		cfg := ServerSectionConfig{APIVersion: value}
		validateAPIVersion(&cfg)
		if cfg.APIVersion != "v1" {
			t.Errorf("validateAPIVersion(%q) = %q, want v1", value, cfg.APIVersion)
		}
	}
	valid := ServerSectionConfig{APIVersion: "v2"}
	validateAPIVersion(&valid)
	if valid.APIVersion != "v2" {
		t.Errorf("valid API version changed to %q", valid.APIVersion)
	}
}

func TestDatabaseDefaultsAndDriverAliases(t *testing.T) {
	cfg := defaultConfig().Server.Database
	if cfg.Driver != "sqlite" || cfg.Cache.SyncInterval != "30s" || cfg.Cache.MaxAge != "1h" {
		t.Fatalf("database defaults = %#v", cfg)
	}
	for alias, want := range map[string]string{"sqlite": "sqlite", "sqlite2": "sqlite", "sqlite3": "sqlite", "libsql": "libsql", "turso": "libsql", "postgres": "pgx", "pgsql": "pgx", "postgresql": "pgx", "mysql": "mysql", "mariadb": "mysql", "mssql": "sqlserver"} {
		if got := NormalizeDatabaseDriver(alias); got != want {
			t.Errorf("NormalizeDatabaseDriver(%q) = %q, want %q", alias, got, want)
		}
	}
	if got := (DatabaseConfig{Driver: "sqlite", URL: "libsql://db.example.test"}).EffectiveDriver(); got != "libsql" {
		t.Fatalf("URL driver selection = %q, want libsql", got)
	}
	for rawURL, want := range map[string]string{"postgres://db.example.test/app": "pgx", "host=db.example.test dbname=app": "pgx", "mysql://db.example.test/app": "mysql", "mariadb://db.example.test/app": "mysql", "sqlserver://db.example.test?database=app": "sqlserver", "mssql://db.example.test?database=app": "sqlserver", "Server=db.example.test;Database=app": "sqlserver"} {
		if got := databaseURLDriver(rawURL); got != want {
			t.Errorf("databaseURLDriver(%q) = %q, want %q", rawURL, got, want)
		}
	}
}

func TestDatabaseURLCredentialDetection(t *testing.T) {
	for _, endpoint := range []string{"libsql://db.example.test?authToken=secret", "libsql://db.example.test?jwt=secret", "https://user:pass@db.example.test", "sqlite://db?token=x", "Server=db;Password=secret"} { // trufflehog:ignore -- fake credential strings exercise URL validation
		if !databaseURLHasCredential(endpoint) {
			t.Errorf("credential was not detected in %q", endpoint)
		}
	}
	for _, endpoint := range []string{"libsql://db.example.test", "/var/lib/wordList/server.db", "valkey://cache:6379"} {
		if databaseURLHasCredential(endpoint) {
			t.Errorf("credential unexpectedly detected in %q", endpoint)
		}
	}
}

func TestExtractLibSQLURLCredentials(t *testing.T) {
	for _, key := range []string{"authToken", "auth_token", "jwt"} {
		url, token, found, hadTLS, err := extractLibSQLURLCredentials("libsql://db.example.test?" + key + "=private")
		if err != nil || url != "libsql://db.example.test" || token != "private" || !found || hadTLS {
			t.Errorf("extract %s = (%q, %q, %t, %t, %v)", key, url, token, found, hadTLS, err)
		}
	}
	url, token, found, hadTLS, err := extractLibSQLURLCredentials("libsql://db.example.test?tls=1")
	if err != nil || url != "libsql://db.example.test" || token != "" || found || !hadTLS {
		t.Fatalf("extract tls = (%q, %q, %t, %t, %v)", url, token, found, hadTLS, err)
	}
}

func TestSeedDatabaseEnvironment(t *testing.T) {
	t.Setenv("DATABASE_URL", "libsql://seeded.example.test?authToken=private")
	t.Setenv("CACHE_URL", "redis://seeded-cache.example.test:6379/2")
	t.Setenv("DATABASE_DRIVER", "sqlite3")
	document, err := configDocument(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	seedDatabaseEnvironment(document)
	databaseValues, _ := configMapValue(document, "server", "database").(map[string]any)
	if got := databaseValues["url"]; got != "libsql://seeded.example.test?authToken=private" {
		t.Fatalf("seeded DATABASE_URL = %v", got)
	}
	if got := databaseValues["driver"]; got != "libsql" {
		t.Fatalf("scheme-selected driver = %v", got)
	}
	cacheValues, _ := configMapValue(document, "server", "cache").(map[string]any)
	if got := cacheValues["url"]; got != "redis://seeded-cache.example.test:6379/2" {
		t.Fatal("CACHE_URL was not seeded independently")
	}
	if got := cacheValues["type"]; got != "redis" {
		t.Fatalf("scheme-selected cache type = %v", got)
	}
	t.Setenv("DATABASE_URL", "")
	t.Setenv("CACHE_URL", "")
	seedDatabaseEnvironment(document)
	if got := databaseValues["driver"]; got != "libsql" {
		t.Fatalf("existing URL driver changed to %v", got)
	}
}

func TestSeedSeparateDatabaseAndCacheEnvironment(t *testing.T) {
	for name, value := range map[string]string{
		"DATABASE_URL": "", "DATABASE_DRIVER": "", "DB_TYPE": "libsql", "DB_HOST": "db.example.test",
		"DB_PORT": "", "DB_NAME": "", "DB_USER": "", "DB_PASSWORD": "", "DB_TOKEN": "db-secret",
		"CACHE_URL": "", "CACHE_TYPE": "redis", "CACHE_HOST": "cache.example.test",
		"CACHE_PORT": "6380", "CACHE_DB": "4", "CACHE_USER": "cache-user", "CACHE_PASSWORD": "cache-secret",
	} {
		t.Setenv(name, value)
	}
	document, err := configDocument(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	seedDatabaseEnvironment(document)
	databaseValues, _ := configMapValue(document, "server", "database").(map[string]any)
	if databaseValues["driver"] != "libsql" || databaseValues["url"] != "libsql://db.example.test" || databaseValues["token"] != "db-secret" {
		t.Fatalf("separate database environment was not seeded: %#v", databaseValues)
	}
	cacheValues, _ := configMapValue(document, "server", "cache").(map[string]any)
	if cacheValues["type"] != "redis" || cacheValues["host"] != "cache.example.test" || cacheValues["port"] != 6380 || cacheValues["db"] != 4 || cacheValues["username"] != "cache-user" {
		t.Fatalf("separate cache environment was not seeded: %#v", cacheValues)
	}
}

func TestSeparateDatabaseURLSupportsPostgresAndMySQLUnixSockets(t *testing.T) {
	postgresURL, err := separateDatabaseURL("pgx", "unix:///run/postgresql", "", "wordlist", "app", "secret")
	if err != nil {
		t.Fatal(err)
	}
	postgres, err := url.Parse(postgresURL)
	if err != nil || postgres.Query().Get("host") != "/run/postgresql" || postgres.Path != "/wordlist" {
		t.Fatalf("PostgreSQL socket URL = %q, parsed %#v, error %v", postgresURL, postgres, err)
	}
	mysqlURL, err := separateDatabaseURL("mysql", "unix:///run/mysqld/mysqld.sock", "", "wordlist", "app", "secret")
	if err != nil {
		t.Fatal(err)
	}
	mysql, err := url.Parse(mysqlURL)
	if err != nil || mysql.Query().Get("socket") != "/run/mysqld/mysqld.sock" || mysql.Path != "/wordlist" {
		t.Fatalf("MySQL socket URL = %q, parsed %#v, error %v", mysqlURL, mysql, err)
	}
	if _, err := separateDatabaseURL("pgx", "unix:///run/postgresql", "5432", "wordlist", "app", "secret"); err == nil {
		t.Fatal("PostgreSQL Unix socket accepted a separate TCP port")
	}
}

func TestSeedCacheUnixSocketHostKeepsSeparateFieldShape(t *testing.T) {
	for name, value := range map[string]string{
		"DATABASE_URL": "", "DATABASE_DRIVER": "", "DB_TYPE": "", "DB_HOST": "", "DB_PORT": "", "DB_NAME": "", "DB_USER": "", "DB_PASSWORD": "", "DB_TOKEN": "",
		"CACHE_URL": "", "CACHE_TYPE": "", "CACHE_HOST": "unix:///run/valkey/valkey.sock",
		"CACHE_PORT": "6380", "CACHE_DB": "4", "CACHE_USER": "cache-user", "CACHE_PASSWORD": "cache-secret",
	} {
		t.Setenv(name, value)
	}
	document, err := configDocument(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	seedDatabaseEnvironment(document)
	cacheValues, _ := configMapValue(document, "server", "cache").(map[string]any)
	if cacheValues["type"] != "valkey" || cacheValues["host"] != "unix:///run/valkey/valkey.sock" || cacheValues["url"] != "" || cacheValues["port"] != defaultConfig().Server.Cache.Port || cacheValues["db"] != 4 || cacheValues["username"] != "cache-user" {
		t.Fatalf("Unix socket cache settings were not kept as separate fields: %#v", cacheValues)
	}
}

func TestLoadFirstRunPersistsSeparateConnectionEnvironmentSecrets(t *testing.T) {
	for name, value := range map[string]string{
		"DATABASE_URL": "", "DATABASE_DRIVER": "", "DB_TYPE": "libsql", "DB_HOST": "db.example.test",
		"DB_PORT": "", "DB_NAME": "", "DB_USER": "", "DB_PASSWORD": "", "DB_TOKEN": "db-secret",
		"CACHE_URL": "", "CACHE_TYPE": "valkey", "CACHE_HOST": "cache.example.test",
		"CACHE_PORT": "6379", "CACHE_DB": "2", "CACHE_USER": "cache-user", "CACHE_PASSWORD": "cache-secret",
		"SMTP_PASSWORD": "",
	} {
		t.Setenv(name, value)
	}
	dir := t.TempDir()
	paths.Init(dir, dir)

	cfg, err := LoadFirstRun()
	if err != nil {
		t.Fatalf("LoadFirstRun() error: %v", err)
	}
	if cfg.Server.Database.URL != "libsql://db.example.test" || cfg.Server.Database.Token != "db-secret" || cfg.Server.Database.EffectiveDriver() != "libsql" {
		t.Fatalf("separate database connection = %#v", cfg.Server.Database)
	}
	if cfg.Server.Cache.Type != "valkey" || cfg.Server.Cache.Host != "cache.example.test" || cfg.Server.Cache.Port != 6379 || cfg.Server.Cache.DB != 2 || cfg.Server.Cache.Username != "cache-user" || cfg.Server.Cache.Password != "cache-secret" {
		t.Fatalf("separate cache connection = %#v", cfg.Server.Cache)
	}
	serverConfig, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretsConfig, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverConfig), "db-secret") || strings.Contains(string(serverConfig), "cache-secret") {
		t.Fatal("separate connection credentials were written to server.yml")
	}
	if !strings.Contains(string(secretsConfig), "token: db-secret") || !strings.Contains(string(secretsConfig), "password: cache-secret") {
		t.Fatal("separate connection credentials were not stored in secrets.yml")
	}
}

func TestSeedDatabaseEnvironmentPreservesSavedURLs(t *testing.T) {
	t.Setenv("DATABASE_URL", "libsql://environment-db.example.test")
	t.Setenv("DATABASE_DRIVER", "libsql")
	t.Setenv("CACHE_URL", "redis://environment-cache.example.test:6379/1")
	document, err := configDocument(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	databaseValues, _ := configMapValue(document, "server", "database").(map[string]any)
	databaseValues["url"] = "libsql://saved-db.example.test"
	cacheValues, _ := configMapValue(document, "server", "cache").(map[string]any)
	cacheValues["url"] = "valkey://saved-cache.example.test:6379/3"
	cacheValues["type"] = "valkey"

	seedDatabaseEnvironment(document)
	if got := databaseValues["url"]; got != "libsql://saved-db.example.test" {
		t.Fatal("saved database URL was replaced by its environment variable")
	}
	if got := cacheValues["url"]; got != "valkey://saved-cache.example.test:6379/3" {
		t.Fatal("saved cache URL was replaced by CACHE_URL")
	}
	if got := cacheValues["type"]; got != "valkey" {
		t.Fatalf("saved cache type changed to %v", got)
	}
}

func TestLoadFirstRunSeedsCredentialedDatabaseAndCacheURLs(t *testing.T) {
	databaseURL := "libsql://db.example.test?authToken=private"
	cacheURL := "rediss://:private@cache.example.test:6379/3"
	t.Setenv("DATABASE_URL", databaseURL)
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("CACHE_URL", cacheURL)
	dir := t.TempDir()
	paths.Init(dir, dir)

	cfg, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("LoadFromFiles() error: %v", err)
	}
	if cfg.Server.Database.URL != "libsql://db.example.test" || cfg.Server.Database.Token != "private" || cfg.Server.Database.EffectiveDriver() != "libsql" {
		t.Fatal("first-run database URL or scheme-selected driver was not loaded")
	}
	if cfg.Server.Cache.URL != cacheURL || cfg.Server.Cache.Type != "redis" {
		t.Fatal("first-run cache URL or scheme-selected type was not loaded")
	}
	serverConfig, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretsConfig, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverConfig), "authToken=private") || strings.Contains(string(serverConfig), "private@cache") {
		t.Fatal("credentialed first-run URL was persisted in server.yml")
	}
	if !strings.Contains(string(secretsConfig), "token: private") || strings.Contains(string(secretsConfig), "authToken") || !strings.Contains(string(secretsConfig), cacheURL) {
		t.Fatal("libSQL token and credentialed cache URL were not safely persisted in secrets.yml")
	}

	t.Setenv("CACHE_URL", "redis://different-cache.example.test:6379/4")
	loaded, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("LoadFromFiles() with saved cache URL error: %v", err)
	}
	if loaded.Server.Cache.URL != cacheURL || loaded.Server.Cache.Type != "redis" {
		t.Fatal("saved cache URL did not take precedence over CACHE_URL")
	}
}

func TestLoadFirstRunPersistsNonCredentialedCacheURL(t *testing.T) {
	cacheURL := "valkey://cache.example.test:6379/1"
	t.Setenv("CACHE_URL", cacheURL)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  port: \"64000\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	paths.Init(dir, dir)

	first, err := LoadFirstRun()
	if err != nil {
		t.Fatalf("LoadFirstRun() error: %v", err)
	}
	if first.Server.Cache.URL != cacheURL || first.Server.Cache.Type != "valkey" {
		t.Fatalf("first-run cache settings = %q (%q)", first.Server.Cache.URL, first.Server.Cache.Type)
	}
	if err := Save(first); err != nil {
		t.Fatalf("Save() first-run settings: %v", err)
	}
	serverConfig, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverConfig), cacheURL) {
		t.Fatalf("server.yml did not persist the first-run cache URL: %s", serverConfig)
	}

	t.Setenv("CACHE_URL", "valkey://different.example.test:6379/2")
	second, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("second LoadFromFiles() error: %v", err)
	}
	if second.Server.Cache.URL != cacheURL || second.Server.Cache.Type != "valkey" {
		t.Fatalf("saved cache settings changed on restart = %q (%q)", second.Server.Cache.URL, second.Server.Cache.Type)
	}
}

func TestLoadParsesRuntimeArgumentsWithoutReadingFiles(t *testing.T) {
	cfg, err := Load([]string{"--config=/tmp/wordlist-config", "--data", "/tmp/wordlist-data", "--port", "64123", "--debug", "--color", "no", "--lang", "fr", "--maintenance", "email", "test", "--dry-run"})
	if err != nil {
		t.Fatal(err)
	}
	options := cfg.CLI.Runtime
	if options.ConfigDir != "/tmp/wordlist-config" || options.DataDir != "/tmp/wordlist-data" || options.Port != "64123" || !options.Debug || options.Color != "off" || options.Lang != "fr" {
		t.Fatalf("runtime options = %#v", options)
	}
	if options.Maintenance != "email" || len(options.Args) != 2 || options.Args[0] != "test" || options.Args[1] != "--dry-run" {
		t.Fatalf("remaining arguments = %#v", options.Args)
	}
	if !options.Set["debug"] || !options.Set["maintenance"] || paths.ConfigDir() != options.ConfigDir || paths.DataDir() != options.DataDir {
		t.Fatalf("parsed options were not applied: options=%#v config=%q data=%q", options, paths.ConfigDir(), paths.DataDir())
	}
}

func TestLoadPreservesLiteralServiceValues(t *testing.T) {
	for _, test := range []struct {
		value string
		want  string
	}{
		{value: "--install", want: "--install"},
		{value: "install", want: "install"},
		{value: "--status", want: "--status"},
	} {
		cfg, err := Load([]string{"--service", test.value})
		if err != nil {
			t.Fatalf("Load(--service %s): %v", test.value, err)
		}
		if got := cfg.CLI.Runtime.Service; got != test.want {
			t.Errorf("Load(--service %s) command = %q, want %q", test.value, got, test.want)
		}
	}
}

func TestLoadRejectsInvalidRuntimeArguments(t *testing.T) {
	for _, args := range [][]string{{"--unknown"}, {"--color=purple"}, {"-d"}} {
		if _, err := Load(args); err == nil {
			t.Fatalf("Load(%v) succeeded, want error", args)
		}
	}
}

func TestLoadIgnoresInvalidBooleanFlags(t *testing.T) {
	cfg, err := Load([]string{"--debug=maybe", "--i2p=perhaps", "--daemon=unknown"})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	options := cfg.CLI.Runtime
	if options.Debug || options.I2P || options.Daemon {
		t.Fatalf("invalid boolean flags changed runtime options: %#v", options)
	}
	for _, name := range []string{"debug", "i2p", "daemon"} {
		if options.Set[name] {
			t.Errorf("invalid --%s flag was marked explicit", name)
		}
	}
	if len(options.Args) != 0 {
		t.Fatalf("invalid boolean values leaked into positional arguments: %#v", options.Args)
	}
}

func TestLoadPreservesPositionalArgumentAfterBareBooleanFlag(t *testing.T) {
	cfg, err := Load([]string{"--maintenance", "backup", "verify", "--debug", "archive.zip"})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got := strings.Join(cfg.CLI.Runtime.Args, " "); got != "verify --debug archive.zip" {
		t.Fatalf("positional arguments = %q, want %q", got, "verify --debug archive.zip")
	}
}

func TestLoadValidBooleanFlagOverridesEarlierInvalidOccurrence(t *testing.T) {
	cfg, err := Load([]string{"--debug=invalid", "--debug=false"})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.CLI.Runtime.Debug || !cfg.CLI.Runtime.Set["debug"] {
		t.Fatalf("later valid debug flag was not applied: %#v", cfg.CLI.Runtime)
	}
}

func TestLoadBooleanFlagsUseSharedTruthyFalseyValues(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want RuntimeCLIConfig
	}{
		{name: "space values", args: []string{"--i2p", "yes", "--daemon", "enabled", "--debug", "1"}, want: RuntimeCLIConfig{I2P: true, Daemon: true, Debug: true}},
		{name: "equals false values", args: []string{"--i2p=no", "--daemon=disabled", "--debug=off"}, want: RuntimeCLIConfig{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := Load(test.args)
			if err != nil {
				t.Fatalf("Load(%v) error = %v", test.args, err)
			}
			got := cfg.CLI.Runtime
			if got.I2P != test.want.I2P || got.Daemon != test.want.Daemon || got.Debug != test.want.Debug {
				t.Fatalf("boolean runtime options = I2P:%t Daemon:%t Debug:%t, want %#v", got.I2P, got.Daemon, got.Debug, test.want)
			}
		})
	}
}

func TestI2PEnvironmentSeedsConfiguration(t *testing.T) {
	document := map[string]any{}
	t.Setenv("I2P_ENABLED", "enabled")
	seedI2PEnvironment(document)
	if enabled, ok := configMapValue(document, "server", "i2p", "enabled").(bool); !ok || !enabled {
		t.Fatalf("I2P init value was not seeded: %#v", document)
	}
}

func TestResolveDatabaseEnvironmentReferences(t *testing.T) {
	t.Setenv("WORDLIST_DB_TEST_URL", "https://db.example.test")
	if got := resolveDatabaseReferences("${WORDLIST_DB_TEST_URL:-fallback}"); got != "https://db.example.test" {
		t.Fatalf("resolved environment URL = %q", got)
	}
	t.Setenv("WORDLIST_DB_TEST_URL", "")
	if got := resolveDatabaseReferences("${WORDLIST_DB_TEST_URL:-fallback}"); got != "fallback" {
		t.Fatalf("empty environment default = %q", got)
	}
	if got := resolveDatabaseReferences("${WORDLIST_DB_UNSET:-fallback}"); got != "fallback" {
		t.Fatalf("default environment value = %q", got)
	}
}

func TestDatabaseCredentialChangesRequireRestart(t *testing.T) {
	current, next := defaultConfig(), defaultConfig()
	current.Server.Database.Driver = "libsql"
	current.Server.Database.URL = "libsql://db.example.test"
	current.Server.Database.Token = "old-token"
	next.Server.Database.Driver = "libsql"
	next.Server.Database.URL = "libsql://db.example.test"
	next.Server.Database.Token = "new-token"
	current.ApplyReload(next)
	if !current.PendingRestart() {
		t.Fatal("database credential change did not require restart")
	}
	if current.Server.Database.Token != "old-token" {
		t.Fatal("database token changed before restart")
	}
}

func TestCacheChangesRequireRestart(t *testing.T) {
	current, next := defaultConfig(), defaultConfig()
	next.Server.Cache.Type = "redis"
	next.Server.Cache.Host = "cache.example.test"
	current.ApplyReload(next)
	if !current.PendingRestart() {
		t.Fatal("cache configuration change did not require restart")
	}
	if current.Server.Cache.Type != "memory" || current.Server.Cache.Host != "localhost" {
		t.Fatalf("cache settings changed before restart: %#v", current.Server.Cache)
	}
	if !strings.Contains(strings.Join(current.RestartSettings(), ","), "server.cache") {
		t.Fatalf("restart settings = %v", current.RestartSettings())
	}
}

func TestAuditGroupChangesRequireRestartAndRetainActiveGroup(t *testing.T) {
	current, next := defaultConfig(), defaultConfig()
	current.Server.Logs.Audit.Group = "service-readers"
	next.Server.Logs.Audit.Group = "operations"
	current.ApplyReload(next)
	if !current.PendingRestart() {
		t.Fatal("audit group change did not require restart")
	}
	if current.Server.Logs.Audit.Group != "service-readers" {
		t.Fatalf("active audit group changed before restart: %q", current.Server.Logs.Audit.Group)
	}
	if !strings.Contains(strings.Join(current.RestartSettings(), ","), "server.logs.audit.group") {
		t.Fatalf("restart settings = %v", current.RestartSettings())
	}
}

func TestDebugEndpointChangesRequireRestartAndRetainActiveRoutes(t *testing.T) {
	current, next := defaultConfig(), defaultConfig()
	next.Server.Debug.Pprof = false
	next.Server.Debug.RuntimeEndpoints = false
	current.ApplyReload(next)
	if !current.PendingRestart() {
		t.Fatal("debug endpoint changes did not require restart")
	}
	if !current.Server.Debug.Pprof || !current.Server.Debug.RuntimeEndpoints {
		t.Fatalf("debug routes changed before restart: %#v", current.Server.Debug)
	}
	if !strings.Contains(strings.Join(current.RestartSettings(), ","), "server.debug.pprof") || !strings.Contains(strings.Join(current.RestartSettings(), ","), "server.debug.runtime_endpoints") {
		t.Fatalf("restart settings = %v", current.RestartSettings())
	}
}

func TestValidateMaintenance(t *testing.T) {
	settings := MaintenanceConfig{
		SelfHealing: MaintenanceSelfHealingConfig{RetryInterval: "invalid", MaxAttempts: -1},
		Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 100, LogRetentionDays: 0},
	}
	validateMaintenance(&settings)
	if settings.SelfHealing.RetryInterval != "30s" || settings.SelfHealing.RetryIntervalDuration != 30*time.Second || settings.SelfHealing.MaxAttempts != 0 || settings.Cleanup.DiskThreshold != 90 || settings.Cleanup.LogRetentionDays != 7 {
		t.Fatalf("invalid maintenance settings were not reset to defaults: %#v", settings)
	}
	settings = MaintenanceConfig{
		SelfHealing: MaintenanceSelfHealingConfig{RetryInterval: "45s", MaxAttempts: 5},
		Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 95, LogRetentionDays: 30},
		Notify:      MaintenanceNotifyConfig{OnEnter: true, OnExit: false},
	}
	validateMaintenance(&settings)
	if settings.SelfHealing.RetryIntervalDuration != 45*time.Second || settings.SelfHealing.MaxAttempts != 5 || settings.Cleanup.DiskThreshold != 95 || settings.Cleanup.LogRetentionDays != 30 || !settings.Notify.OnEnter || settings.Notify.OnExit {
		t.Fatalf("valid maintenance settings changed: %#v", settings)
	}
}

func TestValidateAnnouncementsDropsInvalidEntries(t *testing.T) {
	settings := AnnouncementsConfig{Enabled: true, Messages: []AnnouncementItem{
		{ID: "maintenance-1", Type: "warning", Title: "Maintenance", Message: "Scheduled work.", Start: "2026-01-01T00:00:00Z", End: "2026-01-02T00:00:00Z", Dismissible: true},
		{ID: "maintenance-1", Type: "info", Title: "Duplicate", Message: "Duplicate id.", Start: "2026-01-01T00:00:00Z", End: "2026-01-02T00:00:00Z"},
		{ID: "bad id", Type: "fatal", Title: "Invalid", Message: "Invalid values.", Start: "2026-01-02T00:00:00+02:00", End: "2026-01-01T00:00:00Z"},
	}}
	validateAnnouncements(&settings)
	if len(settings.Messages) != 1 || settings.Messages[0].ID != "maintenance-1" {
		t.Fatalf("validated announcements = %#v", settings.Messages)
	}
}

func TestValidateGeoIPAndSecurityIPLists(t *testing.T) {
	geo := GeoIPConfig{DenyCountries: []string{" cn ", "CN", "bad"}, AllowCountries: []string{"us", "1A"}, UnknownBehavior: " DENY ", TorBehavior: "invalid", Presets: map[string][]string{"office": {"ca", "bad"}}}
	validateGeoIP(&geo)
	if !reflect.DeepEqual(geo.DenyCountries, []string{"CN"}) || !reflect.DeepEqual(geo.AllowCountries, []string{"US"}) || !reflect.DeepEqual(geo.Presets["office"], []string{"CA"}) {
		t.Fatalf("validated GeoIP policy = %#v", geo)
	}
	if geo.UnknownBehavior != "deny" || geo.TorBehavior != "allow" || geo.ContentRestrictions == nil {
		t.Fatalf("validated GeoIP behavior/content defaults = %#v", geo)
	}
	security := SecurityConfig{Allowlist: []IPListEntry{{CIDR: "192.0.2.1"}, {CIDR: "invalid"}}, BlockedIPs: []IPListEntry{{CIDR: "2001:db8::/32"}}}
	validateSecurity(&security)
	if len(security.Allowlist) != 1 || security.Allowlist[0].CIDR != "192.0.2.1/32" || len(security.BlockedIPs) != 1 || security.BlockedIPs[0].CIDR != "2001:db8::/32" {
		t.Fatalf("validated security IP lists = %#v", security)
	}
}

func TestValidateGeoIPContentRestrictions(t *testing.T) {
	geo := GeoIPConfig{ContentRestrictions: map[string][]string{
		" us ":  {"word:11111", "word:11111", "word:77777", "post:11111", "word:1111"},
		"tor":   {"word:66666"},
		"XXL":   {"word:22222"},
		"bogus": {"word:33333"},
	}}
	validateGeoIP(&geo)
	want := map[string][]string{"US": {"word:11111"}, "TOR": {"word:66666"}}
	if !reflect.DeepEqual(geo.ContentRestrictions, want) {
		t.Fatalf("validated content restrictions = %#v, want %#v", geo.ContentRestrictions, want)
	}
}

func TestAbuseDetectionDefaultsAndDurationValidation(t *testing.T) {
	cfg := defaultConfig().Server.Security.AbuseDetection
	if cfg.RequestFlood.Multiplier != 10 || cfg.RequestFlood.WindowDuration != time.Minute || cfg.RequestFlood.BlockDurationValue != time.Hour || !cfg.AutoBlockIP || !cfg.AutoAlert {
		t.Fatalf("abuse-detection defaults = %#v", cfg)
	}
	cfg.RequestFlood.Multiplier = 1_000_001
	cfg.RequestFlood.Window = "25h"
	cfg.RequestFlood.BlockDuration = "0s"
	validateAbuseDetection(&cfg)
	if cfg.RequestFlood.Multiplier != 10 || cfg.RequestFlood.Window != "60s" || cfg.RequestFlood.WindowDuration != time.Minute || cfg.RequestFlood.BlockDuration != "1h" || cfg.RequestFlood.BlockDurationValue != time.Hour {
		t.Fatalf("invalid abuse-detection settings were not reset to defaults: %#v", cfg.RequestFlood)
	}
}

func TestValidateBlocklists(t *testing.T) {
	cfg := defaultConfig().Server.Security.Blocklists
	if !cfg.Enabled || !cfg.AutoUpdate || cfg.Action != "reject" || !cfg.LogBlocked || len(cfg.ExtraSources) != 0 {
		t.Fatalf("blocklist defaults = %#v", cfg)
	}
	cfg.Action = "invalid"
	cfg.ExtraSources = []BlocklistSourceEntry{
		{ID: "valid-ip_1", Type: "ip", URL: "https://example.test/list", Enabled: true},
		{ID: "bad_scheme", Type: "domain", URL: "http://example.test/list", Enabled: true},
		{ID: "firehol_level1", Type: "ip", URL: "https://example.test/list", Enabled: true},
		{ID: "invalid_type", Type: "mixed", URL: "https://example.test/list", Enabled: true},
		{ID: "domain-cidr", Type: "domain", Format: "cidr", URL: "https://example.test/list", Enabled: true},
		{ID: "bad-format", Type: "ip", Format: "json", URL: "https://example.test/list", Enabled: true},
	}
	validateBlocklists(&cfg)
	if cfg.Action != "reject" || len(cfg.ExtraSources) != 1 || cfg.ExtraSources[0].ID != "valid-ip_1" || cfg.ExtraSources[0].Format != "auto" {
		t.Fatalf("validated blocklist config = %#v", cfg)
	}
}

func TestValidateAuditLogOptions(t *testing.T) {
	valid := AuditLogConfig{Filename: "events.jsonl", Format: "json", Rotate: "weekly,50MB", Keep: "12m"}
	validateAuditLog(&valid)
	if valid.Filename != "events.jsonl" || valid.Rotate != "weekly,50MB" || valid.Keep != "12m" {
		t.Fatalf("valid audit options were replaced: %#v", valid)
	}
	invalid := AuditLogConfig{Filename: "../events.log", Format: "text", Rotate: "sometimes", Keep: "forever-ish"}
	validateAuditLog(&invalid)
	defaults := defaultConfig().Server.Logs.Audit
	validateAuditLog(&defaults)
	if invalid.Filename != defaults.Filename || invalid.Format != defaults.Format || invalid.Rotate != defaults.Rotate || invalid.Keep != defaults.Keep {
		t.Fatalf("invalid audit options were not reset: %#v", invalid)
	}
}

func TestValidateAccessLogOptions(t *testing.T) {
	valid := AccessLogConfig{Format: "custom", Custom: "{remote_ip} {method} {path}"}
	validateAccessLog(&valid)
	if valid.Format != "custom" || valid.Custom == "" {
		t.Fatalf("valid access log options were replaced: %#v", valid)
	}
	invalid := AccessLogConfig{Format: "unsupported", Custom: "{path}\nforged"}
	validateAccessLog(&invalid)
	defaults := defaultConfig().Server.Logs.Access
	if invalid.Format != defaults.Format || invalid.Custom != defaults.Custom {
		t.Fatalf("invalid access log options were not reset: %#v", invalid)
	}
}

func TestValidateLogsInheritsDefaultsAndKeepsKindOverrides(t *testing.T) {
	logs := LogsConfig{
		Level:    "warn",
		Defaults: LogDefaultsConfig{Custom: "{datetime} {message}", Rotate: "yearly,2GB", Keep: "3"},
		Access:   AccessLogConfig{Format: "custom"},
		Server:   LogFileConfig{Format: "json"},
		Error:    LogFileConfig{Format: "text", Rotate: "daily", Keep: "7d"},
		Audit:    AuditLogConfig{Enabled: true, Format: "json", Rotate: "daily", Keep: "12m", Events: AuditEventConfig{Security: true}},
		Security: LogFileConfig{Format: "syslog"},
		Debug:    DebugLogConfig{LogFileConfig: LogFileConfig{Format: "json"}, Enabled: true},
	}
	validateLogs(&logs)
	if logs.Level != "warn" || logs.Access.Custom != logs.Defaults.Custom || logs.Access.Rotate != "monthly" || logs.Access.Keep != "3" {
		t.Fatalf("access settings did not retain override and defaults: %#v", logs.Access)
	}
	if logs.Server.Rotate != "yearly,2GB" || logs.Server.Keep != "3" || logs.Server.Filename != "server.log" {
		t.Fatalf("server settings did not inherit defaults: %#v", logs.Server)
	}
	if logs.Error.Rotate != "daily" || logs.Error.Keep != "7d" || logs.Audit.Rotate != "daily" || logs.Audit.Keep != "12m" || logs.Security.Format != "syslog" || !logs.Debug.Enabled {
		t.Fatalf("per-kind logging options changed unexpectedly: %#v", logs)
	}
}

func TestValidateLogsResetsInvalidValues(t *testing.T) {
	logs := LogsConfig{
		Level:    "trace",
		Defaults: LogDefaultsConfig{Custom: "bad\nformat", Rotate: "daily,weekly", Keep: "soon"},
		Access:   AccessLogConfig{Filename: "../access.log", Format: "custom", Custom: "", Rotate: "monthly,weekly", Keep: "bad"},
		Server:   LogFileConfig{Filename: "bad\nname", Format: "syslog", Rotate: "bad", Keep: "bad"},
		Audit:    AuditLogConfig{Filename: "../audit.log", Format: "text", Rotate: "bad", Keep: "bad", Group: "bad group"},
		Security: LogFileConfig{Format: "bad"},
	}
	validateLogs(&logs)
	if logs.Level != "" || logs.Defaults.Custom != "" || logs.Defaults.Rotate != "weekly,50MB" || logs.Defaults.Keep != "none" {
		t.Fatalf("invalid global logging settings not reset: %#v", logs)
	}
	if logs.Access.Filename != "access.log" || logs.Access.Format != "apache" || logs.Access.Rotate != "monthly" || logs.Access.Keep != "none" {
		t.Fatalf("invalid access logging settings not reset: %#v", logs.Access)
	}
	if logs.Server.Filename != "server.log" || logs.Server.Format != "text" || logs.Server.Rotate != "weekly,50MB" || logs.Server.Keep != "none" {
		t.Fatalf("invalid server logging settings not reset: %#v", logs.Server)
	}
	if logs.Audit.Filename != "audit.log" || logs.Audit.Format != "json" || logs.Audit.Rotate != "daily" || logs.Audit.Keep != "none" || logs.Audit.Group != "" {
		t.Fatalf("invalid audit logging settings not reset: %#v", logs.Audit)
	}
	if logs.Security.Format != "fail2ban" || logs.Security.Filename != "security.log" {
		t.Fatalf("invalid security logging settings not reset: %#v", logs.Security)
	}
}

func TestMigrateLegacyLogSettingsToCanonicalPaths(t *testing.T) {
	document := map[string]any{"server": map[string]any{"logging": map[string]any{"level": "warn", "access_format": "nginx"}}}
	migrateLegacyLogSettings(document)
	if got := configMapValue(document, "server", "logs", "level"); got != "warn" {
		t.Fatalf("migrated log level = %#v", got)
	}
	if got := configMapValue(document, "server", "logs", "access", "format"); got != "nginx" {
		t.Fatalf("migrated access format = %#v", got)
	}
	if _, exists := configMapValue(document, "server", "logging").(map[string]any); exists {
		t.Fatal("empty legacy logging section remains after migration")
	}

	document = map[string]any{"server": map[string]any{
		"logging": map[string]any{"level": "error", "access_format": "nginx"},
		"logs":    map[string]any{"level": "debug", "access": map[string]any{"format": "json"}},
	}}
	migrateLegacyLogSettings(document)
	if got := configMapValue(document, "server", "logs", "level"); got != "debug" {
		t.Fatalf("canonical log level was overwritten: %#v", got)
	}
	if got := configMapValue(document, "server", "logs", "access", "format"); got != "json" {
		t.Fatalf("canonical access format was overwritten: %#v", got)
	}
}

func TestMigrateLegacyPerKindLogSettings(t *testing.T) {
	document := map[string]any{"server": map[string]any{
		"logging": map[string]any{
			"server": map[string]any{"filename": "legacy-server.log", "format": "json", "rotate": "daily", "keep": "7d"},
			"audit":  map[string]any{"filename": "legacy-audit.log", "format": "json", "rotate": "weekly", "keep": "30d"},
		},
		"logs": map[string]any{
			"server": map[string]any{"filename": "server.log", "format": "text"},
		},
	}}

	migrateLegacyLogSettings(document)
	if got := configMapValue(document, "server", "logs", "server"); !reflect.DeepEqual(got, map[string]any{
		"filename": "server.log", "format": "text", "rotate": "daily", "keep": "7d",
	}) {
		t.Fatalf("server log settings = %#v", got)
	}
	if got := configMapValue(document, "server", "logs", "audit"); !reflect.DeepEqual(got, map[string]any{
		"filename": "legacy-audit.log", "format": "json", "rotate": "weekly", "keep": "30d",
	}) {
		t.Fatalf("audit log settings = %#v", got)
	}
	if configMapValue(document, "server", "logging") != nil {
		t.Fatal("legacy logging section remains after all per-kind settings migrated")
	}
}

func TestValidateDiskLowNotifications(t *testing.T) {
	cfg := DiskLowNotificationConfig{Enabled: true, ThresholdPercent: 100, Repeat: "-1m"}
	validateDiskLowNotifications(&cfg)
	if cfg.ThresholdPercent != 85 || cfg.Repeat != "24h" {
		t.Fatalf("invalid disk-low settings were not reset: %#v", cfg)
	}
	cfg = DiskLowNotificationConfig{Enabled: false, ThresholdPercent: 75, Repeat: "2h"}
	validateDiskLowNotifications(&cfg)
	if cfg.Enabled || cfg.ThresholdPercent != 75 || cfg.Repeat != "2h" {
		t.Fatalf("valid disk-low settings changed: %#v", cfg)
	}
}

func TestValidateDatabaseErrorNotifications(t *testing.T) {
	cfg := DatabaseErrorNotificationConfig{Enabled: true, Failures: 0, Repeat: "0s"}
	validateDatabaseErrorNotifications(&cfg)
	if cfg.Failures != 3 || cfg.Repeat != "24h" {
		t.Fatalf("invalid database-error settings were not reset: %#v", cfg)
	}
	cfg = DatabaseErrorNotificationConfig{Enabled: false, Failures: 5, Repeat: "2h"}
	validateDatabaseErrorNotifications(&cfg)
	if cfg.Enabled || cfg.Failures != 5 || cfg.Repeat != "2h" {
		t.Fatalf("valid database-error settings changed: %#v", cfg)
	}
}

func TestValidateWebUINotifications(t *testing.T) {
	cfg := WebUINotificationConfig{Position: "center", Duration: -1, WarningDuration: -5}
	validateWebUINotifications(&cfg)
	if cfg.Position != "top-right" || cfg.Duration != 3 || cfg.WarningDuration != 5 {
		t.Fatalf("invalid WebUI notification settings were not reset: %#v", cfg)
	}
	cfg = WebUINotificationConfig{Position: "bottom-left", Duration: 0, WarningDuration: 8}
	validateWebUINotifications(&cfg)
	if cfg.Position != "bottom-left" || cfg.Duration != 0 || cfg.WarningDuration != 8 {
		t.Fatalf("valid WebUI notification settings changed: %#v", cfg)
	}
}

func TestValidateI2PBounds(t *testing.T) {
	cfg := I2PConfig{VirtualPort: 65536, InboundLength: 8, OutboundLength: -1, InboundQuantity: 17, OutboundQuantity: 0, SignatureType: 7, BootstrapTimeout: 29}
	validateI2P(&cfg)
	defaults := defaultConfig().Server.I2P
	if cfg.SAMAddress != defaults.SAMAddress || cfg.VirtualPort != defaults.VirtualPort || cfg.InboundLength != defaults.InboundLength || cfg.OutboundLength != defaults.OutboundLength || cfg.InboundQuantity != defaults.InboundQuantity || cfg.OutboundQuantity != defaults.OutboundQuantity || cfg.BootstrapTimeout != defaults.BootstrapTimeout {
		t.Fatalf("invalid I2P settings did not reset to defaults: %#v", cfg)
	}
}

func TestValidateTorBoundsAndBandwidth(t *testing.T) {
	cfg := TorConfig{MaxCircuits: 129, StartupTimeout: 9, CircuitTimeout: 301, BootstrapTimeout: 601,
		MaxStreamsPerCircuit: 501, NumIntroPoints: 2, VirtualPort: 0, BandwidthRate: "bad", BandwidthBurst: "bad", MaxMonthlyBandwidth: "bad"}
	validateTor(&cfg)
	defaults := defaultConfig().Server.Tor
	if cfg.MaxCircuits != defaults.MaxCircuits || cfg.StartupTimeout != defaults.StartupTimeout || cfg.CircuitTimeout != defaults.CircuitTimeout ||
		cfg.BootstrapTimeout != defaults.BootstrapTimeout || cfg.MaxStreamsPerCircuit != defaults.MaxStreamsPerCircuit || cfg.NumIntroPoints != defaults.NumIntroPoints ||
		cfg.VirtualPort != defaults.VirtualPort || cfg.BandwidthRate != defaults.BandwidthRate || cfg.BandwidthBurst != defaults.BandwidthBurst || cfg.MaxMonthlyBandwidth != defaults.MaxMonthlyBandwidth {
		t.Fatalf("invalid Tor settings did not reset to defaults: %#v", cfg)
	}
	cfg = defaults
	cfg.MaxMonthlyBandwidth = "unlimited"
	validateTor(&cfg)
	if cfg.MaxMonthlyBandwidth != "unlimited" {
		t.Fatalf("unlimited monthly bandwidth rejected: %#v", cfg)
	}
}

func TestCacheConfigurationDefaults(t *testing.T) {
	cfg := defaultConfig().Server.Cache
	if cfg.Type != "memory" || cfg.Host != "localhost" || cfg.Port != 6379 || cfg.DB != 0 || cfg.TLS || !cfg.TLSSkipVerify || cfg.PoolSize != 10 || cfg.MinIdle != 2 || cfg.Timeout != "5s" || cfg.Prefix != "wordList:" || cfg.TTL != "1h" {
		t.Fatalf("cache defaults = %#v", cfg)
	}
}

func TestValidateCacheConfiguration(t *testing.T) {
	t.Run("invalid values reset independently", func(t *testing.T) {
		cfg := CacheConfig{Type: "unknown", URL: "not a URL", Host: " ", Port: 70000, DB: -1, PoolSize: 0, MinIdle: 11, Timeout: "invalid", Prefix: " ", TTL: "0s", TLSCA: "../ca.pem", TLSCert: "client.pem"}
		validateCache(&cfg)
		defaults := defaultConfig().Server.Cache
		if cfg.Type != defaults.Type || cfg.URL != "" || cfg.Host != defaults.Host || cfg.Port != defaults.Port || cfg.DB != defaults.DB || cfg.PoolSize != defaults.PoolSize || cfg.MinIdle != defaults.MinIdle || cfg.Timeout != defaults.Timeout || cfg.Prefix != defaults.Prefix || cfg.TTL != defaults.TTL || cfg.TLSCA != "" || cfg.TLSCert != "" || cfg.TLSKey != "" {
			t.Fatalf("invalid cache values were not reset: %#v", cfg)
		}
		if cfg.TimeoutDuration != 5*time.Second || cfg.TTLDuration != time.Hour {
			t.Fatalf("cache duration values = timeout %s, ttl %s", cfg.TimeoutDuration, cfg.TTLDuration)
		}
	})

	t.Run("valid URL takes precedence over individual connection settings", func(t *testing.T) {
		cfg := defaultConfig().Server.Cache
		cfg.Type = "valkey"
		cfg.URL = "valkey://cache.example.test:6380/3"
		cfg.Host = "ignored.example.test"
		cfg.Port = 6380
		validateCache(&cfg)
		if cfg.URL != "valkey://cache.example.test:6380/3" || cfg.Host != "ignored.example.test" || cfg.Port != 6380 {
			t.Fatalf("valid cache URL or individual settings changed: %#v", cfg)
		}
	})
	t.Run("unix socket URL selects valkey and database", func(t *testing.T) {
		cfg := defaultConfig().Server.Cache
		cfg.URL = "unix:///run/valkey/valkey.sock?db=4"
		validateCache(&cfg)
		if cfg.Type != "valkey" || cfg.URL != "unix:///run/valkey/valkey.sock?db=4" || cfg.DB != 4 || cfg.TLS {
			t.Fatalf("validated Unix socket cache = %#v", cfg)
		}
	})
	t.Run("invalid unix socket URL falls back to field settings", func(t *testing.T) {
		cfg := defaultConfig().Server.Cache
		cfg.URL = "unix://relative/valkey.sock?db=0"
		validateCache(&cfg)
		if cfg.URL != "" || cfg.Type != "memory" {
			t.Fatalf("invalid Unix socket URL was retained: %#v", cfg)
		}
	})
}

func TestSMTPEnvironmentSeedsConfiguration(t *testing.T) {
	t.Setenv("SMTP_HOST", "relay.example.test")
	t.Setenv("SMTP_PORT", "465")
	t.Setenv("SMTP_USERNAME", "operator")
	t.Setenv("SMTP_PASSWORD", "secret-value")
	t.Setenv("SMTP_TLS", "TLS")
	t.Setenv("SMTP_FROM_NAME", "WordList")
	t.Setenv("SMTP_FROM_EMAIL", "no-reply@example.test")

	document := map[string]any{}
	seedSMTPEnvironment(document)
	if configMapValue(document, "server", "notifications", "email", "smtp", "host") != "relay.example.test" || configMapValue(document, "server", "notifications", "email", "smtp", "port") != 465 || configMapValue(document, "server", "notifications", "email", "smtp", "username") != "operator" || configMapValue(document, "server", "notifications", "email", "from", "name") != "WordList" || configMapValue(document, "server", "notifications", "email", "from", "email") != "no-reply@example.test" {
		t.Fatalf("SMTP init values were not seeded: %#v", document)
	}
	if configMapValue(document, "server", "notifications", "email", "smtp", "password") != nil {
		t.Fatal("SMTP password was exposed to the non-secret configuration document")
	}
}

func TestSMTPPasswordIsNeverJSONEncoded(t *testing.T) {
	encoded, err := json.Marshal(SMTPConfig{Host: "relay.example.test", Password: "private-value"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private-value") || strings.Contains(string(encoded), "Password") {
		t.Fatalf("SMTP password leaked into JSON: %s", encoded)
	}
}

func TestValidateSchedulerFallbacks(t *testing.T) {
	cfg := SchedulerConfig{Timezone: "Bad/Zone", CatchUpWindow: "0s", Tasks: map[string]SchedulerTaskConfig{
		"valid": {Timeout: "2m"}, "default": {}, "invalid": {Timeout: "0s"},
	}}
	validateScheduler(&cfg)
	if cfg.Timezone != "America/New_York" || cfg.CatchUpDuration != time.Hour || cfg.CatchUpWindow != "1h" {
		t.Fatalf("scheduler fallback config = %#v", cfg)
	}
	if cfg.Tasks["valid"].Timeout != "2m" || cfg.Tasks["default"].Timeout != "1h" || cfg.Tasks["invalid"].Timeout != "1h" {
		t.Fatalf("scheduler task timeout defaults = %#v", cfg.Tasks)
	}
}

func TestSaveSchedulerTaskEnabledPreservesMaintenanceSettings(t *testing.T) {
	previousConfig, previousData := paths.ConfigDir(), paths.DataDir()
	dir := t.TempDir()
	paths.Init(dir, dir)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(areaDir, "maintenance.yml")
	if err := os.WriteFile(path, []byte("server:\n  backup:\n    retention:\n      daily: 7\n  scheduler:\n    tasks:\n      backup_daily:\n        schedule: '@hourly'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveSchedulerTaskEnabled("backup_daily", false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	serverValues := document["server"].(map[string]any)
	tasks := serverValues["scheduler"].(map[string]any)["tasks"].(map[string]any)
	backupTask := tasks["backup_daily"].(map[string]any)
	if backupTask["enabled"] != false {
		t.Fatalf("default-sourced task setting was not written to server.yml: %s", data)
	}
	areaData, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(areaData), "schedule: '@hourly'") || !strings.Contains(string(areaData), "daily: 7") {
		t.Fatalf("existing drop-in settings changed: %s (error %v)", areaData, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "server.yml")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("server config mode = %v, error = %v; want 0600", info, err)
	}
}

func TestValidateTrustedProxyClientIPHeader(t *testing.T) {
	cfg := TrustedProxyConfig{ClientIPHeader: " cf-connecting-ip "}
	validateTrustedProxy(&cfg)
	if cfg.ClientIPHeader != "CF-Connecting-IP" {
		t.Fatalf("canonical client IP header = %q", cfg.ClientIPHeader)
	}
	cfg.ClientIPHeader = "X-Untrusted-Header"
	validateTrustedProxy(&cfg)
	if cfg.ClientIPHeader != "auto" {
		t.Fatalf("invalid client IP header fallback = %q", cfg.ClientIPHeader)
	}
}

func TestValidateUpdate(t *testing.T) {
	cfg := UpdateConfig{Branch: " Rolling ", AutoInstall: true, DeferDays: 500}
	validateUpdate(&cfg)
	if cfg.Branch != "devel" || !cfg.AutoInstall || cfg.DeferDays != 0 {
		t.Fatalf("validated update config = %#v", cfg)
	}
	cfg = UpdateConfig{Branch: "unknown", DeferDays: -1}
	validateUpdate(&cfg)
	if cfg.Branch != "stable" || cfg.DeferDays != 0 {
		t.Fatalf("invalid update config defaults = %#v", cfg)
	}
}

func TestValidateSecurityReportRetention(t *testing.T) {
	cfg := defaultConfig()
	if cfg.Server.Security.Reports.RetentionDays != 365 {
		t.Fatalf("default report retention = %d, want 365 days", cfg.Server.Security.Reports.RetentionDays)
	}
	cfg.Server.Security.Reports.RetentionDays = 0
	validateSecurity(&cfg.Server.Security)
	if cfg.Server.Security.Reports.RetentionDays != 365 {
		t.Fatalf("invalid report retention fallback = %d, want 365 days", cfg.Server.Security.Reports.RetentionDays)
	}
	cfg.Server.Security.Reports.RetentionDays = 36500
	validateSecurity(&cfg.Server.Security)
	if cfg.Server.Security.Reports.RetentionDays != 36500 {
		t.Fatalf("positive report retention = %d, want 36500 days", cfg.Server.Security.Reports.RetentionDays)
	}
}

func TestHelpContentLanguageFallbacks(t *testing.T) {
	cfg := defaultConfig()
	cfg.Server.Pages.Help.Content = map[string]any{"fr": "Bonjour", "default": "Welcome"}
	if got := cfg.HelpContent("fr"); got != "Bonjour" {
		t.Fatalf("French help content = %q", got)
	}
	if got := cfg.HelpContent("de"); got != "Welcome" {
		t.Fatalf("default help content = %q", got)
	}
	cfg.Server.Pages.Help.Content = map[string]any{"es": "Hola", "fr": "Bonjour"}
	if got := cfg.HelpContent("de"); got != "" {
		t.Fatalf("help content without a requested or default language = %q, want built-in fallback", got)
	}
	cfg.Server.Pages.Help.Content = map[string]string{"es": "Hola", "fr": "Bonjour"}
	if got := cfg.HelpContent("de"); got != "" {
		t.Fatalf("string-map help content without a requested or default language = %q, want built-in fallback", got)
	}
	cfg.Server.Pages.Help.Content = "One language for every request"
	if got := cfg.HelpContent("ar"); got != "One language for every request" {
		t.Fatalf("scalar help content = %q", got)
	}
}

func TestOperatorContentRequiresRequestLanguageOrDefault(t *testing.T) {
	cfg := defaultConfig()
	cfg.Server.Branding.Content = map[string]BrandingContent{
		"privacy": {Format: "md", Body: map[string]any{"fr": "Politique française", "default": "Default policy", "es": "Política española"}},
	}
	format, body, ok := cfg.OperatorContent("privacy", "fr")
	if !ok || format != "md" || body != "Politique française" {
		t.Fatalf("French operator content = %q %q %t", format, body, ok)
	}
	format, body, ok = cfg.OperatorContent("privacy", "de")
	if !ok || format != "md" || body != "Default policy" {
		t.Fatalf("default operator content = %q %q %t", format, body, ok)
	}
	cfg.Server.Branding.Content["privacy"] = BrandingContent{Format: "md", Body: map[string]any{"fr": "Politique française", "es": "Política española"}}
	if _, _, ok := cfg.OperatorContent("privacy", "ar"); ok {
		t.Fatal("operator content without a matching language or default must leave built-in content in place")
	}
	if _, _, ok := cfg.OperatorContent("terms", "en"); ok {
		t.Fatal("missing operator content should leave the built-in page in place")
	}
	cfg.Server.Branding.Content["privacy"] = BrandingContent{Format: "invalid", Body: "unusable"}
	if _, _, ok := cfg.OperatorContent("privacy", "en"); ok {
		t.Fatal("invalid content format must be ignored")
	}
}

func TestSaveUpdateBranchWritesServerConfigWhenDefaultSuppliesValue(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(areaDir, "maintenance.yml")
	if err := os.WriteFile(path, []byte("server:\n  backup:\n    retention:\n      daily: 7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveUpdateBranch("rolling"); err != nil {
		t.Fatalf("SaveUpdateBranch() error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "branch: devel") {
		t.Fatalf("server.yml lacks changed update branch: %s", data)
	}
	area, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(area), "daily: 7") {
		t.Fatalf("existing drop-in changed: %s (error %v)", area, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "server.yml")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("server config mode = %v, error = %v; want 0600", info, err)
	}
}

func TestSaveServerModeUpdatesServerConfig(t *testing.T) {
	previousConfig, previousData := paths.ConfigDir(), paths.DataDir()
	dir := t.TempDir()
	paths.Init(dir, dir)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	configFile := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  baseurl: /wordlist\n"), 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	maintenanceFile := filepath.Join(areaDir, "maintenance.yml")
	if err := os.WriteFile(maintenanceFile, []byte("server:\n  update:\n    branch: beta\n  backup:\n    retention:\n      daily: 7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveServerMode(" Development "); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mode: development", "baseurl: /wordlist"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("server configuration lacks %q: %s", want, data)
		}
	}
	maintenance, err := os.ReadFile(maintenanceFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"branch: beta", "daily: 7"} {
		if !strings.Contains(string(maintenance), want) {
			t.Errorf("maintenance drop-in lacks %q: %s", want, maintenance)
		}
	}
	if strings.Contains(string(maintenance), "mode:") {
		t.Errorf("server mode was written to maintenance drop-in: %s", maintenance)
	}
	if err := SaveServerMode("unsafe"); err == nil {
		t.Fatal("unsupported server mode was accepted")
	}
}

func TestTokenConfigurationValidation(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int
		valid bool
	}{
		{value: "1y", want: 365 * 24 * 60 * 60, valid: true},
		{value: "7d", want: 7 * 24 * 60 * 60, valid: true},
		{value: "30m", want: 30 * 60, valid: true},
		{value: "0d", valid: false},
		{value: "11y", valid: false},
		{value: "invalid", valid: false},
	} {
		got, ok := parseTokenCookieMaxAge(test.value)
		if got != test.want || ok != test.valid {
			t.Errorf("parseTokenCookieMaxAge(%q) = (%d, %v), want (%d, %v)", test.value, got, ok, test.want, test.valid)
		}
	}
	cfg := TokensConfig{MaxLinked: 0, CookieMaxAge: "invalid", IdlePurgeDays: -1}
	validateTokens(&cfg)
	if cfg.MaxLinked != 25 || cfg.CookieMaxAge != "1y" || cfg.CookieMaxAgeSec != 365*24*60*60 || cfg.IdlePurgeDays != 0 {
		t.Fatalf("validated token config = %#v", cfg)
	}
}

func TestValidateI18N(t *testing.T) {
	t.Run("invalid default resets to English", func(t *testing.T) {
		cfg := I18NConfig{DefaultLanguage: "ja", AvailableLanguages: i18n.Codes()}
		validateI18N(&cfg)
		if cfg.DefaultLanguage != "en" {
			t.Fatalf("default language = %q, want en", cfg.DefaultLanguage)
		}
	})
	t.Run("required locales cannot be disabled", func(t *testing.T) {
		cfg := I18NConfig{DefaultLanguage: "fr", AvailableLanguages: []string{"en", "fr"}}
		validateI18N(&cfg)
		if !reflect.DeepEqual(cfg.AvailableLanguages, i18n.Codes()) {
			t.Fatalf("available languages = %v, want all embedded locales %v", cfg.AvailableLanguages, i18n.Codes())
		}
	})
	t.Run("case and whitespace are normalized", func(t *testing.T) {
		cfg := I18NConfig{DefaultLanguage: " FR ", AvailableLanguages: append(i18n.RequiredCodes(), " ")}
		// Empty entries are invalid rather than silently discarded.
		validateI18N(&cfg)
		if cfg.DefaultLanguage != "fr" || !reflect.DeepEqual(cfg.AvailableLanguages, i18n.Codes()) {
			t.Fatalf("normalized config = %#v", cfg)
		}
	})
}

func TestMarshalConfigYAMLUsesSpecificationOrderAndPreservesUnknownKeys(t *testing.T) {
	first := map[string]any{
		"web":  map[string]any{"robots": map[string]any{"unknown": "web-value"}},
		"cli":  map[string]any{"update": map[string]any{"enabled": true}},
		"data": map[string]any{"cve": map[string]any{"unknown": "data-value"}},
		"server": map[string]any{
			"seo":  map[string]any{"unknown": "seo-value"},
			"mode": "production", "address": "[::]", "port": "64820",
			"branding":    map[string]any{"unknown": "branding-value", "title": "WordList"},
			"z_extension": "z-value", "a_extension": "a-value",
		},
	}
	second := map[string]any{
		"server": map[string]any{
			"a_extension": "a-value", "branding": map[string]any{"title": "WordList", "unknown": "branding-value"},
			"port": "64820", "z_extension": "z-value", "seo": map[string]any{"unknown": "seo-value"},
			"address": "[::]", "mode": "production",
		},
		"data": map[string]any{"cve": map[string]any{"unknown": "data-value"}},
		"cli":  map[string]any{"update": map[string]any{"enabled": true}},
		"web":  map[string]any{"robots": map[string]any{"unknown": "web-value"}},
	}
	firstYAML, err := marshalConfigYAML(first)
	if err != nil {
		t.Fatal(err)
	}
	secondYAML, err := marshalConfigYAML(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstYAML, secondYAML) {
		t.Fatalf("equivalent configuration maps serialized differently:\n%s\n---\n%s", firstYAML, secondYAML)
	}
	serialized := string(firstYAML)
	ordered := []string{"server:", "    port:", "    address:", "    mode:", "    branding:", "    seo:", "    a_extension:", "    z_extension:", "data:", "cli:", "web:"}
	previous := -1
	for _, key := range ordered {
		position := strings.Index(serialized, key)
		if position < 0 || position <= previous {
			t.Fatalf("configuration YAML key %q was missing or out of order:\n%s", key, serialized)
		}
		previous = position
	}
	for _, value := range []string{"branding-value", "seo-value", "data-value", "web-value"} {
		if !strings.Contains(serialized, value) {
			t.Errorf("configuration serializer dropped unknown value %q: %s", value, serialized)
		}
	}
}

func TestSaveWithoutPreviousConfigPreservesAreaOverrides(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	areaFile := filepath.Join(areaDir, "branding.yml")
	if err := os.WriteFile(areaFile, []byte("server:\n  branding:\n    title: Operator title\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	cfg.Server.Port = "12346"
	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	area, err := os.ReadFile(areaFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(area), "title: Operator title") {
		t.Fatalf("Save() overwrote an existing area override with a default: %s", area)
	}
	loaded, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Branding.Title != "Operator title" || loaded.Server.Port != "12346" {
		t.Fatalf("saved configuration = title %q, port %q", loaded.Server.Branding.Title, loaded.Server.Port)
	}
}

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)

	cfg := defaultConfig()
	cfg.Server.Port = "12345"
	cfg.Server.Branding.Title = "Saved title"
	cfg.Server.SEO.NoIndex = true
	cfg.Web.UI.Theme = "light"
	cfg.Server.Healthz.Root.Enabled = true
	cfg.Server.Contact.DPO = DPOContactConfig{Name: "Privacy Team", Email: "dpo@example.com"}
	cfg.Server.Contact.Abuse.Email = "abuse@example.com"
	cfg.Server.Contact.Abuse.Webhooks = map[string]string{"generic": "https://hooks.example.test/abuse"}
	cfg.Server.Contact.General.Email = "general@example.com"
	cfg.Server.Contact.General.Webhooks = map[string]string{"slack": "https://hooks.example.test/general"}
	cfg.Server.Contact.Admin.Webhooks = map[string]string{"discord": "https://hooks.example.test/admin"}
	cfg.Server.Contact.Security.Webhooks = map[string]string{"generic": "https://hooks.example.test/security"}
	cfg.Server.Notifications.Email.SMTP.Host = "mail.example.test"
	cfg.Server.Notifications.Email.SMTP.Port = 2525

	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	serverConfig, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatalf("read saved server config: %v", err)
	}
	for _, expected := range []string{"title: Saved title", "noindex: true", "theme: light", "healthz:", "dpo:", "mail.example.test"} {
		if !strings.Contains(string(serverConfig), expected) {
			t.Errorf("server.yml lacks %q: %s", expected, serverConfig)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("Save generated a drop-in directory: %v", err)
	}

	loaded, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("LoadFromFiles() error = %v", err)
	}
	if loaded.Server.Port != "12345" {
		t.Errorf("loaded port = %q, want 12345", loaded.Server.Port)
	}
	if loaded.Server.Branding.Title != "Saved title" || !loaded.Server.SEO.NoIndex || loaded.Web.UI.Theme != "light" {
		t.Errorf("branding area settings were not reloaded: branding=%#v seo=%#v ui=%#v", loaded.Server.Branding, loaded.Server.SEO, loaded.Web.UI)
	}
	if !loaded.Server.Healthz.Root.Enabled {
		t.Error("root health alias setting was not persisted")
	}
	if loaded.Server.Contact.DPO.Name != "Privacy Team" || loaded.Server.Contact.DPO.Email != "dpo@example.com" || loaded.Server.Contact.Abuse.Email != "abuse@example.com" || loaded.Server.Contact.General.Email != "general@example.com" {
		t.Errorf("loaded contact configuration = %#v", loaded.Server.Contact)
	}
	if loaded.Server.Contact.Abuse.Webhooks["generic"] != "https://hooks.example.test/abuse" || loaded.Server.Contact.General.Webhooks["slack"] != "https://hooks.example.test/general" || loaded.Server.Contact.Admin.Webhooks["discord"] != "https://hooks.example.test/admin" || loaded.Server.Contact.Security.Webhooks["generic"] != "https://hooks.example.test/security" {
		t.Errorf("loaded contact webhook configuration = %#v", loaded.Server.Contact)
	}
	if loaded.Server.Notifications.Email.SMTP.Host != "mail.example.test" || loaded.Server.Notifications.Email.SMTP.Port != 2525 {
		t.Errorf("loaded SMTP configuration = %#v", loaded.Server.Notifications.Email.SMTP)
	}
	if info, err := os.Stat(filepath.Join(dir, "server.yml")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("server.yml mode = %v, error = %v; want 0600", info, err)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("configuration directory mode = %v, error = %v; want 0700", info, err)
	}
}

func TestLoadResetsNullInvalidAndDuplicateSettings(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	if err := Save(defaultConfig()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("default save created an area directory: %v", err)
	}
	content := "server:\n  port: \"12346\"\n  address: null\n  rate_limit:\n    read:\n      requests: invalid\n      window: 30\n  mode: first\n  mode: second\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Port != "12346" || loaded.Server.Address != "[::]" || loaded.Server.RateLimit.Read.Requests != 120 || loaded.Server.RateLimit.Read.Window != 30 || loaded.Server.Mode != "production" {
		t.Fatalf("invalid configuration values were not reset independently: %#v", loaded.Server)
	}
}

func TestConfigSourceLineLocatesNestedSetting(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "server.yml")
	content := "server:\n  rate_limit:\n    read:\n      requests: invalid\n"
	if err := os.WriteFile(filename, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if line := configSourceLine(filename, []string{"server", "rate_limit", "read", "requests"}); line != 4 {
		t.Fatalf("configSourceLine() = %d, want 4", line)
	}
	if line := configSourceLine(filename, []string{"server", "missing"}); line != 0 {
		t.Fatalf("configSourceLine() for missing key = %d, want 0", line)
	}
}

func TestLoadReadsMCPHelpFromPagesAreaFile(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	if err := Save(defaultConfig()); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	content := "server:\n  pages:\n    help:\n      mcp: |\n        Use `getPassphraseByCount` for a custom-length passphrase.\n"
	areaFile := filepath.Join(areaDir, "pages.yml")
	if err := os.WriteFile(areaFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("LoadFromFiles() error = %v", err)
	}
	if !strings.Contains(loaded.Server.Pages.Help.MCP, "getPassphraseByCount") {
		t.Fatalf("loaded MCP help content = %q", loaded.Server.Pages.Help.MCP)
	}
	info, err := os.Stat(areaFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("pages.yml permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestLoadReadsBrandingAndLocalizedPageContentFromAreaFile(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	if err := Save(defaultConfig()); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	content := "server:\n  branding:\n    title: Public WordList\n    content:\n      privacy:\n        format: md\n        body:\n          fr: Politique française\n          default: Default privacy policy\n"
	areaFile := filepath.Join(areaDir, "branding.yml")
	if err := os.WriteFile(areaFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("LoadFromFiles() error = %v", err)
	}
	format, localized, ok := loaded.OperatorContent("privacy", "fr")
	if !ok || format != "md" || localized != "Politique française" || loaded.Server.Branding.Title != "Public WordList" {
		t.Fatalf("loaded branding = title %q, content %q/%q/%t", loaded.Server.Branding.Title, format, localized, ok)
	}
}

func TestLoadMergesOrderedYAMLAreaFiles(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	base := defaultConfig()
	if err := Save(base); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, title := range map[string]string{"10-branding.yaml": "first drop-in", "20-branding.yml": "last drop-in"} {
		content := "server:\n  branding:\n    title: " + title + "\n"
		if err := os.WriteFile(filepath.Join(areaDir, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	var debugOutput bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&debugOutput, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	loaded, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Branding.Title != "last drop-in" {
		t.Fatalf("merged title = %q, want last drop-in", loaded.Server.Branding.Title)
	}
	loaded.LogConfigurationOverrideWinners()
	if output := debugOutput.String(); !strings.Contains(output, "configuration override winner") || !strings.Contains(output, "server.branding.title") || !strings.Contains(output, "20-branding.yml") || strings.Contains(output, "first drop-in") || strings.Contains(output, "last drop-in") {
		t.Fatalf("override debug output does not safely name the winning file/key: %q", output)
	}
	if info, err := os.Stat(areaDir); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("server.d mode = %v, error = %v; want 0700", info, err)
	}
	for _, name := range []string{"10-branding.yaml", "20-branding.yml"} {
		info, err := os.Stat(filepath.Join(areaDir, name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("%s mode = %v, error = %v; want 0600", name, info, err)
		}
	}
}

func TestResolveConfigDropInDirectoryUsesServerDAndMigratesLegacy(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "yaml.d")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "10-mail.yml"), []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveConfigDropInDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(dir, "server.d") {
		t.Fatalf("drop-in directory = %q", got)
	}
	if _, err := os.Stat(filepath.Join(got, "10-mail.yml")); err != nil {
		t.Fatalf("migrated drop-in missing: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy directory remains after rename: %v", err)
	}
}

func TestResolveConfigDropInDirectoryPrefersServerDWhenBothExist(t *testing.T) {
	dir := t.TempDir()
	serverDir, legacyDir := filepath.Join(dir, "server.d"), filepath.Join(dir, "yaml.d")
	for _, path := range []string{serverDir, legacyDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	got, err := resolveConfigDropInDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != serverDir {
		t.Fatalf("drop-in directory = %q, want %q", got, serverDir)
	}
}

func TestUpdateYAMLFileKeysPreservesCommentsAndNeighboringValues(t *testing.T) {
	file := filepath.Join(t.TempDir(), "server.yml")
	original := "# top-level\nserver:\n  # keep this comment\n  mode: production # inline\n  port: 8080\n"
	if err := os.WriteFile(file, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := updateYAMLFileKeys(file, []string{"server.mode"}, map[string]any{"server.mode": "debug"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"# top-level", "# keep this comment", "mode: debug # inline", "port: 8080"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("updated file lost %q: %s", expected, data)
		}
	}
	if strings.Index(string(data), "mode:") > strings.Index(string(data), "port:") {
		t.Fatalf("key order changed: %s", data)
	}
}

func TestLegacyKeyMigrationPreservesInvalidServerRoot(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "server.yml")
	original := []byte("server: invalid\n")
	if err := os.WriteFile(configFile, original, 0600); err != nil {
		t.Fatal(err)
	}
	migrateConfigAreaFiles(configFile)
	actual, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, original) {
		t.Fatalf("invalid server root was modified during area migration: %q", actual)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("migration created a drop-in directory: %v", err)
	}
}

func TestLegacyKeyMigrationKeepsSettingsInTheirSourceFile(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "server.yml")
	original := "server:\n  port: \"12345\"\n  custom_extension:\n    enabled: true\n  branding:\n    title: Legacy title\nproduct:\n  feature: true\n"
	if err := os.WriteFile(configFile, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	migrateConfigAreaFiles(configFile)

	serverConfig, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverConfig), "custom_extension:") || !strings.Contains(string(serverConfig), "branding:") || !strings.Contains(string(serverConfig), "product:") {
		t.Fatalf("settings were moved out of server.yml: %s", serverConfig)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("migration generated a drop-in directory: %v", err)
	}
}

func TestCanonicalWebConfigurationPaths(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	if err := Save(defaultConfig()); err != nil {
		t.Fatal(err)
	}
	serverYAML := "server:\n  cors:\n    allowed_origins: [\"https://wordlist.apimgr.us\", \"https://api.wordlist.apimgr.us\"]\n  contact:\n    security:\n      email: security@wordlist.apimgr.us\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(serverYAML), 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	webYAML := "web:\n  security:\n    report_url: https://github.com/apimgr/wordList/security/advisories/new\n    keyservers: [keys.openpgp.org, keyserver.ubuntu.com]\n    expires: '{1year}'\n    policy: |\n      Coordinated disclosure policy.\n  announcements:\n    enabled: true\n    messages:\n      - id: maintenance-2025-01\n        type: warning\n        title: Scheduled Maintenance\n        message: Maintenance begins soon.\n        start: 2025-01-14T00:00:00Z\n        end: 2025-01-15T04:00:00Z\n        dismissible: true\n"
	if err := os.WriteFile(filepath.Join(areaDir, "web.yml"), []byte(webYAML), 0600); err != nil {
		t.Fatal(err)
	}
	maintenanceYAML := "cli:\n  binary_download:\n    dir: " + filepath.Join(dir, "cli-releases") + "\n    require_auth: true\n"
	if err := os.WriteFile(filepath.Join(areaDir, "maintenance.yml"), []byte(maintenanceYAML), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.Server.CORS.AllowedOrigins, []string{"https://wordlist.apimgr.us", "https://api.wordlist.apimgr.us"}) || loaded.WebSecurity.CORS != "https://wordlist.apimgr.us,https://api.wordlist.apimgr.us" {
		t.Fatalf("CORS paths = server:%v legacy-view:%q", loaded.Server.CORS.AllowedOrigins, loaded.WebSecurity.CORS)
	}
	if loaded.Web.Security.ReportURL != "https://github.com/apimgr/wordList/security/advisories/new" || !reflect.DeepEqual(loaded.Web.Security.Keyservers, []string{"keys.openpgp.org", "keyserver.ubuntu.com"}) || loaded.WebSecurity.Admin != "security@wordlist.apimgr.us" || loaded.Web.Security.Expires != "{1year}" || loaded.Web.Security.Policy != "Coordinated disclosure policy.\n" {
		t.Fatalf("web security paths = canonical:%+v aliases:%+v", loaded.Web.Security, loaded.WebSecurity)
	}
	if !loaded.Web.Announcements.Enabled || len(loaded.Web.Announcements.Messages) != 1 || loaded.Web.Announcements.Messages[0].ID != "maintenance-2025-01" || loaded.Web.Announcements.Messages[0].Type != "warning" || !loaded.Web.Announcements.Messages[0].Dismissible {
		t.Fatalf("web announcements config = %#v", loaded.Web.Announcements)
	}
	if loaded.CLI.BinaryDownload.Dir != filepath.Join(dir, "cli-releases") || !loaded.CLI.BinaryDownload.RequireAuth {
		t.Fatalf("CLI binary-download config = %+v", loaded.CLI.BinaryDownload)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "web.yml"), []byte("web:\n  security:\n    keyservers: [https://keys.wordlist.apimgr.us]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromFiles(); err == nil || !strings.Contains(err.Error(), "web.security.keyservers") {
		t.Fatalf("invalid keyserver config error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "web.yml"), []byte("web:\n  security:\n    expires: not-a-date\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromFiles(); err == nil || !strings.Contains(err.Error(), "web.security.expires") {
		t.Fatalf("invalid security expiration config error = %v", err)
	}
}

func TestWatchConfigReloadsServerAndAreaFiles(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	base := defaultConfig()
	base.Server.Pages.Help.MCP = "Base instructions from server.yml."
	if err := Save(base); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	areaFile := filepath.Join(areaDir, "zz-runtime.yml")
	write := func(content string) {
		t.Helper()
		data := "server:\n  pages:\n    help:\n      mcp: |\n        " + content + "\n"
		if err := os.WriteFile(areaFile, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("Initial page override.")
	cfg, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	initialPort := cfg.Server.Port
	if got := cfg.MCPHelpContent(); !strings.Contains(got, "Initial page override") {
		t.Fatalf("initial MCP help = %q", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	watchDone := WatchConfig(ctx, cfg)
	write("Updated page override with a different length.")
	waitForMCPHelp(t, cfg, "Updated page override")
	brandingFile := filepath.Join(areaDir, "branding.yml")
	if err := os.WriteFile(brandingFile, []byte("server:\n  branding:\n    title: Runtime title\n"), 0600); err != nil {
		t.Fatal(err)
	}
	waitForBrandingTitle(t, cfg, "Runtime title")
	cfg.ReadLock()
	port := cfg.Server.Port
	cfg.ReadUnlock()
	if port != initialPort {
		t.Fatalf("runtime listener port changed to %q; restart-only value should remain active", port)
	}
	if err := os.WriteFile(areaFile, []byte("server: [invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	if got := cfg.MCPHelpContent(); !strings.Contains(got, "Updated page override") {
		t.Fatalf("malformed drop-in replaced last good MCP content: %q", got)
	}
	if err := os.Remove(areaFile); err != nil {
		t.Fatal(err)
	}
	waitForMCPHelp(t, cfg, "Base instructions from server.yml.")
	cancel()
	<-watchDone
}

func TestWatchConfigReloadsOnAssetChanges(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	if err := Save(defaultConfig()); err != nil {
		t.Fatal(err)
	}
	assets := filepath.Join(dir, "assets")
	if err := os.Mkdir(assets, 0700); err != nil {
		t.Fatal(err)
	}
	asset := filepath.Join(assets, "logo.svg")
	if err := os.WriteFile(asset, []byte("<svg/>"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	reloaded := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	watchDone := WatchConfigWithCallback(ctx, cfg, func() {
		select {
		case reloaded <- struct{}{}:
		default:
		}
	})
	if err := os.WriteFile(asset, []byte("<svg viewBox='0 0 2 2'/>"), 0600); err != nil {
		cancel()
		<-watchDone
		t.Fatal(err)
	}
	select {
	case <-reloaded:
	case <-time.After(4 * time.Second):
		cancel()
		<-watchDone
		t.Fatal("configuration watcher did not reload after an asset change")
	}
	cancel()
	<-watchDone
}

func TestWatchConfigReloadsTrackingProvider(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	if err := Save(defaultConfig()); err != nil {
		t.Fatalf("save initial config: %v", err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatalf("create config area directory: %v", err)
	}
	trackingFile := filepath.Join(areaDir, "privacy.yml")
	if err := os.WriteFile(trackingFile, []byte("server:\n  tracking:\n    type: plausible\n    id: example.test\n"), 0600); err != nil {
		t.Fatalf("write initial tracking config: %v", err)
	}
	cfg, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("load initial tracking config: %v", err)
	}
	if cfg.Server.Tracking.Type != "plausible" {
		t.Fatalf("initial tracking type = %q, want plausible", cfg.Server.Tracking.Type)
	}
	ctx, cancel := context.WithCancel(context.Background())
	watchDone := WatchConfig(ctx, cfg)
	t.Cleanup(func() {
		cancel()
		<-watchDone
	})
	if err := os.WriteFile(trackingFile, []byte("server:\n  tracking:\n    type: matomo\n    id: '7'\n    url: https://stats.example.test\n"), 0600); err != nil {
		t.Fatalf("write updated tracking config: %v", err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		cfg.ReadLock()
		tracking := cfg.Server.Tracking
		cfg.ReadUnlock()
		if tracking.Type == "matomo" && tracking.ID == "7" && tracking.URL == "https://stats.example.test" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	cfg.ReadLock()
	tracking := cfg.Server.Tracking
	cfg.ReadUnlock()
	t.Fatalf("tracking config did not reload; got %+v", tracking)
}

func waitForMCPHelp(t *testing.T, cfg *ServerConfig, want string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(cfg.MCPHelpContent(), want) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("MCP help did not contain %q; got %q", want, cfg.MCPHelpContent())
}

func waitForBrandingTitle(t *testing.T, cfg *ServerConfig, want string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		cfg.ReadLock()
		title := cfg.Server.Branding.Title
		cfg.ReadUnlock()
		if title == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	cfg.ReadLock()
	title := cfg.Server.Branding.Title
	cfg.ReadUnlock()
	t.Fatalf("web title did not reload to %q; got %q", want, title)
}

func TestLoadCreatesDefaultWhenMissing(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	t.Setenv("APPLICATION_NAME", "")
	t.Setenv("APPLICATION_TAGLINE", "")

	cfg, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("LoadFromFiles() error = %v", err)
	}
	if paths.IsApplicationContainer() && cfg.Server.Port != "80" {
		t.Errorf("expected container default port 80, got %q", cfg.Server.Port)
	}
	if cfg.Server.Branding.Title != "wordList" {
		t.Errorf("default application title = %q, want AI.md project_name", cfg.Server.Branding.Title)
	}

	if _, err := os.Stat(filepath.Join(dir, "server.yml")); err != nil {
		t.Errorf("expected server.yml to be created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d", "branding.yml")); !os.IsNotExist(err) {
		t.Errorf("default startup generated a branding area file unexpectedly: %v", err)
	}
}

func TestInitBrandingEnvironmentSeedsOnlyTheFirstRun(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	t.Setenv("APPLICATION_NAME", "Environment title")
	t.Setenv("APPLICATION_TAGLINE", "Environment tagline")
	cfg, err := LoadFirstRun()
	if err != nil {
		t.Fatalf("first LoadFromFiles() error = %v", err)
	}
	if cfg.Server.Branding.Title != "Environment title" || cfg.Server.Branding.Tagline != "Environment tagline" {
		t.Fatalf("first-run branding = %#v", cfg.Server.Branding)
	}
	if err := Save(cfg); err != nil {
		t.Fatalf("persist first-run configuration: %v", err)
	}
	t.Setenv("APPLICATION_NAME", "Changed environment title")
	t.Setenv("APPLICATION_TAGLINE", "Changed environment tagline")
	cfg, err = LoadFromFiles()
	if err != nil {
		t.Fatalf("second LoadFromFiles() error = %v", err)
	}
	if cfg.Server.Branding.Title != "Environment title" || cfg.Server.Branding.Tagline != "Environment tagline" {
		t.Fatalf("init-only environment variables overrode saved branding: %#v", cfg.Server.Branding)
	}
}

func TestMigrateYamlToYml(t *testing.T) {
	dir := t.TempDir()
	ymlPath := filepath.Join(dir, "server.yml")
	yamlPath := filepath.Join(dir, "server.yaml")

	if err := os.WriteFile(yamlPath, []byte("server:\n  port: \"9999\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	migrateYamlToYml(ymlPath)

	if _, err := os.Stat(yamlPath); !os.IsNotExist(err) {
		t.Error("expected .yaml file to be renamed away")
	}
	if _, err := os.Stat(ymlPath); err != nil {
		t.Errorf("expected .yml file to exist: %v", err)
	}

	// non-.yml paths are ignored
	migrateYamlToYml(filepath.Join(dir, "other.txt"))
}

func TestLoadCreatesPrivateOperatorSecret(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	cfg, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Secrets.GeneratedOperatorToken || !strings.HasPrefix(cfg.Secrets.Server.Token, "adm_") || len(cfg.Secrets.Server.Token) != 36 {
		t.Fatalf("generated operator token metadata is invalid")
	}
	if !cfg.Secrets.GeneratedEncryptionKey || len(cfg.Secrets.EncryptionKey) != 32 {
		t.Fatalf("generated encryption key metadata is invalid")
	}
	if !reflect.DeepEqual(cfg.Secrets.GeneratedKeys, []string{"server.metrics.auth.tokens.prometheus", "server.metrics.auth.tokens.grafana", "server.metrics.auth.tokens.loki"}) {
		t.Fatalf("generated secret keys = %#v", cfg.Secrets.GeneratedKeys)
	}
	firstKey := append([]byte(nil), cfg.Secrets.EncryptionKey...)
	info, err := os.Stat(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %04o, want 0600", info.Mode().Perm())
	}
	cfg, err = LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Secrets.GeneratedOperatorToken || cfg.Secrets.GeneratedEncryptionKey || len(cfg.Secrets.GeneratedKeys) != 0 || cfg.Secrets.Server.Token == "" {
		t.Fatal("existing operator token was regenerated")
	}
	if !reflect.DeepEqual(cfg.Secrets.EncryptionKey, firstKey) {
		t.Fatal("existing encryption key was regenerated")
	}
}

func TestMalformedSecretsFileFailsClosedWithoutReplacingCredentials(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server: [invalid"), 0600); err != nil {
		t.Fatal(err)
	}

	original := []byte("server: [invalid")
	cfg, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("LoadFromFiles() with malformed secrets.yml: %v", err)
	}
	if !cfg.Secrets.SecretsUnreadable || cfg.Secrets.Server.Token != "" || cfg.Secrets.GeneratedOperatorToken || len(cfg.Secrets.GeneratedKeys) != 0 {
		t.Fatalf("malformed secrets did not fail closed: %#v", cfg.Secrets)
	}
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(data, original) {
		t.Fatalf("malformed secrets.yml was modified: %q", data)
	}
}

func TestInvalidOperatorTokenIsPreservedAndMarkedUnavailable(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	if _, err := LoadFromFiles(); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(dir, "secrets.yml")
	var document map[string]any
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	serverValues := document["server"].(map[string]any)
	serverValues["token"] = "operator-custom-token"
	invalid, err := marshalConfigYAML(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsPath, invalid, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Secrets.OperatorTokenInvalid || cfg.Secrets.OperatorTokenValid() || cfg.Secrets.Server.Token != "operator-custom-token" {
		t.Fatalf("invalid operator token state = %#v", cfg.Secrets)
	}
	data, err = os.ReadFile(secretsPath)
	if err != nil || string(data) != string(invalid) {
		t.Fatalf("invalid token secrets file changed: err=%v", err)
	}
}

func TestMalformedSecretsReloadRetainsSecretsAndAppliesOtherFiles(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	original, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	originalToken := original.Secrets.Server.Token
	originalKey := append([]byte(nil), original.Secrets.EncryptionKey...)
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  branding:\n    title: Reloaded title\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server: [invalid"), 0600); err != nil {
		t.Fatal(err)
	}

	reloaded, err := LoadForReload(original)
	if err != nil {
		t.Fatalf("LoadForReload() with malformed secrets.yml: %v", err)
	}
	if reloaded.Server.Branding.Title != "Reloaded title" {
		t.Fatalf("valid server.yml change was not applied: %q", reloaded.Server.Branding.Title)
	}
	if reloaded.Secrets.Server.Token != originalToken || !reflect.DeepEqual(reloaded.Secrets.EncryptionKey, originalKey) {
		t.Fatal("malformed secrets.yml replaced the last-known-good credentials")
	}
}

func TestMalformedServerAndAreaFilesRetainLastGoodDuringReload(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	if _, err := LoadFromFiles(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "server.yml")
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	areaPath := filepath.Join(areaDir, "30-branding.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  branding:\n    title: Last good title\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(areaPath, []byte("server:\n  branding:\n    tagline: Last good tagline\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previous, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("server: [invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(areaPath, []byte("server: [invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "40-rate-limit.yml"), []byte("server:\n  rate_limit:\n    read:\n      requests: 17\n"), 0600); err != nil {
		t.Fatal(err)
	}

	reloaded, err := LoadForReload(previous)
	if err != nil {
		t.Fatalf("LoadForReload() with malformed files: %v", err)
	}
	if reloaded.Server.Branding.Title != "Last good title" || reloaded.Server.Branding.Tagline != "Last good tagline" {
		t.Fatalf("malformed files did not retain prior values: title=%q tagline=%q", reloaded.Server.Branding.Title, reloaded.Server.Branding.Tagline)
	}
	if reloaded.Server.RateLimit.Read.Requests != 17 {
		t.Fatalf("valid drop-in was not applied alongside malformed files: %#v", reloaded.Server.RateLimit.Read)
	}
}

func TestLoadGeneratesConfiguredWebhookSigningSecret(t *testing.T) {
	dir := t.TempDir()
	paths.Init(dir, dir)
	configuration := "server:\n  contact:\n    general:\n      webhooks:\n        generic: https://hooks.example.invalid/endpoint\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(configuration), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFiles()
	if err != nil {
		t.Fatal(err)
	}
	secret := secretString(cfg.Secrets.Raw, "server", "contact", "general", "webhooks", "generic_secret")
	decoded, err := base64.RawStdEncoding.DecodeString(secret)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("webhook signing secret is invalid: decoded length %d, err %v", len(decoded), err)
	}
	found := false
	for _, key := range cfg.Secrets.GeneratedKeys {
		if key == "server.contact.general.webhooks.generic_secret" {
			found = true
		}
	}
	if !found {
		t.Fatalf("generated key list omits webhook secret: %#v", cfg.Secrets.GeneratedKeys)
	}
}

func TestComplianceStandardsUsesOnlyRecognizedBooleanSettings(t *testing.T) {
	cfg := &ServerConfig{raw: map[string]any{"server": map[string]any{"compliance": map[string]any{
		"gdpr": true, "hipaa": false, "unknown": true, "soc2": "true",
	}}}}
	standards := cfg.ComplianceStandards()
	if !standards["gdpr"] || standards["hipaa"] || standards["soc2"] || len(standards) != 7 {
		t.Fatalf("ComplianceStandards() = %#v", standards)
	}
	if !cfg.ComplianceEnabled() {
		t.Fatal("ComplianceEnabled() = false with GDPR enabled")
	}
	if (*ServerConfig)(nil).ComplianceEnabled() {
		t.Fatal("nil ComplianceEnabled() = true")
	}
}
