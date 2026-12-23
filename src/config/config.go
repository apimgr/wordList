package config

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	_ "time/tzdata"

	"github.com/apimgr/wordList/src/common/dnsprovider"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/common/scheduleexpr"
	"github.com/apimgr/wordList/src/logrotation"
	"github.com/apimgr/wordList/src/paths"
	"gopkg.in/yaml.v3"
)

type ServerConfig struct {
	Server                ServerSectionConfig `yaml:"server"`
	Data                  DataConfig          `yaml:"data"`
	CLI                   CLIConfig           `yaml:"cli"`
	Web                   WebConfig           `yaml:"web"`
	WebUI                 WebUIConfig         `yaml:"-"`
	WebRobots             WebRobotsConfig     `yaml:"-"`
	WebSecurity           WebSecurityConfig   `yaml:"-"`
	Secrets               SecretsConfig       `yaml:"-"`
	Version               string              `yaml:"-"`
	CommitID              string              `yaml:"-"`
	BuildEpoch            string              `yaml:"-"`
	OfficialSite          string              `yaml:"-"`
	state                 *serverConfigState
	mcpFallback           string
	raw                   map[string]any
	configSources         map[string]string
	configOverrideWinners []configOverrideWinner
}

var parsedConfigDocuments = struct {
	sync.RWMutex
	documents map[string]map[string]any
}{documents: make(map[string]map[string]any)}

var errMalformedSecretsFile = errors.New("secrets file is not parseable")
var operatorTokenPattern = regexp.MustCompile(`^adm_[0-9A-Za-z]{32}$`)
var invalidOperatorTokenLogOnce sync.Once
var unreadableSecretsLogOnce sync.Once

type configOverrideWinner struct {
	key  string
	file string
}

type serverConfigState struct {
	mcpHelp        atomic.Pointer[string]
	pendingRestart atomic.Pointer[[]string]
	mu             sync.RWMutex
}

func (cfg *ServerConfig) runtimeState() *serverConfigState {
	if cfg.state == nil {
		cfg.state = &serverConfigState{}
	}
	return cfg.state
}

func (cfg *ServerConfig) ReadLock() {
	if cfg != nil && cfg.state != nil {
		cfg.state.mu.RLock()
	}
}

func (cfg *ServerConfig) ReadUnlock() {
	if cfg != nil && cfg.state != nil {
		cfg.state.mu.RUnlock()
	}
}

func (cfg *ServerConfig) ApplyReload(next *ServerConfig) {
	if cfg == nil || next == nil {
		return
	}
	state := cfg.runtimeState()
	state.mu.Lock()
	defer state.mu.Unlock()
	oldPort, oldAddress := cfg.Server.Port, cfg.Server.Address
	oldAPIVersion := cfg.Server.APIVersion
	oldDatabase := cfg.Server.Database
	oldCache := cfg.Server.Cache
	oldTor := cfg.Server.Tor
	oldDebug := cfg.Server.Debug
	oldAuditGroup := cfg.Server.Logs.Audit.Group
	oldEncryptionKey := append([]byte(nil), cfg.Secrets.EncryptionKey...)
	restartSettings := []string{"server.port", "server.address", "server.api_version", "server.ssl.enabled", "server.ssl.cert", "server.ssl.key", "server.ssl.min_version", "server.database", "server.cache", "server.daemonize", "server.pidfile", "server.tor", "server.security.encryption_key", "server.logs.audit.group", "server.debug.pprof", "server.debug.runtime_endpoints"}
	pending := make([]string, 0)
	for _, key := range restartSettings {
		oldValue, nextValue := configMapValue(cfg.raw, key), configMapValue(next.raw, key)
		switch key {
		case "server.database":
			oldValue, nextValue = oldDatabase, next.Server.Database
		case "server.cache":
			oldValue, nextValue = oldCache, next.Server.Cache
		case "server.logs.audit.group":
			oldValue, nextValue = oldAuditGroup, next.Server.Logs.Audit.Group
		case "server.debug.pprof":
			oldValue, nextValue = oldDebug.Pprof, next.Server.Debug.Pprof
		case "server.debug.runtime_endpoints":
			oldValue, nextValue = oldDebug.RuntimeEndpoints, next.Server.Debug.RuntimeEndpoints
		}
		if !reflect.DeepEqual(oldValue, nextValue) {
			pending = append(pending, key)
			log.Printf("configuration change %s requires restart; current value remains active", key)
		}
	}
	sort.Strings(pending)
	if len(pending) == 0 {
		state.pendingRestart.Store(nil)
	} else {
		state.pendingRestart.Store(&pending)
	}
	encryptionKeyChanged := !reflect.DeepEqual(oldEncryptionKey, next.Secrets.EncryptionKey)
	cfg.Server = next.Server
	cfg.Data = next.Data
	cfg.CLI = next.CLI
	cfg.Server.Port, cfg.Server.Address = oldPort, oldAddress
	cfg.Server.APIVersion = oldAPIVersion
	cfg.Server.Database = oldDatabase
	cfg.Server.Cache = oldCache
	cfg.Server.Tor = oldTor
	cfg.Server.Debug.Pprof = oldDebug.Pprof
	cfg.Server.Debug.RuntimeEndpoints = oldDebug.RuntimeEndpoints
	cfg.Server.Logs.Audit.Group = oldAuditGroup
	cfg.Web = next.Web
	cfg.syncWebAliases()
	cfg.mcpFallback = next.mcpFallback
	cfg.raw = cloneConfigMap(next.raw)
	cfg.Secrets = next.Secrets
	if encryptionKeyChanged {
		cfg.Secrets.EncryptionKey = oldEncryptionKey
		if cfg.Secrets.Raw == nil {
			cfg.Secrets.Raw = make(map[string]interface{})
		}
		serverValues, _ := cfg.Secrets.Raw["server"].(map[string]interface{})
		if serverValues == nil {
			serverValues = make(map[string]interface{})
		}
		securityValues, _ := serverValues["security"].(map[string]interface{})
		if securityValues == nil {
			securityValues = make(map[string]interface{})
		}
		securityValues["encryption_key"] = base64.RawStdEncoding.EncodeToString(oldEncryptionKey)
		serverValues["security"] = securityValues
		cfg.Secrets.Raw["server"] = serverValues
		log.Printf("configuration change server.security.encryption_key requires managed key rotation; current key remains active")
	}
	content := cfg.Server.Pages.Help.MCP
	state.mcpHelp.Store(&content)
	log.Printf("configuration reloaded from files")
}

// PendingRestart reports whether a reload contains settings that require a process restart.
func (cfg *ServerConfig) PendingRestart() bool {
	return cfg != nil && cfg.state != nil && cfg.state.pendingRestart.Load() != nil
}

// RestartSettings returns stable configuration keys that require a process restart.
func (cfg *ServerConfig) RestartSettings() []string {
	if cfg == nil {
		return nil
	}
	if cfg.state == nil {
		return nil
	}
	settings := cfg.state.pendingRestart.Load()
	if settings == nil {
		return nil
	}
	return append([]string(nil), (*settings)...)
}

func configMapValue(document map[string]any, paths ...string) any {
	var value any = document
	for _, path := range paths {
		for _, key := range strings.Split(path, ".") {
			current, ok := value.(map[string]any)
			if !ok {
				return nil
			}
			value = current[key]
		}
	}
	return value
}

// MCPHelpContent returns the live MCP help override, falling back to server.yml.
func (cfg *ServerConfig) MCPHelpContent() string {
	if cfg == nil {
		return ""
	}
	if cfg.state != nil {
		if content := cfg.state.mcpHelp.Load(); content != nil {
			return *content
		}
	}
	return cfg.Server.Pages.Help.MCP
}

// BackupPassword returns the configured secret without exposing it through logs or API responses.
func (cfg *ServerConfig) BackupPassword() string {
	if cfg == nil {
		return ""
	}
	cfg.ReadLock()
	defer cfg.ReadUnlock()
	if cfg.Secrets.BackupPasswordUnreadable {
		return ""
	}
	return cfg.Secrets.BackupPassword
}

func (cfg *ServerConfig) BackupPasswordUnreadable() bool {
	if cfg == nil {
		return false
	}
	cfg.ReadLock()
	defer cfg.ReadUnlock()
	return cfg.Secrets.BackupPasswordUnreadable
}

// MetricsToken returns a generated per-service bearer token without exposing secrets in config views.
func (cfg *ServerConfig) MetricsToken(service string) string {
	if cfg == nil {
		return ""
	}
	cfg.ReadLock()
	defer cfg.ReadUnlock()
	return secretString(cfg.Secrets.Raw, "server", "metrics", "auth", "tokens", service)
}

// RecordDetectedSMTP persists the first working auto-detected relay in its effective source file.
func (cfg *ServerConfig) RecordDetectedSMTP(host string, port int) error {
	if cfg == nil || strings.TrimSpace(host) == "" || strings.ContainsAny(host, "\r\n") || port < 1 || port > 65535 {
		return errors.New("invalid detected SMTP relay")
	}
	state := cfg.runtimeState()
	state.mu.Lock()
	defer state.mu.Unlock()
	oldHost, oldPort := cfg.Server.Notifications.Email.SMTP.Host, cfg.Server.Notifications.Email.SMTP.Port
	cfg.Server.Notifications.Email.SMTP.Host = host
	cfg.Server.Notifications.Email.SMTP.Port = port
	if err := Save(cfg); err != nil {
		cfg.Server.Notifications.Email.SMTP.Host = oldHost
		cfg.Server.Notifications.Email.SMTP.Port = oldPort
		return err
	}
	return nil
}

// ComplianceEnabled reports whether any recognized compliance standard is enabled.
func (cfg *ServerConfig) ComplianceEnabled() bool {
	for _, enabled := range cfg.ComplianceStandards() {
		if enabled {
			return true
		}
	}
	return false
}

// ComplianceStandards returns effective enablement for every supported standard.
func (cfg *ServerConfig) ComplianceStandards() map[string]bool {
	standards := []string{"ccpa", "fedramp", "gdpr", "hipaa", "iso27001", "pci_dss", "soc2"}
	result := make(map[string]bool, len(standards))
	for _, standard := range standards {
		result[standard] = false
	}
	if cfg == nil {
		return result
	}
	compliance, _ := configMapValue(cfg.raw, "server.compliance").(map[string]any)
	for standard := range result {
		if enabled, ok := compliance[standard].(bool); ok {
			result[standard] = enabled
		}
	}
	return result
}

type SecretsConfig struct {
	Server struct {
		Token string `yaml:"token"`
	} `yaml:"server"`
	GeneratedOperatorToken         bool                   `yaml:"-"`
	GeneratedEncryptionKey         bool                   `yaml:"-"`
	GeneratedKeys                  []string               `yaml:"-"`
	OperatorTokenInvalid           bool                   `yaml:"-"`
	EncryptionKey                  []byte                 `yaml:"-"`
	BackupPassword                 string                 `yaml:"-" json:"-"`
	BackupPasswordUnreadable       bool                   `yaml:"-" json:"-"`
	DNSCredentials                 map[string]string      `yaml:"-"`
	DNSCredentialMigrationDegraded bool                   `yaml:"-"`
	LegacyAppSecrets               map[string]string      `yaml:"-"`
	SecretsUnreadable              bool                   `yaml:"-"`
	SecretsUnreadableLine          int                    `yaml:"-"`
	Raw                            map[string]interface{} `yaml:"-"`
}

func (secrets SecretsConfig) OperatorTokenValid() bool {
	return !secrets.SecretsUnreadable && !secrets.OperatorTokenInvalid && operatorTokenPattern.MatchString(secrets.Server.Token)
}

type ServerSectionConfig struct {
	Port           string              `yaml:"port"`
	APIVersion     string              `yaml:"api_version"`
	PIDFile        bool                `yaml:"pidfile"`
	Daemonize      bool                `yaml:"daemonize"`
	FQDN           string              `yaml:"fqdn"`
	Address        string              `yaml:"address"`
	BaseURL        string              `yaml:"baseurl"`
	URLDetection   URLDetectionConfig  `yaml:"url_detection"`
	Mode           string              `yaml:"mode"`
	Debug          DebugConfig         `yaml:"debug"`
	CORS           CORSConfig          `yaml:"cors"`
	CSRF           CSRFConfig          `yaml:"csrf"`
	Update         UpdateConfig        `yaml:"update"`
	Security       SecurityConfig      `yaml:"security"`
	SSL            SSLConfig           `yaml:"ssl"`
	Metrics        MetricsConfig       `yaml:"metrics"`
	GeoIP          GeoIPConfig         `yaml:"geoip"`
	TrustedProxies TrustedProxyConfig  `yaml:"trusted_proxies"`
	Logging        LoggingConfig       `yaml:"logging,omitempty"`
	RateLimit      RateLimitConfig     `yaml:"rate_limit"`
	Healthz        HealthzConfig       `yaml:"healthz"`
	Maintenance    MaintenanceConfig   `yaml:"maintenance"`
	Contact        ContactConfig       `yaml:"contact"`
	Privacy        PrivacyConfig       `yaml:"privacy"`
	Tracking       TrackingConfig      `yaml:"tracking"`
	I18N           I18NConfig          `yaml:"i18n"`
	Tokens         TokensConfig        `yaml:"tokens"`
	Backup         BackupConfig        `yaml:"backup"`
	Restore        RestoreConfig       `yaml:"restore"`
	Scheduler      SchedulerConfig     `yaml:"scheduler"`
	Logs           LogsConfig          `yaml:"logs"`
	Pages          PagesConfig         `yaml:"pages"`
	Branding       BrandingConfig      `yaml:"branding"`
	SEO            SEOConfig           `yaml:"seo"`
	Notifications  NotificationsConfig `yaml:"notifications"`
	Database       DatabaseConfig      `yaml:"database"`
	Cache          CacheConfig         `yaml:"cache"`
	Tor            TorConfig           `yaml:"tor"`
	I2P            I2PConfig           `yaml:"i2p"`
}

type DebugConfig struct {
	Pprof                bool   `yaml:"pprof"`
	LogQueries           bool   `yaml:"log_queries"`
	LogCache             bool   `yaml:"log_cache"`
	LogBodies            bool   `yaml:"log_bodies"`
	MaxBodyLogSize       string `yaml:"max_body_log_size"`
	BlockProfileRate     int    `yaml:"block_profile_rate"`
	MutexProfileFraction int    `yaml:"mutex_profile_fraction"`
	RuntimeEndpoints     bool   `yaml:"runtime_endpoints"`
}

// URLDetectionConfig controls domain learning from trusted proxy headers.
type URLDetectionConfig struct {
	Learning     bool   `yaml:"learning"`
	MinSamples   int    `yaml:"min_samples"`
	SampleWindow string `yaml:"sample_window"`
	LogChanges   bool   `yaml:"log_changes"`
	LiveReload   bool   `yaml:"live_reload"`
}

type CacheConfig struct {
	Type              string        `yaml:"type"`
	URL               string        `yaml:"url"`
	URLReference      bool          `yaml:"-"`
	Host              string        `yaml:"host"`
	Port              int           `yaml:"port"`
	Username          string        `yaml:"username"`
	Password          string        `yaml:"password" json:"-"`
	PasswordReference bool          `yaml:"-"`
	DB                int           `yaml:"db"`
	TLS               bool          `yaml:"tls"`
	TLSSkipVerify     bool          `yaml:"tls_skip_verify"`
	TLSCA             string        `yaml:"tls_ca"`
	TLSCert           string        `yaml:"tls_cert"`
	TLSKey            string        `yaml:"tls_key"`
	PoolSize          int           `yaml:"pool_size"`
	MinIdle           int           `yaml:"min_idle"`
	Timeout           string        `yaml:"timeout"`
	TimeoutDuration   time.Duration `yaml:"-"`
	Prefix            string        `yaml:"prefix"`
	TTL               string        `yaml:"ttl"`
	TTLDuration       time.Duration `yaml:"-"`
}

type DatabaseConfig struct {
	Driver         string              `yaml:"driver"`
	URL            string              `yaml:"url"`
	Token          string              `yaml:"-"`
	URLReference   bool                `yaml:"-"`
	TokenReference bool                `yaml:"-"`
	Cache          DatabaseCacheConfig `yaml:"cache"`
}

type DatabaseCacheConfig struct {
	Path             string        `yaml:"path"`
	SyncInterval     string        `yaml:"sync_interval"`
	SyncIntervalTime time.Duration `yaml:"-"`
	MaxAge           string        `yaml:"max_age"`
	MaxAgeDuration   time.Duration `yaml:"-"`
}

type CORSConfig struct {
	AllowedOrigins []string `yaml:"allowed_origins"`
}

type CSRFConfig struct {
	Enabled     *bool          `yaml:"enabled"`
	Secure      CSRFSecureMode `yaml:"secure"`
	ExemptPaths []string       `yaml:"exempt_paths"`
}

type CSRFSecureMode string

func (mode *CSRFSecureMode) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return errors.New("CSRF secure mode must be a scalar")
	}
	value := strings.ToLower(strings.TrimSpace(node.Value))
	*mode = CSRFSecureMode(value)
	return nil
}

type CLIConfig struct {
	BinaryDownload CLIBinaryDownloadConfig `yaml:"binary_download"`
	Runtime        RuntimeCLIConfig        `yaml:"-"`
}

type RuntimeCLIConfig struct {
	Help, Version, Status, I2P, Daemon, Debug                                      bool
	ConfigDir, DataDir, CacheDir, LogDir, BackupDir, PIDFile                       string
	Address, Port, BaseURL, Mode, Update, Service, Maintenance, Shell, Color, Lang string
	Args                                                                           []string
	Set                                                                            map[string]bool
	Emoji                                                                          *bool
}

type runtimeBoolFlagValue struct {
	value   *bool
	name    string
	invalid *map[string]bool
}

func (value runtimeBoolFlagValue) String() string { return strconv.FormatBool(*value.value) }

func (value runtimeBoolFlagValue) Set(raw string) error {
	parsed, err := ParseBool(raw, *value.value)
	if err != nil {
		ParseBoolOrDefault(value.name, raw, *value.value)
		(*value.invalid)[value.name] = true
		return nil
	}
	delete(*value.invalid, value.name)
	*value.value = parsed
	return nil
}

func (runtimeBoolFlagValue) IsBoolFlag() bool { return true }

type CLIBinaryDownloadConfig struct {
	Dir         string `yaml:"dir"`
	RequireAuth bool   `yaml:"require_auth"`
}

type HealthzConfig struct {
	Root struct {
		Enabled bool `yaml:"enabled"`
	} `yaml:"root"`
}

type MaintenanceConfig struct {
	SelfHealing MaintenanceSelfHealingConfig `yaml:"self_healing"`
	Cleanup     MaintenanceCleanupConfig     `yaml:"cleanup"`
	Notify      MaintenanceNotifyConfig      `yaml:"notify"`
}

type MaintenanceSelfHealingConfig struct {
	RetryInterval         string        `yaml:"retry_interval"`
	RetryIntervalDuration time.Duration `yaml:"-"`
	MaxAttempts           int           `yaml:"max_attempts"`
}

type MaintenanceCleanupConfig struct {
	DiskThreshold    int `yaml:"disk_threshold"`
	LogRetentionDays int `yaml:"log_retention_days"`
}

type MaintenanceNotifyConfig struct {
	OnEnter bool `yaml:"on_enter"`
	OnExit  bool `yaml:"on_exit"`
}

type I2PConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Expose           bool   `yaml:"expose"`
	Binary           string `yaml:"binary"`
	SAMAddress       string `yaml:"sam_address"`
	VirtualPort      int    `yaml:"virtual_port"`
	InboundLength    int    `yaml:"inbound_length"`
	OutboundLength   int    `yaml:"outbound_length"`
	InboundQuantity  int    `yaml:"inbound_quantity"`
	OutboundQuantity int    `yaml:"outbound_quantity"`
	SignatureType    int    `yaml:"signature_type"`
	BootstrapTimeout int    `yaml:"bootstrap_timeout"`
}

type TorConfig struct {
	Binary                    string `yaml:"binary"`
	Expose                    bool   `yaml:"expose"`
	ContactEmail              string `yaml:"contact_email"`
	UseNetwork                bool   `yaml:"use_network"`
	MaxCircuits               int    `yaml:"max_circuits"`
	StartupTimeout            int    `yaml:"startup_timeout"`
	CircuitTimeout            int    `yaml:"circuit_timeout"`
	BootstrapTimeout          int    `yaml:"bootstrap_timeout"`
	SafeLogging               bool   `yaml:"safe_logging"`
	MaxStreamsPerCircuit      int    `yaml:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `yaml:"close_circuit_on_stream_limit"`
	BandwidthRate             string `yaml:"bandwidth_rate"`
	BandwidthBurst            string `yaml:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `yaml:"max_monthly_bandwidth"`
	NumIntroPoints            int    `yaml:"num_intro_points"`
	VirtualPort               int    `yaml:"virtual_port"`
}

type BrandingConfig struct {
	Title       string                     `yaml:"title"`
	Tagline     string                     `yaml:"tagline"`
	Description string                     `yaml:"description"`
	Logo        string                     `yaml:"logo"`
	Favicon     string                     `yaml:"favicon"`
	Content     map[string]BrandingContent `yaml:"content"`
}

type SEOConfig struct {
	Keywords       []string           `yaml:"keywords"`
	Author         string             `yaml:"author"`
	OGImage        string             `yaml:"og_image"`
	TwitterHandle  string             `yaml:"twitter_handle"`
	TitleSeparator string             `yaml:"title_separator"`
	MetaTags       map[string]string  `yaml:"meta_tags"`
	Canonical      string             `yaml:"canonical"`
	NoIndex        bool               `yaml:"noindex"`
	OpenGraph      OpenGraphConfig    `yaml:"opengraph"`
	Twitter        TwitterCardConfig  `yaml:"twitter"`
	Verification   VerificationConfig `yaml:"verification"`
	Sitemap        SitemapConfig      `yaml:"sitemap"`
	Feed           FeedConfig         `yaml:"feed"`
}

type OpenGraphConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Type     string `yaml:"type"`
	SiteName string `yaml:"site_name"`
}

type TwitterCardConfig struct {
	Enabled bool   `yaml:"enabled"`
	Card    string `yaml:"card"`
	Creator string `yaml:"creator"`
}

type VerificationConfig struct {
	Google    string                   `yaml:"google"`
	Bing      string                   `yaml:"bing"`
	Yandex    string                   `yaml:"yandex"`
	Baidu     string                   `yaml:"baidu"`
	Pinterest string                   `yaml:"pinterest"`
	Facebook  string                   `yaml:"facebook"`
	Custom    []VerificationMetaConfig `yaml:"custom"`
}

type VerificationMetaConfig struct {
	Name     string `yaml:"name"`
	Property string `yaml:"property"`
	Content  string `yaml:"content"`
}

type SitemapConfig struct {
	MaxURLs       int  `yaml:"max_urls"`
	IncludeImages bool `yaml:"include_images"`
}

type FeedConfig struct {
	MaxItems int    `yaml:"max_items"`
	Title    string `yaml:"title"`
}

type BrandingContent struct {
	Format string `yaml:"format"`
	Body   any    `yaml:"body"`
}

type NotificationsConfig struct {
	Email         EmailNotificationConfig         `yaml:"email"`
	DatabaseError DatabaseErrorNotificationConfig `yaml:"database_error"`
	DiskLow       DiskLowNotificationConfig       `yaml:"disk_low"`
	WebUI         WebUINotificationConfig         `yaml:"webui"`
}

type WebUINotificationConfig struct {
	Position        string `yaml:"position"`
	Duration        int    `yaml:"duration"`
	WarningDuration int    `yaml:"warning_duration"`
}

type DatabaseErrorNotificationConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Failures int    `yaml:"failures"`
	Repeat   string `yaml:"repeat"`
}

type DiskLowNotificationConfig struct {
	Enabled          bool    `yaml:"enabled"`
	ThresholdPercent float64 `yaml:"threshold_percent"`
	Repeat           string  `yaml:"repeat"`
}

type EmailNotificationConfig struct {
	SMTP    SMTPConfig        `yaml:"smtp"`
	From    EmailFromConfig   `yaml:"from"`
	ReplyTo string            `yaml:"reply_to"`
	Events  EmailEventsConfig `yaml:"events"`
}

type EmailEventsConfig struct {
	Startup          bool `yaml:"startup"`
	Shutdown         bool `yaml:"shutdown"`
	BackupComplete   bool `yaml:"backup_complete"`
	BackupFailed     bool `yaml:"backup_failed"`
	SSLExpiring      bool `yaml:"ssl_expiring"`
	SSLRenewed       bool `yaml:"ssl_renewed"`
	SSLRenewalFailed bool `yaml:"ssl_renewal_failed"`
	SecurityAlert    bool `yaml:"security_alert"`
	IPBlocked        bool `yaml:"ip_blocked"`
	SchedulerError   bool `yaml:"scheduler_error"`
	UpdateAvailable  bool `yaml:"update_available"`
	UpdateInstalled  bool `yaml:"update_installed"`
	UpdateFailed     bool `yaml:"update_failed"`
	UpdateStaged     bool `yaml:"update_staged"`
}

type SMTPConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"-" json:"-"`
	TLS      string `yaml:"tls"`
}

type EmailFromConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

type RestoreConfig struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int    `yaml:"max_files"`
	MaxFileSize     string `yaml:"max_file_size"`
	MaxRatio        int64  `yaml:"max_ratio"`
}

type SchedulerConfig struct {
	Timezone        string                         `yaml:"timezone"`
	CatchUpWindow   string                         `yaml:"catch_up_window"`
	CatchUpDuration time.Duration                  `yaml:"-"`
	Tasks           map[string]SchedulerTaskConfig `yaml:"tasks"`
}

type SchedulerTaskConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Schedule    string `yaml:"schedule"`
	RetryOnFail bool   `yaml:"retry_on_fail"`
	RetryDelay  string `yaml:"retry_delay"`
	Timeout     string `yaml:"timeout"`
}

type LogsConfig struct {
	Level    string            `yaml:"level"`
	Defaults LogDefaultsConfig `yaml:"defaults"`
	Access   AccessLogConfig   `yaml:"access"`
	Server   LogFileConfig     `yaml:"server"`
	Error    LogFileConfig     `yaml:"error"`
	Audit    AuditLogConfig    `yaml:"audit"`
	Security LogFileConfig     `yaml:"security"`
	Debug    DebugLogConfig    `yaml:"debug"`
	Remote   RemoteLogsConfig  `yaml:"remote"`
}

type RemoteLogsConfig struct {
	Loki   RemoteLokiConfig   `yaml:"loki"`
	Syslog RemoteSyslogConfig `yaml:"syslog"`
}

type RemoteLokiConfig struct {
	Enabled       bool              `yaml:"enabled"`
	PushURL       string            `yaml:"push_url"`
	TenantID      string            `yaml:"tenant_id"`
	Auth          RemoteLokiAuth    `yaml:"auth"`
	Labels        map[string]string `yaml:"labels"`
	BatchSize     int               `yaml:"batch_size"`
	FlushInterval string            `yaml:"flush_interval"`
	QueueCapacity int               `yaml:"queue_capacity"`
	IncludeDebug  bool              `yaml:"include_debug"`
}

type RemoteLokiAuth struct {
	Type        string `yaml:"type"`
	BearerToken string `yaml:"-"`
	Username    string `yaml:"-"`
	Password    string `yaml:"-"`
}

type RemoteSyslogConfig struct {
	Enabled       bool            `yaml:"enabled"`
	Address       string          `yaml:"address"`
	Transport     string          `yaml:"transport"`
	AppName       string          `yaml:"app_name"`
	Facility      string          `yaml:"facility"`
	IncludeDebug  bool            `yaml:"include_debug"`
	TLS           RemoteSyslogTLS `yaml:"tls"`
	QueueCapacity int             `yaml:"queue_capacity"`
}

type RemoteSyslogTLS struct {
	VerifyPeer     bool   `yaml:"verify_peer"`
	CAFile         string `yaml:"ca_file"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
}

type LogDefaultsConfig struct {
	Custom string `yaml:"custom"`
	Rotate string `yaml:"rotate"`
	Keep   string `yaml:"keep"`
}

type AccessLogConfig struct {
	Filename string `yaml:"filename,omitempty"`
	Format   string `yaml:"format"`
	Custom   string `yaml:"custom,omitempty"`
	Rotate   string `yaml:"rotate,omitempty"`
	Keep     string `yaml:"keep,omitempty"`
	Compress bool   `yaml:"compress,omitempty"`
}

type LogFileConfig struct {
	Filename string `yaml:"filename,omitempty"`
	Format   string `yaml:"format"`
	Custom   string `yaml:"custom,omitempty"`
	Rotate   string `yaml:"rotate,omitempty"`
	Keep     string `yaml:"keep,omitempty"`
	Compress bool   `yaml:"compress,omitempty"`
}

type DebugLogConfig struct {
	LogFileConfig `yaml:",inline"`
	Enabled       bool `yaml:"enabled"`
}

type AuditLogConfig struct {
	Enabled          bool             `yaml:"enabled"`
	Filename         string           `yaml:"filename,omitempty"`
	Format           string           `yaml:"format"`
	Rotate           string           `yaml:"rotate"`
	Keep             string           `yaml:"keep"`
	Compress         bool             `yaml:"compress"`
	Group            string           `yaml:"group,omitempty"`
	Events           AuditEventConfig `yaml:"events"`
	IncludeUserAgent bool             `yaml:"include_user_agent"`
}

type AuditEventConfig struct {
	Configuration bool `yaml:"configuration"`
	Security      bool `yaml:"security"`
	Backup        bool `yaml:"backup"`
	Server        bool `yaml:"server"`
}

type SecurityConfig struct {
	Reports        SecurityReportsConfig `yaml:"reports"`
	Allowlist      []IPListEntry         `yaml:"allowlist"`
	BlockedIPs     []IPListEntry         `yaml:"blocked_ips"`
	Blocklists     BlocklistsConfig      `yaml:"blocklists"`
	AbuseDetection AbuseDetectionConfig  `yaml:"abuse_detection"`
}

type AbuseDetectionConfig struct {
	RequestFlood RequestFloodConfig `yaml:"request_flood"`
	AutoBlockIP  bool               `yaml:"auto_block_ip"`
	AutoAlert    bool               `yaml:"auto_alert"`
}

type RequestFloodConfig struct {
	Multiplier         int           `yaml:"multiplier"`
	Window             string        `yaml:"window"`
	WindowDuration     time.Duration `yaml:"-"`
	BlockDuration      string        `yaml:"block_duration"`
	BlockDurationValue time.Duration `yaml:"-"`
}

type BlocklistsConfig struct {
	Enabled       bool                   `yaml:"enabled"`
	AutoUpdate    bool                   `yaml:"auto_update"`
	Action        string                 `yaml:"action"`
	RejectMessage string                 `yaml:"reject_message"`
	LogBlocked    bool                   `yaml:"log_blocked"`
	ExtraSources  []BlocklistSourceEntry `yaml:"extra_sources"`
}

type BlocklistSourceEntry struct {
	ID      string `yaml:"id"`
	Type    string `yaml:"type"`
	URL     string `yaml:"url"`
	Format  string `yaml:"format"`
	Enabled bool   `yaml:"enabled"`
}

type IPListEntry struct {
	CIDR        string `yaml:"cidr"`
	Description string `yaml:"description,omitempty"`
}

type GeoIPConfig struct {
	DenyCountries       []string            `yaml:"deny_countries"`
	AllowCountries      []string            `yaml:"allow_countries"`
	UnknownBehavior     string              `yaml:"unknown_behavior"`
	TorBehavior         string              `yaml:"tor_behavior"`
	Presets             map[string][]string `yaml:"presets"`
	ContentRestrictions map[string][]string `yaml:"content_restrictions"`
}

type SSLConfig struct {
	Enabled     bool              `yaml:"enabled"`
	Cert        string            `yaml:"cert"`
	Key         string            `yaml:"key"`
	MinVersion  string            `yaml:"min_version"`
	LetsEncrypt LetsEncryptConfig `yaml:"letsencrypt"`
}

type LetsEncryptConfig struct {
	Enabled        bool              `yaml:"enabled"`
	Email          string            `yaml:"email"`
	Challenge      string            `yaml:"challenge"`
	Staging        bool              `yaml:"staging"`
	Domains        []string          `yaml:"domains"`
	DNSProvider    string            `yaml:"dns_provider"`
	DNSCredentials map[string]string `yaml:"-"`
}

type MetricsConfig struct {
	Enabled         bool              `yaml:"enabled"`
	Root            MetricsRootConfig `yaml:"root"`
	Auth            MetricsAuthConfig `yaml:"auth"`
	IncludeSystem   bool              `yaml:"include_system"`
	IncludeRuntime  bool              `yaml:"include_runtime"`
	DurationBuckets []float64         `yaml:"duration_buckets"`
	SizeBuckets     []float64         `yaml:"size_buckets"`
}

type MetricsRootConfig struct {
	Enabled bool `yaml:"enabled"`
}
type MetricsAuthConfig struct {
	AllowUnauthenticated bool `yaml:"allow_unauthenticated"`
}
type SecurityReportsConfig struct {
	RetentionDays int `yaml:"retention_days"`
}

type BackupConfig struct {
	Retention     BackupRetentionConfig `yaml:"retention"`
	DiskThreshold float64               `yaml:"disk_threshold"`
}

type BackupRetentionConfig struct {
	MaxBackups   int    `yaml:"max_backups"`
	KeepWeekly   int    `yaml:"keep_weekly"`
	KeepMonthly  int    `yaml:"keep_monthly"`
	KeepYearly   int    `yaml:"keep_yearly"`
	MaxTotalSize string `yaml:"max_total_size"`
}

type PagesConfig struct {
	Help    HelpPagesConfig   `yaml:"help"`
	Contact ContactPageConfig `yaml:"contact"`
}

type ContactPageConfig struct {
	Enabled          bool                  `yaml:"enabled"`
	Captcha          string                `yaml:"captcha"`
	CaptchaSiteKey   string                `yaml:"captcha_site_key"`
	CaptchaSecretKey string                `yaml:"-"`
	Antispam         ContactAntispamConfig `yaml:"antispam"`
}

type ContactAntispamConfig struct {
	Honeypot             bool     `yaml:"honeypot"`
	MinFillSeconds       int      `yaml:"min_fill_seconds"`
	MaxAgeSeconds        int      `yaml:"max_age_seconds"`
	PerIP                int      `yaml:"per_ip"`
	PerEmail             int      `yaml:"per_email"`
	Global               int      `yaml:"global"`
	Window               string   `yaml:"window"`
	MaxLinks             int      `yaml:"max_links"`
	RejectMarkup         bool     `yaml:"reject_markup"`
	BlockedWords         []string `yaml:"blocked_words"`
	BlockedEmailDomains  []string `yaml:"blocked_email_domains"`
	Strikes              int      `yaml:"strikes"`
	BanHours             int      `yaml:"ban_hours"`
	ReviewMinSeconds     int      `yaml:"review_min_seconds"`
	ReviewMaxSeconds     int      `yaml:"review_max_seconds"`
	DuplicateWindowHours int      `yaml:"duplicate_window_hours"`
}

type HelpPagesConfig struct {
	Content any    `yaml:"content"`
	MCP     string `yaml:"mcp"`
}

// HelpContent resolves the configured Markdown for the requested language.
func (cfg *ServerConfig) HelpContent(lang string) string {
	if cfg == nil {
		return ""
	}
	cfg.ReadLock()
	defer cfg.ReadUnlock()
	return cfg.HelpContentLocked(lang)
}

// HelpContentLocked resolves help Markdown while the caller already holds the config read lock.
func (cfg *ServerConfig) HelpContentLocked(lang string) string {
	if cfg == nil {
		return ""
	}
	return localizedConfigText(cfg.Server.Pages.Help.Content, lang)
}

// OperatorContent returns a language-resolved branding block when it is usable.
// Server handlers call it while holding the request configuration read lock.
func (cfg *ServerConfig) OperatorContent(name, lang string) (string, string, bool) {
	if cfg == nil {
		return "", "", false
	}
	entry, ok := cfg.Server.Branding.Content[name]
	if !ok {
		return "", "", false
	}
	format := strings.ToLower(strings.TrimSpace(entry.Format))
	if format == "" {
		format = "md"
	}
	if format != "md" && format != "html" && format != "txt" {
		return "", "", false
	}
	if (name == "header" || name == "footer") && format != "html" {
		return "", "", false
	}
	body := operatorLocalizedText(entry.Body, lang)
	if len(body) > 256*1024 || strings.TrimSpace(body) == "" {
		return "", "", false
	}
	return format, body, true
}

func operatorLocalizedText(value any, lang string) string {
	requested := strings.ToLower(strings.TrimSpace(lang))
	switch content := value.(type) {
	case string:
		return content
	case map[string]string:
		if text, ok := content[requested]; ok {
			return text
		}
		return content["default"]
	case map[string]any:
		if text, ok := content[requested].(string); ok {
			return text
		}
		text, _ := content["default"].(string)
		return text
	default:
		return ""
	}
}

func localizedConfigText(value any, lang string) string {
	switch content := value.(type) {
	case string:
		return content
	case map[string]string:
		if requested, ok := content[strings.ToLower(strings.TrimSpace(lang))]; ok {
			return requested
		}
		if fallback, ok := content["default"]; ok {
			return fallback
		}
	case map[string]any:
		if requested, ok := content[strings.ToLower(strings.TrimSpace(lang))].(string); ok {
			return requested
		}
		if fallback, ok := content["default"].(string); ok {
			return fallback
		}
	}
	return ""
}

type I18NConfig struct {
	DefaultLanguage    string   `yaml:"default_language"`
	AvailableLanguages []string `yaml:"available_languages"`
}

type TokensConfig struct {
	MaxLinked       int    `yaml:"max_linked"`
	CookieMaxAge    string `yaml:"cookie_max_age"`
	IdlePurgeDays   int    `yaml:"idle_purge_days"`
	CookieMaxAgeSec int    `yaml:"-"`
}

type UpdateConfig struct {
	Branch        string `yaml:"branch"`
	AutoInstall   bool   `yaml:"auto_install"`
	DeferDays     int    `yaml:"defer_days"`
	CLIMinVersion string `yaml:"cli_min_version"`
}

type TrustedProxyConfig struct {
	Additional     []string `yaml:"additional"`
	ClientIPHeader string   `yaml:"client_ip_header"`
}

func validateTrustedProxy(cfg *TrustedProxyConfig) {
	header := strings.ToLower(strings.TrimSpace(cfg.ClientIPHeader))
	canonical := map[string]string{
		"x-forwarded-for": "X-Forwarded-For", "forwarded": "Forwarded",
		"cf-connecting-ip": "CF-Connecting-IP", "true-client-ip": "True-Client-IP",
		"x-real-ip": "X-Real-Ip", "x-client-ip": "X-Client-Ip",
	}
	if header == "" || header == "auto" {
		cfg.ClientIPHeader = "auto"
		return
	}
	if name, ok := canonical[header]; ok {
		cfg.ClientIPHeader = name
		return
	}
	log.Printf("invalid config server.trusted_proxies.client_ip_header; using auto")
	cfg.ClientIPHeader = "auto"
}

type ContactConfig struct {
	Admin    AdminContactConfig    `yaml:"admin"`
	Abuse    AbuseContactConfig    `yaml:"abuse"`
	DPO      DPOContactConfig      `yaml:"dpo"`
	General  GeneralContactConfig  `yaml:"general"`
	Security SecurityContactConfig `yaml:"security"`
}

type AdminContactConfig struct {
	Email    string            `yaml:"email"`
	Webhooks map[string]string `yaml:"webhooks"`
}

type AbuseContactConfig struct {
	Email    string            `yaml:"email"`
	Webhooks map[string]string `yaml:"webhooks"`
}

type PrivacyConfig struct {
	Data       PrivacyDataConfig       `yaml:"data"`
	Retention  PrivacyRetentionConfig  `yaml:"retention"`
	Consent    PrivacyConsentConfig    `yaml:"consent"`
	Cookies    PrivacyCookiesConfig    `yaml:"cookies"`
	ThirdParty PrivacyThirdPartyConfig `yaml:"third_party"`
}

func (privacy PrivacyConfig) GetConsentMessage() string {
	if privacy.Data.Sold {
		return strings.TrimSpace(privacy.Consent.MessageIfSold)
	}
	return strings.TrimSpace(privacy.Consent.Message)
}

func (privacy PrivacyConfig) GetAnalyticsDescription() string {
	suffix := privacy.Cookies.Analytics.DescriptionSuffixNotSold
	if privacy.Data.Sold {
		suffix = privacy.Cookies.Analytics.DescriptionSuffixSold
	}
	return strings.TrimSpace(strings.TrimSpace(privacy.Cookies.Analytics.Description) + " " + strings.TrimSpace(suffix))
}

func (privacy PrivacyConfig) IsCCPAApplicable() bool {
	return privacy.Data.Sold
}

type TrackingConfig struct {
	Type string `yaml:"type"`
	ID   string `yaml:"id"`
	URL  string `yaml:"url"`
}

func ValidateTracking(cfg *TrackingConfig) error {
	if cfg == nil {
		return errors.New("tracking configuration is required")
	}
	cfg.Type = strings.ToLower(strings.TrimSpace(cfg.Type))
	cfg.ID = strings.TrimSpace(cfg.ID)
	cfg.URL = strings.TrimSpace(cfg.URL)
	if cfg.Type == "" || cfg.Type == "none" {
		cfg.Type, cfg.ID, cfg.URL = "", "", ""
		return nil
	}
	switch cfg.Type {
	case "google":
		if !regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`).MatchString(cfg.ID) {
			return errors.New("invalid Google Analytics ID format")
		}
	case "matomo", "piwik":
		if _, err := strconv.Atoi(cfg.ID); err != nil {
			return errors.New("matomo/piwik ID must be an integer")
		}
		if cfg.URL == "" {
			return fmt.Errorf("%s requires URL", cfg.Type)
		}
	case "owa":
		if cfg.ID == "" || cfg.URL == "" {
			return errors.New("OWA requires site ID and URL")
		}
	case "fathom":
		if cfg.ID == "" {
			return errors.New("fathom requires site ID")
		}
	case "plausible":
		if parsed, err := url.Parse("https://" + cfg.ID); err != nil || parsed.Host == "" || parsed.Host != parsed.Hostname() || parsed.Path != "" || strings.Contains(cfg.ID, "@") {
			return errors.New("plausible ID must be a domain")
		}
	case "umami":
		if !regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(cfg.ID) {
			return errors.New("umami ID must be a valid UUID")
		}
		if cfg.URL == "" {
			return errors.New("umami requires URL")
		}
	case "simple":
		cfg.ID, cfg.URL = "", ""
	case "cloudflare":
		if cfg.ID == "" {
			return errors.New("cloudflare requires beacon token")
		}
	default:
		return fmt.Errorf("unknown tracking type: %s", cfg.Type)
	}
	if cfg.URL != "" {
		parsed, err := url.Parse(cfg.URL)
		if err != nil || !parsed.IsAbs() || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return errors.New("tracking URL must be an absolute HTTP(S) URL without credentials, query, or fragment")
		}
	}
	if cfg.Type == "google" || cfg.Type == "simple" || cfg.Type == "cloudflare" {
		if cfg.URL != "" {
			return fmt.Errorf("%s does not use a URL", cfg.Type)
		}
	}
	return nil
}

type PrivacyConsentConfig struct {
	ShowUntilAcknowledged bool                  `yaml:"show_until_acknowledged"`
	Message               string                `yaml:"message"`
	MessageIfSold         string                `yaml:"message_if_sold"`
	Policy                PrivacyConsentPolicy  `yaml:"policy"`
	Buttons               PrivacyConsentButtons `yaml:"buttons"`
	ShowPreferences       bool                  `yaml:"show_preferences"`
	PreferencesText       string                `yaml:"preferences_text"`
}

type PrivacyConsentPolicy struct {
	Text    string `yaml:"text"`
	URL     string `yaml:"url"`
	Version string `yaml:"version"`
}

type PrivacyConsentButtons struct {
	Decline string `yaml:"decline"`
	Accept  string `yaml:"accept"`
}

type PrivacyDataConfig struct {
	Sold           bool                  `yaml:"sold"`
	StoredOnServer bool                  `yaml:"stored_on_server"`
	Sharing        []PrivacySharingEntry `yaml:"sharing"`
}

type PrivacySharingEntry struct {
	Condition string `yaml:"condition" json:"condition"`
	When      string `yaml:"when" json:"when"`
	Data      string `yaml:"data" json:"data"`
}

type PrivacyRetentionConfig struct {
	Period            string `yaml:"period"`
	ExportAvailable   bool   `yaml:"export_available"`
	DeletionAvailable bool   `yaml:"deletion_available"`
}

type PrivacyCookiesConfig struct {
	Essential   PrivacyCookieConfig `yaml:"essential"`
	Preferences PrivacyCookieConfig `yaml:"preferences"`
	Analytics   PrivacyCookieConfig `yaml:"analytics"`
}

type PrivacyCookieConfig struct {
	Enabled                  bool   `yaml:"enabled"`
	Description              string `yaml:"description"`
	DescriptionSuffixNotSold string `yaml:"description_suffix_not_sold"`
	DescriptionSuffixSold    string `yaml:"description_suffix_sold"`
}

type PrivacyThirdPartyConfig struct {
	Services []PrivacyThirdPartyService `yaml:"services"`
}

type PrivacyThirdPartyService struct {
	Name      string `yaml:"name" json:"name"`
	Purpose   string `yaml:"purpose" json:"purpose"`
	DataSent  string `yaml:"data_sent" json:"data_sent"`
	PolicyURL string `yaml:"policy_url" json:"policy_url"`
}

type SecurityContactConfig struct {
	Email    string            `yaml:"email"`
	Webhooks map[string]string `yaml:"webhooks"`
}

type DPOContactConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

type GeneralContactConfig struct {
	Email    string            `yaml:"email"`
	Webhooks map[string]string `yaml:"webhooks"`
}

type DataConfig struct {
	SecurityDir string          `yaml:"security_dir"`
	CVE         CVEDataConfig   `yaml:"cve"`
	Trivy       TrivyDataConfig `yaml:"trivy"`
}

type CVEDataConfig struct {
	Source      string `yaml:"source"`
	FilterByCPE bool   `yaml:"filter_by_cpe"`
	APIKey      string `yaml:"-"`
}

type TrivyDataConfig struct {
	Enabled bool   `yaml:"enabled"`
	Source  string `yaml:"source"`
}

type RateLimitConfig struct {
	Read         RateLimitClassConfig       `yaml:"read"`
	Write        RateLimitClassConfig       `yaml:"write"`
	Health       RateLimitClassConfig       `yaml:"health"`
	GlobalBurst  int                        `yaml:"global_burst"`
	Strict       RateLimitClassConfig       `yaml:"strict"`
	AuthFailures AuthFailureRateLimitConfig `yaml:"auth_failures"`
}

type AuthFailureRateLimitConfig struct {
	Requests       int `yaml:"requests"`
	Window         int `yaml:"window"`
	PrefixRequests int `yaml:"prefix_requests"`
	GlobalRequests int `yaml:"global_requests"`
}

type RateLimitClassConfig struct {
	Requests int `yaml:"requests"`
	Window   int `yaml:"window"`
}

type LoggingConfig struct {
	AccessFormat string `yaml:"access_format"`
	Level        string `yaml:"level"`
}

type WebUIConfig struct {
	Theme       string `yaml:"theme"`
	Accent      string `yaml:"accent"`
	Logo        string `yaml:"-"`
	Favicon     string `yaml:"-"`
	Title       string `yaml:"-"`
	Tagline     string `yaml:"-"`
	Description string `yaml:"-"`
}

type WebRobotsConfig struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

type WebConfig struct {
	UI            WebUIConfig           `yaml:"ui"`
	Robots        WebRobotsConfig       `yaml:"robots"`
	Reports       BrowserReportsConfig  `yaml:"reports"`
	HSTS          HSTSConfig            `yaml:"hsts"`
	CSP           CSPConfig             `yaml:"csp"`
	Headers       SecurityHeadersConfig `yaml:"headers"`
	Security      WebSecurityConfig     `yaml:"security"`
	Announcements AnnouncementsConfig   `yaml:"announcements"`
}

type HSTSConfig struct {
	Enabled           bool  `yaml:"enabled"`
	MaxAgeSeconds     int64 `yaml:"max_age_seconds"`
	IncludeSubdomains bool  `yaml:"include_subdomains"`
	Preload           bool  `yaml:"preload"`
}

type CSPConfig struct {
	Enabled                bool    `yaml:"enabled"`
	Mode                   string  `yaml:"mode"`
	ReportsEnabled         bool    `yaml:"reports_enabled"`
	ReportsSampleRate      float64 `yaml:"reports_sample_rate"`
	DefaultSrcExtra        string  `yaml:"default_src_extra,omitempty"`
	DefaultSrcOverride     string  `yaml:"default_src_override,omitempty"`
	ScriptSrcExtra         string  `yaml:"script_src_extra,omitempty"`
	ScriptSrcOverride      string  `yaml:"script_src_override,omitempty"`
	StyleSrcExtra          string  `yaml:"style_src_extra,omitempty"`
	StyleSrcOverride       string  `yaml:"style_src_override,omitempty"`
	ImgSrcExtra            string  `yaml:"img_src_extra,omitempty"`
	ImgSrcOverride         string  `yaml:"img_src_override,omitempty"`
	FontSrcExtra           string  `yaml:"font_src_extra,omitempty"`
	FontSrcOverride        string  `yaml:"font_src_override,omitempty"`
	ConnectSrcExtra        string  `yaml:"connect_src_extra,omitempty"`
	ConnectSrcOverride     string  `yaml:"connect_src_override,omitempty"`
	MediaSrcExtra          string  `yaml:"media_src_extra,omitempty"`
	MediaSrcOverride       string  `yaml:"media_src_override,omitempty"`
	WorkerSrcExtra         string  `yaml:"worker_src_extra,omitempty"`
	WorkerSrcOverride      string  `yaml:"worker_src_override,omitempty"`
	ManifestSrcExtra       string  `yaml:"manifest_src_extra,omitempty"`
	ManifestSrcOverride    string  `yaml:"manifest_src_override,omitempty"`
	FrameSrcExtra          string  `yaml:"frame_src_extra,omitempty"`
	FrameSrcOverride       string  `yaml:"frame_src_override,omitempty"`
	FrameAncestorsExtra    string  `yaml:"frame_ancestors_extra,omitempty"`
	FrameAncestorsOverride string  `yaml:"frame_ancestors_override,omitempty"`
	BaseUriExtra           string  `yaml:"base_uri_extra,omitempty"`
	BaseUriOverride        string  `yaml:"base_uri_override,omitempty"`
	FormActionExtra        string  `yaml:"form_action_extra,omitempty"`
	FormActionOverride     string  `yaml:"form_action_override,omitempty"`
	ObjectSrcExtra         string  `yaml:"object_src_extra,omitempty"`
	ObjectSrcOverride      string  `yaml:"object_src_override,omitempty"`
}

type SecurityHeadersConfig struct {
	COOP                  string    `yaml:"coop"`
	COEP                  string    `yaml:"coep"`
	CORP                  string    `yaml:"corp"`
	OriginAgentCluster    bool      `yaml:"origin_agent_cluster"`
	CrossDomainPolicies   string    `yaml:"cross_domain_policies"`
	DNSPrefetchControl    string    `yaml:"dns_prefetch_control"`
	HonorSecGPC           bool      `yaml:"honor_sec_gpc"`
	HonorDNT              bool      `yaml:"honor_dnt"`
	SecFetchValidation    bool      `yaml:"sec_fetch_validation"`
	ServerTimingDebugOnly bool      `yaml:"server_timing_in_debug_only"`
	NEL                   NELConfig `yaml:"nel"`
}

type NELConfig struct {
	Enabled           bool    `yaml:"enabled"`
	MaxAgeSeconds     int64   `yaml:"max_age_seconds"`
	IncludeSubdomains bool    `yaml:"include_subdomains"`
	SampleRate        float64 `yaml:"sample_rate"`
}

type BrowserReportsConfig struct {
	RateLimitPerMinute  int `yaml:"rate_limit_per_minute"`
	RateLimitPerIPBurst int `yaml:"rate_limit_per_ip_burst"`
}

// AnnouncementsConfig controls temporary site-wide notices rendered in the shared page shell.
type AnnouncementsConfig struct {
	Enabled  bool               `yaml:"enabled"`
	Messages []AnnouncementItem `yaml:"messages"`
}

// AnnouncementItem is a bounded, time-windowed message shown in the public page shell.
type AnnouncementItem struct {
	ID          string `yaml:"id"`
	Type        string `yaml:"type"`
	Title       string `yaml:"title"`
	Message     string `yaml:"message"`
	Start       string `yaml:"start"`
	End         string `yaml:"end"`
	Dismissible bool   `yaml:"dismissible"`
}

type WebSecurityConfig struct {
	Admin      string   `yaml:"-"`
	ReportURL  string   `yaml:"report_url"`
	CORS       string   `yaml:"-"`
	Keyservers []string `yaml:"keyservers"`
	Expires    string   `yaml:"expires"`
	Policy     string   `yaml:"policy"`
}

func (cfg *ServerConfig) syncWebAliases() {
	if cfg == nil {
		return
	}
	cfg.WebUI = cfg.Web.UI
	cfg.WebRobots = cfg.Web.Robots
	cfg.WebSecurity = cfg.Web.Security
	cfg.WebSecurity.Admin = cfg.Server.Contact.Security.Email
	cfg.WebSecurity.CORS = strings.Join(cfg.Server.CORS.AllowedOrigins, ",")
}

func validateWebKeyservers(hosts []string) error {
	for index, host := range hosts {
		_, ipErr := netip.ParseAddr(host)
		if host != strings.TrimSpace(host) || host == "" || len(host) > 253 || strings.ContainsAny(host, ":/@?#\\\r\n") || ipErr == nil {
			return fmt.Errorf("web.security.keyservers[%d] must be a bare DNS hostname", index)
		}
		for _, label := range strings.Split(strings.ToLower(host), ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return fmt.Errorf("web.security.keyservers[%d] must be a bare DNS hostname", index)
			}
			for _, char := range label {
				if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
					return fmt.Errorf("web.security.keyservers[%d] must be a bare DNS hostname", index)
				}
			}
		}
	}
	return nil
}

func validateWebSecurityExpiry(value string) error {
	value = strings.TrimSpace(value)
	if value == "" || value == "{1year}" {
		return nil
	}
	expires, err := time.Parse(time.RFC3339, value)
	if err != nil || !expires.After(time.Now()) {
		return fmt.Errorf("web.security.expires must be {1year} or a future RFC3339 timestamp")
	}
	return nil
}

var (
	announcementIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	logGroupPattern       = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

func validateAnnouncements(cfg *AnnouncementsConfig) {
	if cfg == nil {
		return
	}
	validTypes := map[string]bool{"info": true, "warning": true, "error": true, "success": true}
	seen := make(map[string]struct{}, len(cfg.Messages))
	valid := make([]AnnouncementItem, 0, len(cfg.Messages))
	for index, message := range cfg.Messages {
		start, startErr := time.Parse(time.RFC3339, message.Start)
		end, endErr := time.Parse(time.RFC3339, message.End)
		_, startOffset := start.Zone()
		_, endOffset := end.Zone()
		_, duplicate := seen[message.ID]
		if !announcementIDPattern.MatchString(message.ID) || duplicate || !validTypes[message.Type] || strings.TrimSpace(message.Title) == "" || strings.TrimSpace(message.Message) == "" || startErr != nil || endErr != nil || startOffset != 0 || endOffset != 0 || !end.After(start) {
			log.Printf("WARN: invalid web.announcements.messages[%d]; ignoring announcement", index)
			continue
		}
		seen[message.ID] = struct{}{}
		valid = append(valid, message)
	}
	if valid == nil {
		valid = []AnnouncementItem{}
	}
	cfg.Messages = valid
}

// Default configuration
func defaultConfig() *ServerConfig {
	csrfEnabled := true
	cfg := &ServerConfig{
		state: &serverConfigState{},
		Data:  DataConfig{SecurityDir: "", CVE: CVEDataConfig{Source: "https://services.nvd.nist.gov/rest/json/cves/2.0"}, Trivy: TrivyDataConfig{Source: "ghcr.io/aquasecurity/trivy-db:2"}},
		Server: ServerSectionConfig{
			Port:           defaultListenPort(),
			APIVersion:     "v1",
			PIDFile:        true,
			FQDN:           "",
			Address:        "[::]",
			BaseURL:        "/",
			URLDetection:   URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true},
			Mode:           "production",
			Debug:          DebugConfig{Pprof: true, LogQueries: true, LogCache: true, MaxBodyLogSize: "10KB", BlockProfileRate: 1, MutexProfileFraction: 1, RuntimeEndpoints: true},
			Database:       DatabaseConfig{Driver: "sqlite", Cache: DatabaseCacheConfig{SyncInterval: "30s", MaxAge: "1h"}},
			Cache:          CacheConfig{Type: "memory", Host: "localhost", Port: 6379, TLSSkipVerify: true, PoolSize: 10, MinIdle: 2, Timeout: "5s", Prefix: "wordList:", TTL: "1h"},
			CORS:           CORSConfig{AllowedOrigins: []string{"*"}},
			CSRF:           CSRFConfig{Enabled: &csrfEnabled, Secure: "auto", ExemptPaths: []string{}},
			TrustedProxies: TrustedProxyConfig{ClientIPHeader: "auto"},
			Tor: TorConfig{MaxCircuits: 32, StartupTimeout: 60, CircuitTimeout: 60, BootstrapTimeout: 180,
				SafeLogging: true, MaxStreamsPerCircuit: 100, CloseCircuitOnStreamLimit: true,
				BandwidthRate: "1 MB", BandwidthBurst: "2 MB", MaxMonthlyBandwidth: "100 GB", NumIntroPoints: 3, VirtualPort: 80},
			I2P: I2PConfig{Enabled: paths.IsApplicationContainer(), SAMAddress: "127.0.0.1:7656", VirtualPort: 80,
				InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5, SignatureType: 7, BootstrapTimeout: 300},
			Notifications: NotificationsConfig{
				WebUI: WebUINotificationConfig{Position: "top-right", Duration: 3, WarningDuration: 5},
				Email: EmailNotificationConfig{
					SMTP:   SMTPConfig{Port: 587, TLS: "auto"},
					Events: EmailEventsConfig{BackupFailed: true, SSLExpiring: true, SSLRenewalFailed: true, SecurityAlert: true, SchedulerError: true, UpdateInstalled: true, UpdateFailed: true, UpdateStaged: true},
				},
				DatabaseError: DatabaseErrorNotificationConfig{Enabled: true, Failures: 3, Repeat: "24h"},
				DiskLow:       DiskLowNotificationConfig{Enabled: true, ThresholdPercent: 85, Repeat: "24h"},
			},
			Update:   UpdateConfig{Branch: "stable"},
			Security: SecurityConfig{Reports: SecurityReportsConfig{RetentionDays: 365}, Allowlist: []IPListEntry{}, BlockedIPs: []IPListEntry{}, Blocklists: BlocklistsConfig{Enabled: true, AutoUpdate: true, Action: "reject", LogBlocked: true, ExtraSources: []BlocklistSourceEntry{}}, AbuseDetection: AbuseDetectionConfig{RequestFlood: RequestFloodConfig{Multiplier: 10, Window: "60s", WindowDuration: 60 * time.Second, BlockDuration: "1h", BlockDurationValue: time.Hour}, AutoBlockIP: true, AutoAlert: true}},
			SSL:      SSLConfig{MinVersion: "TLS1.2", LetsEncrypt: LetsEncryptConfig{Challenge: "http-01", Domains: []string{}, DNSCredentials: map[string]string{}}},
			GeoIP: GeoIPConfig{
				DenyCountries: []string{}, AllowCountries: []string{}, UnknownBehavior: "allow", TorBehavior: "allow",
				Presets: map[string][]string{}, ContentRestrictions: map[string][]string{},
			},
			Metrics: MetricsConfig{Enabled: true, Root: MetricsRootConfig{Enabled: true}, IncludeSystem: true, IncludeRuntime: true, DurationBuckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}, SizeBuckets: []float64{100, 1000, 10000, 100000, 1000000, 10000000}},
			RateLimit: RateLimitConfig{
				Read:         RateLimitClassConfig{Requests: 120, Window: 60},
				Write:        RateLimitClassConfig{Requests: 10, Window: 60},
				Health:       RateLimitClassConfig{Requests: 120, Window: 60},
				GlobalBurst:  240,
				Strict:       RateLimitClassConfig{Requests: 10, Window: 900},
				AuthFailures: AuthFailureRateLimitConfig{Requests: 5, Window: 900, PrefixRequests: 20, GlobalRequests: 1000},
			},
			Maintenance: MaintenanceConfig{
				SelfHealing: MaintenanceSelfHealingConfig{RetryInterval: "30s", RetryIntervalDuration: 30 * time.Second},
				Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7},
				Notify:      MaintenanceNotifyConfig{OnEnter: true, OnExit: true},
			},
			I18N:   I18NConfig{DefaultLanguage: "en", AvailableLanguages: i18n.Codes()},
			Tokens: TokensConfig{MaxLinked: 25, CookieMaxAge: "1y", CookieMaxAgeSec: 365 * 24 * 60 * 60},
			Backup: BackupConfig{Retention: BackupRetentionConfig{MaxBackups: 1, MaxTotalSize: "10%"}, DiskThreshold: 90},
			Pages: PagesConfig{Contact: ContactPageConfig{Enabled: true, Captcha: "simple", Antispam: ContactAntispamConfig{
				Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200,
				PerIP: 5, PerEmail: 3, Global: 60, Window: "1h", MaxLinks: 10,
				RejectMarkup: true, BlockedWords: []string{}, BlockedEmailDomains: []string{},
				Strikes: 3, BanHours: 24, ReviewMinSeconds: 2, ReviewMaxSeconds: 900, DuplicateWindowHours: 24,
			}}},
			Restore: RestoreConfig{MaxArchiveSize: "1G", MaxExpandedSize: "4G", MaxFiles: 10000, MaxFileSize: "512M", MaxRatio: 100},
			Scheduler: SchedulerConfig{Timezone: "America/New_York", CatchUpWindow: "1h", Tasks: map[string]SchedulerTaskConfig{
				"notification_queue": {Enabled: true, Schedule: "@every 1m"},
				"health_probe":       {Enabled: true, Schedule: "@every 30s"},
				"healthcheck_self":   {Enabled: true, Schedule: "@every 5m"},
				"public_ip_refresh":  {Enabled: true, Schedule: "@every 12h"},
				"database_check":     {Enabled: true, Schedule: "@every 1m"},
				"cve_update":         {Enabled: true, Schedule: "0 5 * * *"},
				"geoip_update":       {Enabled: true, Schedule: "0 3 * * 0"},
				"blocklist_update":   {Enabled: true, Schedule: "0 4 * * *"},
				"ssl_renewal":        {Enabled: true, Schedule: "0 3 * * *"},
				"log_rotation":       {Enabled: true, Schedule: "0 0 * * *"},
				"disk_check":         {Enabled: true, Schedule: "@every 5m"},
				"update_check":       {Enabled: true, Schedule: "0 6 * * *"},
				"token_cleanup":      {Enabled: true, Schedule: "@every 15m"},
				"ip_block_cleanup":   {Enabled: true, Schedule: "@every 1m"},
				"security_cleanup":   {Enabled: true, Schedule: "30 3 * * *"},
				"keyserver_retry":    {Enabled: true, Schedule: "@every 15m"},
				"backup_daily":       {Enabled: true, Schedule: "0 2 * * *"},
				"backup_hourly":      {Enabled: false, Schedule: "@hourly"},
				"tor_health":         {Enabled: true, Schedule: "@every 10m"},
				"i2p_health":         {Enabled: true, Schedule: "@every 10m"},
			}},
			Logs: LogsConfig{
				Defaults: LogDefaultsConfig{Rotate: "weekly,50MB", Keep: "none"},
				Access:   AccessLogConfig{Format: "apache", Rotate: "monthly"},
				Server:   LogFileConfig{Format: "text"},
				Error:    LogFileConfig{Format: "text"},
				Audit: AuditLogConfig{Enabled: true, Format: "json", Rotate: "daily", Keep: "none",
					Events: AuditEventConfig{Configuration: true, Security: true, Backup: true, Server: true}, IncludeUserAgent: true},
				Security: LogFileConfig{Format: "fail2ban"},
				Debug:    DebugLogConfig{LogFileConfig: LogFileConfig{Format: "text"}, Enabled: false},
				Remote: RemoteLogsConfig{
					Loki:   RemoteLokiConfig{Auth: RemoteLokiAuth{Type: "none"}, Labels: map[string]string{"service": "wordList", "environment": ""}, BatchSize: 1000, FlushInterval: "1s", QueueCapacity: 10000},
					Syslog: RemoteSyslogConfig{Transport: "udp", AppName: "wordList", Facility: "user", TLS: RemoteSyslogTLS{VerifyPeer: true}, QueueCapacity: 10000},
				},
			},
			Contact:  ContactConfig{Security: SecurityContactConfig{Email: "security@wordlist.apimgr.us"}},
			Branding: BrandingConfig{Title: "wordList"},
			SEO:      SEOConfig{TitleSeparator: " - ", OpenGraph: OpenGraphConfig{Enabled: true, Type: "website"}, Twitter: TwitterCardConfig{Enabled: true, Card: "summary_large_image"}, MetaTags: map[string]string{}, Sitemap: SitemapConfig{MaxURLs: 50000}, Feed: FeedConfig{MaxItems: 50}},
			Privacy: PrivacyConfig{
				Consent: PrivacyConsentConfig{
					ShowUntilAcknowledged: true,
					Message:               "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.",
					MessageIfSold:         "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.",
					Policy:                PrivacyConsentPolicy{Text: "Privacy Policy", URL: "/server/privacy", Version: "1"},
					Buttons:               PrivacyConsentButtons{Decline: "Decline", Accept: "I Agree"},
					ShowPreferences:       true, PreferencesText: "Manage Preferences",
				},
				Data: PrivacyDataConfig{Sold: false, StoredOnServer: true, Sharing: []PrivacySharingEntry{
					{Condition: "analytics", When: "Tracking is configured and the visitor consents", Data: "Anonymized page views, browser type, and country"},
					{Condition: "email", When: "SMTP is configured", Data: "Email address and message content"},
					{Condition: "user_initiated", When: "The visitor explicitly shares content", Data: "Only the content the visitor chooses to share"},
				}},
				Retention: PrivacyRetentionConfig{ExportAvailable: true, DeletionAvailable: true},
				Cookies: PrivacyCookiesConfig{
					Essential:   PrivacyCookieConfig{Enabled: true, Description: "Required for site functionality, owner token, CSRF protection, and consent state."},
					Preferences: PrivacyCookieConfig{Enabled: true, Description: "Remember display theme, language, and interface preferences after consent."},
					Analytics: PrivacyCookieConfig{
						Enabled: true, Description: "Help us understand how visitors use our site to improve the experience.",
						DescriptionSuffixNotSold: "Analytics data is anonymized and never sold.",
						DescriptionSuffixSold:    "Analytics data may be shared with third parties.",
					},
				},
				ThirdParty: PrivacyThirdPartyConfig{Services: []PrivacyThirdPartyService{}},
			},
		},
		Web: WebConfig{
			UI:      WebUIConfig{Theme: "dark"},
			Robots:  WebRobotsConfig{Allow: []string{"/", "/api/v1"}, Deny: []string{}},
			Reports: BrowserReportsConfig{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10},
			HSTS:    HSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true},
			CSP:     CSPConfig{Enabled: true, Mode: "auto", ReportsEnabled: true, ReportsSampleRate: 1},
			Headers: SecurityHeadersConfig{COOP: "unsafe-none", COEP: "unsafe-none", CORP: "cross-origin",
				OriginAgentCluster: true, CrossDomainPolicies: "none", HonorSecGPC: true,
				SecFetchValidation: true, ServerTimingDebugOnly: true,
				NEL: NELConfig{Enabled: true, MaxAgeSeconds: 2592000, IncludeSubdomains: true, SampleRate: 1}},
			Announcements: AnnouncementsConfig{Enabled: true, Messages: []AnnouncementItem{}},
			Security:      WebSecurityConfig{ReportURL: "https://github.com/apimgr/wordList/security/advisories/new", Keyservers: []string{"keys.openpgp.org"}, Expires: "{1year}"},
		},
		CLI: CLIConfig{BinaryDownload: CLIBinaryDownloadConfig{Dir: filepath.Join(paths.DataDir(), "cli"), RequireAuth: false}},
	}
	cfg.syncWebAliases()
	return cfg
}

func defaultListenPort() string {
	if paths.IsApplicationContainer() {
		return "80"
	}
	value, err := rand.Int(rand.Reader, big.NewInt(1000))
	if err != nil {
		return "64000"
	}
	return strconv.Itoa(64000 + int(value.Int64()))
}

// migrateYamlToYml migrates .yaml files to .yml extension
func migrateYamlToYml(path string) {
	// Only process if path ends with .yml
	if !strings.HasSuffix(path, ".yml") {
		return
	}

	// Check if .yaml version exists
	yamlPath := strings.TrimSuffix(path, ".yml") + ".yaml"
	if _, err := os.Stat(yamlPath); err == nil {
		// Old .yaml file exists, check if new .yml file doesn't exist
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			// Rename .yaml to .yml
			if info, statErr := os.Lstat(yamlPath); statErr == nil && info.Mode().IsRegular() {
				if err := os.Rename(yamlPath, path); err == nil {
					fmt.Printf("Migrated configuration: %s -> %s\n", yamlPath, path)
				}
			}
		}
	}
}

// Load parses process arguments when an argument slice is provided. File-backed
// configuration remains the responsibility of app startup after privilege setup.
func Load(args []string) (ServerConfig, error) {
	options := RuntimeCLIConfig{Color: "auto"}
	invalidBoolFlags := make(map[string]bool)
	flags := flag.NewFlagSet("wordList", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Var(runtimeBoolFlagValue{value: &options.Help, name: "help", invalid: &invalidBoolFlags}, "help", "Show help")
	flags.Var(runtimeBoolFlagValue{value: &options.Help, name: "h", invalid: &invalidBoolFlags}, "h", "Show help")
	flags.Var(runtimeBoolFlagValue{value: &options.Version, name: "version", invalid: &invalidBoolFlags}, "version", "Show version")
	flags.Var(runtimeBoolFlagValue{value: &options.Version, name: "v", invalid: &invalidBoolFlags}, "v", "Show version")
	flags.Var(runtimeBoolFlagValue{value: &options.Status, name: "status", invalid: &invalidBoolFlags}, "status", "Show service status")
	flags.Var(runtimeBoolFlagValue{value: &options.I2P, name: "i2p", invalid: &invalidBoolFlags}, "i2p", "Enable the I2P eepsite")
	flags.StringVar(&options.ConfigDir, "config", "", "Configuration directory")
	flags.StringVar(&options.DataDir, "data", "", "Data directory")
	flags.StringVar(&options.CacheDir, "cache", "", "Cache directory")
	flags.StringVar(&options.LogDir, "log", "", "Log directory")
	flags.StringVar(&options.BackupDir, "backup", "", "Backup directory")
	flags.StringVar(&options.PIDFile, "pid", "", "PID file path")
	flags.StringVar(&options.Address, "address", "", "Listen address")
	flags.StringVar(&options.Port, "port", "", "Listen port")
	flags.StringVar(&options.BaseURL, "baseurl", "", "URL path prefix")
	flags.StringVar(&options.Mode, "mode", "", "Application mode")
	flags.StringVar(&options.Update, "update", "", "Update command")
	flags.StringVar(&options.Service, "service", "", "Service command")
	flags.StringVar(&options.Maintenance, "maintenance", "", "Maintenance command")
	flags.Var(runtimeBoolFlagValue{value: &options.Daemon, name: "daemon", invalid: &invalidBoolFlags}, "daemon", "Run as a detached background process")
	flags.Var(runtimeBoolFlagValue{value: &options.Debug, name: "debug", invalid: &invalidBoolFlags}, "debug", "Enable debug output")
	flags.StringVar(&options.Color, "color", "auto", "Color output")
	flags.StringVar(&options.Shell, "shell", "", "Shell integration")
	flags.StringVar(&options.Lang, "lang", "", "Language for output")
	if err := flags.Parse(normalizeRuntimeArgs(args)); err != nil {
		return ServerConfig{}, err
	}
	options.Args = append([]string(nil), flags.Args()...)
	options.Set = make(map[string]bool)
	flags.Visit(func(f *flag.Flag) {
		if !invalidBoolFlags[f.Name] {
			options.Set[f.Name] = true
		}
	})
	if !options.Set["color"] {
		if value := os.Getenv("WORDLIST_OUTPUT_COLOR"); value != "" {
			options.Color = strings.ToLower(strings.TrimSpace(value))
		}
	}
	if normalized, normalizeErr := NormalizeColorMode(options.Color); normalizeErr != nil {
		return ServerConfig{}, fmt.Errorf("--color must be auto or a boolean value")
	} else {
		options.Color = normalized
	}
	if value, ok := os.LookupEnv("WORDLIST_OUTPUT_EMOJI"); ok {
		parsed := ParseBoolOrDefault("WORDLIST_OUTPUT_EMOJI", value, false)
		options.Emoji = &parsed
	}
	paths.InitAll(paths.Overrides{
		Config: options.ConfigDir,
		Data:   options.DataDir,
		Cache:  options.CacheDir,
		Log:    options.LogDir,
		Backup: options.BackupDir,
		PID:    options.PIDFile,
	})
	cfg := defaultConfig()
	cfg.CLI.Runtime = options
	return *cfg, nil
}

func normalizeRuntimeArgs(args []string) []string {
	result := append([]string(nil), args...)
	booleanFlags := map[string]bool{"--help": true, "-h": true, "--version": true, "-v": true, "--status": true, "--i2p": true, "--daemon": true, "--debug": true}
	for index := 0; index+1 < len(result); index++ {
		if booleanFlags[result[index]] && !strings.HasPrefix(result[index+1], "-") {
			if _, err := ParseBool(result[index+1], false); err == nil {
				result[index] += "=" + result[index+1]
				result = append(result[:index+1], result[index+2:]...)
			}
		}
	}
	for i, arg := range result {
		if arg == "--update" && (i+1 == len(result) || strings.HasPrefix(result[i+1], "-") && result[i+1] != "--help" && result[i+1] != "-h") {
			result[i] = "--update=yes"
			break
		}
	}
	return result
}

// LoadFirstRun applies database and cache connection environment variables once for a new installation.
func LoadFirstRun() (*ServerConfig, error) { return loadConfig(false, true) }

// LoadFromFiles reads and validates the installed server configuration.
func LoadFromFiles() (*ServerConfig, error) { return loadConfig(false, false) }

// LoadForReload validates current files without creating or replacing invalid ones.
func LoadForReload(previous ...*ServerConfig) (*ServerConfig, error) {
	cfg, err := loadConfig(true, false, previous...)
	if err == nil {
		cfg.LogConfigurationOverrideWinners()
	}
	return cfg, err
}

func validateAPIVersion(cfg *ServerSectionConfig) {
	if cfg.APIVersion != "v1" && cfg.APIVersion != "v2" {
		log.Printf("WARN: invalid server.api_version %q; using v1", cfg.APIVersion)
		cfg.APIVersion = "v1"
	}
}

func validateCSRF(cfg *CSRFConfig) {
	if cfg == nil {
		return
	}
	if cfg.Enabled == nil {
		enabled := true
		cfg.Enabled = &enabled
	}
	cfg.Secure = CSRFSecureMode(strings.ToLower(strings.TrimSpace(string(cfg.Secure))))
	if cfg.Secure != "auto" && cfg.Secure != "true" && cfg.Secure != "false" {
		log.Printf("WARN: invalid server.csrf.secure %q; using auto", cfg.Secure)
		cfg.Secure = "auto"
	}
	validPaths := make([]string, 0, len(cfg.ExemptPaths))
	for _, candidate := range cfg.ExemptPaths {
		candidate = strings.TrimSpace(candidate)
		if !strings.HasPrefix(candidate, "/") || candidate == "/api" || strings.HasPrefix(candidate, "/api/") || candidate == "/mcp" || strings.HasPrefix(candidate, "/mcp/") || strings.Contains(candidate, "..") {
			log.Printf("WARN: invalid server.csrf.exempt_paths entry %q; ignoring", candidate)
			continue
		}
		if _, err := path.Match(candidate, ""); err != nil {
			log.Printf("WARN: invalid server.csrf.exempt_paths pattern %q; ignoring", candidate)
			continue
		}
		validPaths = append(validPaths, candidate)
	}
	cfg.ExemptPaths = validPaths
}

func validateURLDetection(cfg *URLDetectionConfig) {
	if cfg.MinSamples < 1 {
		log.Printf("WARN: invalid server.url_detection.min_samples %d; using 3", cfg.MinSamples)
		cfg.MinSamples = 3
	}
	window, err := time.ParseDuration(strings.TrimSpace(cfg.SampleWindow))
	if err != nil || window <= 0 {
		log.Printf("WARN: invalid server.url_detection.sample_window %q; using 5m", cfg.SampleWindow)
		cfg.SampleWindow = "5m"
	}
}

func validateDebug(cfg *DebugConfig) {
	if cfg == nil {
		return
	}
	defaults := defaultConfig().Server.Debug
	if !validConfigSize(cfg.MaxBodyLogSize) {
		cfg.MaxBodyLogSize = defaults.MaxBodyLogSize
	}
	if cfg.BlockProfileRate < 0 || cfg.BlockProfileRate > 1000000 {
		cfg.BlockProfileRate = defaults.BlockProfileRate
	}
	if cfg.MutexProfileFraction < 0 || cfg.MutexProfileFraction > 1000000 {
		cfg.MutexProfileFraction = defaults.MutexProfileFraction
	}
}

func loadConfig(reload, firstRun bool, previous ...*ServerConfig) (*ServerConfig, error) {
	cfg := defaultConfig()
	if err := secureConfigDir(); err != nil {
		return cfg, err
	}
	defaults, err := configDocument(cfg)
	if err != nil {
		return cfg, fmt.Errorf("encode default configuration: %w", err)
	}
	merged := cloneConfigMap(defaults)
	configSources := make(map[string]string)
	overrideWinners := make(map[string]string)

	configFile := filepath.Join(paths.ConfigDir(), "server.yml")
	areaDir, err := resolveConfigDropInDirectory(paths.ConfigDir())
	if err != nil {
		return cfg, err
	}
	// Migrate old .yaml file to .yml if needed
	migrateYamlToYml(configFile)
	if !reload {
		migrateConfigAreaFiles(configFile)
	}

	configMissing := false
	if _, err := os.Lstat(configFile); os.IsNotExist(err) {
		if reload {
			configMissing = true
		} else {
			configMissing = true
		}
	}
	if !configMissing {
		configInfo, err := os.Lstat(configFile)
		if err != nil {
			return cfg, fmt.Errorf("inspect configuration file %s: %w", configFile, err)
		}
		if !configInfo.Mode().IsRegular() || configInfo.Mode()&os.ModeSymlink != 0 {
			return cfg, fmt.Errorf("configuration file %s must be a regular file", configFile)
		}
		if err := secureConfigPath(configFile, 0600); err != nil {
			return cfg, err
		}
		data, err := os.ReadFile(configFile)
		if err != nil {
			return cfg, err
		}
		serverDocument, invalidKeys, err := parseConfigDocument(data)
		if err != nil {
			if reload && len(previous) == 0 {
				return cfg, fmt.Errorf("parse configuration file %s: %w", configFile, err)
			}
			serverDocument, cached := cachedConfigDocument(configFile)
			if cached {
				log.Printf("ignore invalid configuration file %s; retaining its last good copy", configFile)
				mergeConfigMap(merged, serverDocument, defaults)
				trackConfigDocument(configSources, overrideWinners, serverDocument, configFile, nil, nil)
			} else {
				log.Printf("ignore invalid configuration file %s: %v", configFile, err)
			}
		} else {
			mergeConfigMap(merged, serverDocument, defaults)
			resetInvalidConfigKeys(merged, defaults, invalidConfigPaths(serverDocument), configFile)
			resetInvalidConfigKeys(merged, defaults, invalidKeys, configFile)
			if !validConfigDocument(merged) {
				if reload {
					return cfg, fmt.Errorf("configuration file %s has invalid values", configFile)
				}
				log.Printf("ignore configuration file %s: values have invalid types", configFile)
				merged = cloneConfigMap(defaults)
			} else {
				trackConfigDocument(configSources, overrideWinners, serverDocument, configFile, invalidConfigPaths(serverDocument), invalidKeys)
				cacheConfigDocument(configFile, validConfigDocumentCopy(serverDocument, invalidConfigPaths(serverDocument), invalidKeys))
			}
		}
	}
	serverOnly := defaultConfig()
	if err := decodeConfigMap(merged, serverOnly); err != nil {
		return cfg, fmt.Errorf("decode server configuration: %w", err)
	}
	fallback := serverOnly.Server.Pages.Help.MCP
	merged, err = loadConfigAreaFiles(merged, defaults, reload, reload && len(previous) > 0, configSources, overrideWinners, areaDir)
	if err != nil {
		return cfg, err
	}
	clearDefaultLegacyBrandingTargets(merged, configSources)
	migrateLegacySettings(merged)
	configurationBeforeInitialization := cloneConfigMap(merged)
	if (configMissing || firstRun) && !reload {
		seedDatabaseEnvironment(merged, configSources)
		seedBrandingEnvironment(merged, defaults)
		seedSMTPEnvironment(merged)
		seedI2PEnvironment(merged)
	}
	if err := decodeConfigMap(merged, cfg); err != nil {
		return cfg, fmt.Errorf("decode merged configuration: %w", err)
	}
	validateAPIVersion(&cfg.Server)
	validateCSRF(&cfg.Server.CSRF)
	validateURLDetection(&cfg.Server.URLDetection)
	validateDebug(&cfg.Server.Debug)
	validateSecurityHeaderConfig(&cfg.Web)
	if err := ValidateTracking(&cfg.Server.Tracking); err != nil {
		return cfg, fmt.Errorf("invalid server.tracking configuration: %w", err)
	}
	cfg.syncWebAliases()
	if err := validateWebKeyservers(cfg.Web.Security.Keyservers); err != nil {
		return cfg, err
	}
	if err := validateWebSecurityExpiry(cfg.Web.Security.Expires); err != nil {
		return cfg, err
	}
	cfg.mcpFallback = fallback
	if rawURL, _ := configMapValue(merged, "server", "database", "url").(string); hasEnvironmentReference(rawURL) {
		cfg.Server.Database.URLReference = true
		cfg.Server.Database.URL = rawURL
	}
	if rawToken, _ := configMapValue(merged, "server", "database", "token").(string); hasEnvironmentReference(rawToken) {
		cfg.Server.Database.TokenReference = true
		cfg.Server.Database.Token = resolveDatabaseReferences(rawToken)
	}
	if rawURL, _ := configMapValue(merged, "server", "cache", "url").(string); hasEnvironmentReference(rawURL) {
		cfg.Server.Cache.URLReference = true
		cfg.Server.Cache.URL = rawURL
	}
	if rawPassword, _ := configMapValue(merged, "server", "cache", "password").(string); rawPassword != "" {
		if hasEnvironmentReference(rawPassword) {
			cfg.Server.Cache.PasswordReference = true
			cfg.Server.Cache.Password = resolveDatabaseReferences(rawPassword)
		} else {
			log.Printf("WARN: server.cache.password must use an environment reference or secrets.yml; ignoring inline password")
			cfg.Server.Cache.Password = ""
			removeConfigMapPath(merged, "server", "cache", "password")
		}
	}
	cfg.Server.Database.URL = resolveDatabaseReferences(cfg.Server.Database.URL)
	cfg.Server.Cache.URL = resolveDatabaseReferences(cfg.Server.Cache.URL)
	cfg.Server.Database.Cache.Path = resolveDatabaseReferences(cfg.Server.Database.Cache.Path)
	content := cfg.Server.Pages.Help.MCP
	cfg.runtimeState().mcpHelp.Store(&content)
	validateRateLimit(&cfg.Server.RateLimit)
	validateBrowserReports(&cfg.Web.Reports)
	validateTrustedProxy(&cfg.Server.TrustedProxies)
	validateLogs(&cfg.Server.Logs)
	validateI18N(&cfg.Server.I18N)
	validateTokens(&cfg.Server.Tokens)
	validateUpdate(&cfg.Server.Update)
	validateSecurity(&cfg.Server.Security)
	validateSSL(&cfg.Server.SSL)
	validateGeoIP(&cfg.Server.GeoIP)
	validateMetrics(&cfg.Server.Metrics)
	validateHelpContent(&cfg.Server.Pages.Help)
	validateContactPage(&cfg.Server.Pages.Contact)
	validateBranding(&cfg.Server.Branding)
	validateSEO(&cfg.Server.SEO)
	validateAccent(&cfg.Web.UI)
	cfg.WebUI = cfg.Web.UI
	validateBackup(&cfg.Server.Backup)
	validateMaintenance(&cfg.Server.Maintenance)
	validateDiskLowNotifications(&cfg.Server.Notifications.DiskLow)
	validateDatabaseErrorNotifications(&cfg.Server.Notifications.DatabaseError)
	validateWebUINotifications(&cfg.Server.Notifications.WebUI)
	validateRestore(&cfg.Server.Restore)
	validateScheduler(&cfg.Server.Scheduler)
	validateTor(&cfg.Server.Tor)
	validateI2P(&cfg.Server.I2P)
	validateAnnouncements(&cfg.Web.Announcements)
	secretFile := filepath.Join(paths.ConfigDir(), "secrets.yml")
	var secrets SecretsConfig
	var generated bool
	if reload {
		secrets, err = loadSecretsForReload(secretFile, merged)
		if errors.Is(err, errMalformedSecretsFile) && len(previous) > 0 && previous[0] != nil {
			log.Printf("ignore invalid configuration file %s; retaining its last good copy", secretFile)
			secrets = cloneSecretsConfig(previous[0].Secrets)
			err = nil
		}
	} else {
		secrets, generated, err = loadSecrets(secretFile, merged)
	}
	if err != nil {
		return cfg, fmt.Errorf("load secrets: %w", err)
	}
	cfg.Secrets = secrets
	if (configMissing || firstRun) && !reload {
		secretsChanged := false
		if password, ok := os.LookupEnv("SMTP_PASSWORD"); ok && password != "" {
			ensureConfigMapPath(cfg.Secrets.Raw, "server", "notifications", "email", "smtp")["password"] = password
			secretsChanged = true
		}
		cacheURL, cacheURLSet := os.LookupEnv("CACHE_URL")
		if (!cacheURLSet || strings.TrimSpace(cacheURL) == "") && cfg.Server.Cache.URL == "" && secretString(cfg.Secrets.Raw, "server", "cache", "url") == "" {
			if password, ok := os.LookupEnv("CACHE_PASSWORD"); ok && password != "" && secretString(cfg.Secrets.Raw, "server", "cache", "password") == "" {
				ensureConfigMapPath(cfg.Secrets.Raw, "server", "cache")["password"] = password
				secretsChanged = true
			}
		}
		if secretsChanged {
			if err := saveSecrets(secretFile, cfg.Secrets); err != nil {
				return cfg, fmt.Errorf("save initialized environment secrets: %w", err)
			}
		}
	}
	fileConfiguration := cloneConfigMap(merged)
	if (configMissing || firstRun) && !reload {
		if sourceServer, ok := configurationBeforeInitialization["server"].(map[string]any); ok {
			if fileServer, ok := fileConfiguration["server"].(map[string]any); ok {
				for _, section := range []string{"notifications", "i2p"} {
					if value, exists := sourceServer[section]; exists {
						fileServer[section] = cloneConfigValue(value)
					}
				}
				if value, exists := sourceServer["branding"]; exists {
					fileServer["branding"] = cloneConfigValue(value)
				}
				if value, exists := sourceServer["database"]; exists {
					if database, ok := cloneConfigValue(value).(map[string]any); ok {
						endpoint, _ := database["url"].(string)
						if databaseURLDriver(resolveDatabaseReferences(endpoint)) == "libsql" {
							if normalized, _, _, _, normalizeErr := extractLibSQLURLCredentials(endpoint); normalizeErr == nil {
								database["url"] = normalized
							}
						}
						if databaseURLHasCredential(fmt.Sprint(database["url"])) {
							delete(database, "url")
						}
						if token, _ := database["token"].(string); token != "" && !hasEnvironmentReference(token) {
							delete(database, "token")
						}
						if cache, ok := database["cache"].(map[string]any); ok {
							cacheURL, _ := cache["url"].(string)
							if databaseURLHasCredential(cacheURL) {
								delete(cache, "url")
							}
							if password, _ := cache["password"].(string); password != "" && !hasEnvironmentReference(password) {
								delete(cache, "password")
							}
						}
						fileServer["database"] = database
					}
				}
			}
		}
	}
	if cfg.Secrets.OperatorTokenInvalid {
		invalidOperatorTokenLogOnce.Do(func() {
			log.Printf("ERROR: invalid secrets.yml key server.token; operator authentication is unavailable")
		})
	}
	if cfg.Secrets.SecretsUnreadable {
		unreadableSecretsLogOnce.Do(func() {
			if cfg.Secrets.SecretsUnreadableLine > 0 {
				log.Printf("ERROR: secrets file %s is unreadable at line %d; secrets are unavailable", secretFile, cfg.Secrets.SecretsUnreadableLine)
			} else {
				log.Printf("ERROR: secrets file %s is unreadable; secrets are unavailable", secretFile)
			}
		})
	}
	if databaseValues, ok := configMapValue(merged, "server", "database").(map[string]any); ok {
		if databaseURL, ok := databaseValues["url"].(string); ok && !hasEnvironmentReference(databaseURL) {
			cfg.Server.Database.URLReference = false
			cfg.Server.Database.URL = databaseURL
		}
	}
	applyRemoteLogSecrets(&cfg.Server.Logs.Remote, cfg.Secrets.Raw, merged, fileConfiguration)
	if configMapValue(merged, "server", "ssl", "dns01", "credentials_encrypted") != nil || configMapValue(merged, "server", "ssl", "letsencrypt", "credentials_encrypted") != nil {
		cfg.Secrets.DNSCredentialMigrationDegraded = true
	}
	if secretURL := secretString(cfg.Secrets.Raw, "server", "database", "url"); secretURL != "" {
		cfg.Server.Database.URL = resolveDatabaseReferences(secretURL)
	}
	if secretToken := secretString(cfg.Secrets.Raw, "server", "database", "token"); secretToken != "" {
		cfg.Server.Database.Token = resolveDatabaseReferences(secretToken)
	}
	if secretURL := secretString(cfg.Secrets.Raw, "server", "cache", "url"); secretURL != "" {
		cfg.Server.Cache.URL = resolveDatabaseReferences(secretURL)
	}
	if cachePassword := secretString(cfg.Secrets.Raw, "server", "cache", "password"); cachePassword != "" {
		cfg.Server.Cache.Password = resolveDatabaseReferences(cachePassword)
	}
	if databaseURLHasCredential(cfg.Server.Database.URL) && !cfg.Server.Database.URLReference {
		removeConfigMapPath(merged, "server", "database", "url")
	}
	if databaseURLHasCredential(cfg.Server.Cache.URL) && !cfg.Server.Cache.URLReference {
		removeConfigMapPath(merged, "server", "cache", "url")
	}
	if !cfg.Server.Cache.PasswordReference {
		removeConfigMapPath(merged, "server", "cache", "password")
	}
	if !cfg.Server.Database.TokenReference {
		removeConfigMapPath(merged, "server", "database", "token")
	}
	cfg.raw = fileConfiguration
	if (configMissing || firstRun) && !reload {
		cfg.raw = cloneConfigMap(configurationBeforeInitialization)
	}
	cfg.configSources = cloneStringMap(configSources)
	validateDatabase(&cfg.Server.Database)
	if cfg.Server.Database.EffectiveDriver() == "libsql" {
		if caPath, _ := configMapValue(merged, "server", "database", "tls_ca").(string); strings.TrimSpace(caPath) != "" {
			log.Printf("WARN: server.database.tls_ca does not apply to libSQL; use the host system trust store")
		}
	}
	validateCache(&cfg.Server.Cache)
	warnIgnoredDatabaseEnvironment(cfg.Server.Database)
	warnIgnoredCacheEnvironment(cfg.Server.Cache)
	cfg.Server.Pages.Contact.CaptchaSecretKey = secretString(cfg.Secrets.Raw, "server", "pages", "contact", "captcha_secret_key")
	if cfg.Server.Pages.Contact.Captcha != "simple" && (strings.TrimSpace(cfg.Server.Pages.Contact.CaptchaSiteKey) == "" || strings.TrimSpace(cfg.Server.Pages.Contact.CaptchaSecretKey) == "") {
		missingKey := "captcha_site_key"
		if strings.TrimSpace(cfg.Server.Pages.Contact.CaptchaSiteKey) != "" {
			missingKey = "captcha_secret_key"
		}
		log.Printf("WARN: invalid config server.pages.contact.%s; using simple", missingKey)
		cfg.Server.Pages.Contact.Captcha = "simple"
	}
	cfg.Data.CVE.APIKey = secretString(cfg.Secrets.Raw, "data", "cve", "api_key")
	cfg.Secrets.GeneratedOperatorToken = generated
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = cloneStringMap(secrets.DNSCredentials)
	cfg.Server.Notifications.Email.SMTP.Password = secretString(cfg.Secrets.Raw, "server", "notifications", "email", "smtp", "password")
	if configMissing && !reload {
		if err := Save(cfg); err != nil {
			return cfg, fmt.Errorf("save initialized configuration: %w", err)
		}
		if _, err := os.Lstat(configFile); os.IsNotExist(err) {
			if err := writePrivateConfigAtomically(configFile, []byte("{}\n")); err != nil {
				return cfg, fmt.Errorf("create initial configuration file: %w", err)
			}
		}
	}
	for key, file := range overrideWinners {
		cfg.configOverrideWinners = append(cfg.configOverrideWinners, configOverrideWinner{key: key, file: file})
	}
	sort.Slice(cfg.configOverrideWinners, func(i, j int) bool { return cfg.configOverrideWinners[i].key < cfg.configOverrideWinners[j].key })

	return cfg, nil
}

// LogConfigurationOverrideWinners reports file provenance without exposing values.
func (cfg *ServerConfig) LogConfigurationOverrideWinners() {
	if cfg == nil {
		return
	}
	for _, winner := range cfg.configOverrideWinners {
		slog.Debug("configuration override winner", "key", winner.key, "file", winner.file)
	}
}

func validateRateLimit(cfg *RateLimitConfig) {
	defaults := defaultConfig().Server.RateLimit
	if cfg.Read.Requests <= 0 || cfg.Read.Requests > 1000000 {
		cfg.Read.Requests = defaults.Read.Requests
	}
	if cfg.Read.Window <= 0 || cfg.Read.Window > 86400 {
		cfg.Read.Window = defaults.Read.Window
	}
	if cfg.Write.Requests <= 0 || cfg.Write.Requests > 1000000 {
		cfg.Write.Requests = defaults.Write.Requests
	}
	if cfg.Write.Window <= 0 || cfg.Write.Window > 86400 {
		cfg.Write.Window = defaults.Write.Window
	}
	if cfg.Health.Requests <= 0 || cfg.Health.Requests > 1000000 {
		cfg.Health.Requests = defaults.Health.Requests
	}
	if cfg.Health.Window <= 0 || cfg.Health.Window > 86400 {
		cfg.Health.Window = defaults.Health.Window
	}
	if cfg.GlobalBurst <= 0 || cfg.GlobalBurst > 1000000 {
		cfg.GlobalBurst = defaults.GlobalBurst
	}
	if cfg.Strict.Requests <= 0 {
		cfg.Strict.Requests = defaults.Strict.Requests
	}
	if cfg.Strict.Window <= 0 {
		cfg.Strict.Window = defaults.Strict.Window
	}
	if cfg.AuthFailures.Requests <= 0 || cfg.AuthFailures.Requests > 1000000 {
		cfg.AuthFailures.Requests = defaults.AuthFailures.Requests
	}
	if cfg.AuthFailures.Window <= 0 || cfg.AuthFailures.Window > 86400 {
		cfg.AuthFailures.Window = defaults.AuthFailures.Window
	}
	if cfg.AuthFailures.PrefixRequests <= 0 || cfg.AuthFailures.PrefixRequests > 1000000 {
		cfg.AuthFailures.PrefixRequests = defaults.AuthFailures.PrefixRequests
	}
	if cfg.AuthFailures.GlobalRequests <= 0 || cfg.AuthFailures.GlobalRequests > 1000000 {
		cfg.AuthFailures.GlobalRequests = defaults.AuthFailures.GlobalRequests
	}
}

func validateBrowserReports(cfg *BrowserReportsConfig) {
	defaults := defaultConfig().Web.Reports
	if cfg.RateLimitPerMinute <= 0 || cfg.RateLimitPerMinute > 1000000 {
		cfg.RateLimitPerMinute = defaults.RateLimitPerMinute
	}
	if cfg.RateLimitPerIPBurst <= 0 || cfg.RateLimitPerIPBurst > 1000000 {
		cfg.RateLimitPerIPBurst = defaults.RateLimitPerIPBurst
	}
}

func validateSecurityHeaderConfig(cfg *WebConfig) {
	if cfg == nil {
		return
	}
	defaults := defaultConfig().Web
	if cfg.HSTS.MaxAgeSeconds < 0 || cfg.HSTS.MaxAgeSeconds > 63072000*100 {
		cfg.HSTS.MaxAgeSeconds = defaults.HSTS.MaxAgeSeconds
	}
	if cfg.CSP.Mode != "auto" && cfg.CSP.Mode != "enforce" && cfg.CSP.Mode != "report-only" {
		cfg.CSP.Mode = defaults.CSP.Mode
	}
	if math.IsNaN(cfg.CSP.ReportsSampleRate) || math.IsInf(cfg.CSP.ReportsSampleRate, 0) || cfg.CSP.ReportsSampleRate < 0 || cfg.CSP.ReportsSampleRate > 1 {
		cfg.CSP.ReportsSampleRate = defaults.CSP.ReportsSampleRate
	}
	if cfg.Headers.COOP != "unsafe-none" && cfg.Headers.COOP != "same-origin" && cfg.Headers.COOP != "same-origin-allow-popups" && cfg.Headers.COOP != "same-origin-plus-coep" {
		cfg.Headers.COOP = defaults.Headers.COOP
	}
	if cfg.Headers.COEP != "unsafe-none" && cfg.Headers.COEP != "require-corp" && cfg.Headers.COEP != "credentialless" {
		cfg.Headers.COEP = defaults.Headers.COEP
	}
	if cfg.Headers.CORP != "cross-origin" && cfg.Headers.CORP != "same-site" && cfg.Headers.CORP != "same-origin" {
		cfg.Headers.CORP = defaults.Headers.CORP
	}
	if cfg.Headers.CrossDomainPolicies != "none" && cfg.Headers.CrossDomainPolicies != "master-only" && cfg.Headers.CrossDomainPolicies != "by-content-type" && cfg.Headers.CrossDomainPolicies != "by-ftp-filename" && cfg.Headers.CrossDomainPolicies != "all" {
		cfg.Headers.CrossDomainPolicies = defaults.Headers.CrossDomainPolicies
	}
	if cfg.Headers.DNSPrefetchControl != "" && cfg.Headers.DNSPrefetchControl != "on" && cfg.Headers.DNSPrefetchControl != "off" {
		cfg.Headers.DNSPrefetchControl = ""
	}
	if cfg.Headers.NEL.MaxAgeSeconds < 0 || cfg.Headers.NEL.MaxAgeSeconds > 63072000*100 {
		cfg.Headers.NEL.MaxAgeSeconds = defaults.Headers.NEL.MaxAgeSeconds
	}
	if cfg.Headers.NEL.SampleRate < 0 || cfg.Headers.NEL.SampleRate > 1 {
		cfg.Headers.NEL.SampleRate = defaults.Headers.NEL.SampleRate
	}
	for _, field := range []*string{
		&cfg.CSP.DefaultSrcExtra, &cfg.CSP.DefaultSrcOverride, &cfg.CSP.ScriptSrcExtra, &cfg.CSP.ScriptSrcOverride,
		&cfg.CSP.StyleSrcExtra, &cfg.CSP.StyleSrcOverride, &cfg.CSP.ImgSrcExtra, &cfg.CSP.ImgSrcOverride,
		&cfg.CSP.FontSrcExtra, &cfg.CSP.FontSrcOverride, &cfg.CSP.ConnectSrcExtra, &cfg.CSP.ConnectSrcOverride,
		&cfg.CSP.MediaSrcExtra, &cfg.CSP.MediaSrcOverride, &cfg.CSP.WorkerSrcExtra, &cfg.CSP.WorkerSrcOverride,
		&cfg.CSP.ManifestSrcExtra, &cfg.CSP.ManifestSrcOverride, &cfg.CSP.FrameSrcExtra, &cfg.CSP.FrameSrcOverride,
		&cfg.CSP.FrameAncestorsExtra, &cfg.CSP.FrameAncestorsOverride, &cfg.CSP.BaseUriExtra, &cfg.CSP.BaseUriOverride,
		&cfg.CSP.FormActionExtra, &cfg.CSP.FormActionOverride, &cfg.CSP.ObjectSrcExtra, &cfg.CSP.ObjectSrcOverride,
	} {
		if strings.ContainsAny(*field, ";\r\n") {
			*field = ""
		}
	}
}

func validateLogs(cfg *LogsConfig) {
	if cfg == nil {
		return
	}
	defaults := defaultConfig().Server.Logs
	if cfg.Level != "" && cfg.Level != "debug" && cfg.Level != "info" && cfg.Level != "warn" && cfg.Level != "error" {
		cfg.Level = defaults.Level
	}
	if !validLogCustom(cfg.Defaults.Custom) {
		cfg.Defaults.Custom = defaults.Defaults.Custom
	}
	if !validAuditRotation(cfg.Defaults.Rotate) {
		cfg.Defaults.Rotate = defaults.Defaults.Rotate
	}
	if !validAuditRetention(cfg.Defaults.Keep) {
		cfg.Defaults.Keep = defaults.Defaults.Keep
	}
	validateAccessLogWithDefaults(&cfg.Access, cfg.Defaults)
	validateLogFile(&cfg.Server, "server.log", "text", []string{"text", "json"}, cfg.Defaults)
	validateLogFile(&cfg.Error, "error.log", "text", []string{"text", "json"}, cfg.Defaults)
	validateAuditLog(&cfg.Audit)
	validateLogFile(&cfg.Security, "security.log", "fail2ban", []string{"fail2ban", "syslog", "cef", "json", "text"}, cfg.Defaults)
	debug := cfg.Debug.LogFileConfig
	validateLogFile(&debug, "debug.log", "text", []string{"text", "json"}, cfg.Defaults)
	cfg.Debug.LogFileConfig = debug
	validateRemoteLogs(&cfg.Remote)
}

func applyRemoteLogSecrets(cfg *RemoteLogsConfig, raw map[string]interface{}, documents ...map[string]any) {
	if cfg == nil {
		return
	}
	cfg.Loki.Auth.BearerToken = secretString(raw, "server", "logs", "remote", "loki", "auth", "bearer_token")
	cfg.Loki.Auth.Username = secretString(raw, "server", "logs", "remote", "loki", "auth", "username")
	cfg.Loki.Auth.Password = secretString(raw, "server", "logs", "remote", "loki", "auth", "password")
	for _, key := range []string{"bearer_token", "username", "password"} {
		if len(documents) > 0 {
			if value, _ := configMapValue(documents[0], "server", "logs", "remote", "loki", "auth", key).(string); value != "" {
				log.Printf("WARN: server.logs.remote.loki.auth.%s must be stored in secrets.yml; ignoring inline credential", key)
			}
			for _, document := range documents {
				removeConfigMapPath(document, "server", "logs", "remote", "loki", "auth", key)
			}
		}
	}
}

func validateRemoteLogs(cfg *RemoteLogsConfig) {
	if cfg == nil {
		return
	}
	defaults := defaultConfig().Server.Logs.Remote
	loki := &cfg.Loki
	if loki.BatchSize < 1 || loki.BatchSize > 10000 {
		loki.BatchSize = defaults.Loki.BatchSize
	}
	if loki.QueueCapacity < 1 || loki.QueueCapacity > 1000000 {
		loki.QueueCapacity = defaults.Loki.QueueCapacity
	}
	interval, err := time.ParseDuration(loki.FlushInterval)
	if err != nil || interval < 100*time.Millisecond || interval > time.Minute {
		loki.FlushInterval = defaults.Loki.FlushInterval
	}
	if loki.Labels == nil {
		loki.Labels = cloneStringMap(defaults.Loki.Labels)
	}
	for key := range loki.Labels {
		if key != "service" && key != "environment" {
			delete(loki.Labels, key)
			log.Printf("WARN: server.logs.remote.loki.labels.%s is not a supported low-cardinality label; ignoring", key)
		}
	}
	if loki.Auth.Type != "none" && loki.Auth.Type != "bearer" && loki.Auth.Type != "basic" {
		loki.Auth.Type = defaults.Loki.Auth.Type
	}
	syslog := &cfg.Syslog
	if syslog.Transport != "udp" && syslog.Transport != "tcp" && syslog.Transport != "tls" {
		syslog.Transport = defaults.Syslog.Transport
	}
	if syslog.AppName == "" || len(syslog.AppName) > 48 || strings.ContainsAny(syslog.AppName, " <>\r\n") {
		syslog.AppName = defaults.Syslog.AppName
	}
	if !validSyslogFacility(syslog.Facility) {
		syslog.Facility = defaults.Syslog.Facility
	}
	if syslog.QueueCapacity < 1 || syslog.QueueCapacity > 1000000 {
		syslog.QueueCapacity = defaults.Syslog.QueueCapacity
	}
}

func validSyslogFacility(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7":
		return true
	default:
		return false
	}
}

func validateAccessLog(cfg *AccessLogConfig) {
	validateAccessLogWithDefaults(cfg, defaultConfig().Server.Logs.Defaults)
}

func validateAccessLogWithDefaults(cfg *AccessLogConfig, inherited LogDefaultsConfig) {
	if cfg == nil {
		return
	}
	defaults := defaultConfig().Server.Logs
	if !validLogFilename(cfg.Filename) {
		cfg.Filename = "access.log"
	}
	if !validLogFormat(cfg.Format, []string{"apache", "nginx", "json", "custom"}) {
		cfg.Format = defaults.Access.Format
	}
	if !validLogCustom(cfg.Custom) {
		cfg.Custom = inherited.Custom
	}
	if cfg.Custom == "" {
		cfg.Custom = inherited.Custom
	}
	if cfg.Rotate == "" {
		cfg.Rotate = defaults.Access.Rotate
	} else if !validAuditRotation(cfg.Rotate) {
		cfg.Rotate = defaults.Access.Rotate
	}
	if cfg.Keep == "" {
		cfg.Keep = inherited.Keep
	} else if !validAuditRetention(cfg.Keep) {
		cfg.Keep = inherited.Keep
	}
	if cfg.Format == "custom" && strings.TrimSpace(cfg.Custom) == "" {
		cfg.Format = defaults.Access.Format
	}
}

func validateLogFile(cfg *LogFileConfig, filename, format string, formats []string, defaults LogDefaultsConfig) {
	if !validLogFilename(cfg.Filename) {
		cfg.Filename = filename
	}
	if !validLogFormat(cfg.Format, formats) {
		cfg.Format = format
	}
	if !validLogCustom(cfg.Custom) {
		cfg.Custom = defaults.Custom
	}
	if cfg.Rotate == "" {
		cfg.Rotate = defaults.Rotate
	} else if !validAuditRotation(cfg.Rotate) {
		cfg.Rotate = defaults.Rotate
	}
	if cfg.Keep == "" {
		cfg.Keep = defaults.Keep
	} else if !validAuditRetention(cfg.Keep) {
		cfg.Keep = defaults.Keep
	}
}

func validateAuditLog(cfg *AuditLogConfig) {
	if cfg == nil {
		return
	}
	defaults := defaultConfig().Server.Logs.Audit
	if !validLogFilename(cfg.Filename) {
		cfg.Filename = "audit.log"
	}
	if cfg.Format != "json" {
		cfg.Format = defaults.Format
	}
	if !validAuditRotation(cfg.Rotate) {
		cfg.Rotate = defaults.Rotate
	}
	if !validAuditRetention(cfg.Keep) {
		cfg.Keep = defaults.Keep
	}
	if cfg.Group != "" && (len(cfg.Group) > 64 || !logGroupPattern.MatchString(cfg.Group)) {
		cfg.Group = defaults.Group
	}
}

func validLogFilename(value string) bool {
	return value != "" && filepath.Base(value) == value && value != "." && value != ".." && !strings.ContainsAny(value, "/\\\r\n\x00")
}

func validLogFormat(value string, supported []string) bool {
	for _, format := range supported {
		if value == format {
			return true
		}
	}
	return false
}

func validLogCustom(value string) bool {
	return len(value) <= 4096 && !strings.ContainsAny(value, "\r\n\x00")
}

func validAuditRotation(value string) bool {
	_, err := logrotation.ParsePolicy(value)
	return err == nil
}

func validAuditRetention(value string) bool {
	_, err := logrotation.ParseRetention(value)
	return err == nil
}

func secretString(document map[string]interface{}, path ...string) string {
	var value interface{} = document
	for _, key := range path {
		current, ok := value.(map[string]interface{})
		if !ok {
			return ""
		}
		value = current[key]
	}
	text, _ := value.(string)
	return text
}

func validateSecurity(cfg *SecurityConfig) {
	if cfg.Reports.RetentionDays < 1 {
		log.Printf("invalid config server.security.reports.retention_days; using 365")
		cfg.Reports.RetentionDays = 365
	}
	validateIPEntries("allowlist", &cfg.Allowlist)
	validateIPEntries("blocked_ips", &cfg.BlockedIPs)
	validateBlocklists(&cfg.Blocklists)
	validateAbuseDetection(&cfg.AbuseDetection)
}

func validateAbuseDetection(cfg *AbuseDetectionConfig) {
	defaults := defaultConfig().Server.Security.AbuseDetection
	if cfg.RequestFlood.Multiplier <= 0 || cfg.RequestFlood.Multiplier > 1_000_000 {
		log.Printf("WARN: invalid config server.security.abuse_detection.request_flood.multiplier; using %d", defaults.RequestFlood.Multiplier)
		cfg.RequestFlood.Multiplier = defaults.RequestFlood.Multiplier
	}
	window, err := time.ParseDuration(strings.TrimSpace(cfg.RequestFlood.Window))
	if err != nil || window < time.Second || window > 24*time.Hour {
		log.Printf("WARN: invalid config server.security.abuse_detection.request_flood.window; using %s", defaults.RequestFlood.Window)
		cfg.RequestFlood.Window = defaults.RequestFlood.Window
		window = defaults.RequestFlood.WindowDuration
	}
	cfg.RequestFlood.WindowDuration = window
	blockDuration, err := time.ParseDuration(strings.TrimSpace(cfg.RequestFlood.BlockDuration))
	if err != nil || blockDuration < time.Second {
		log.Printf("WARN: invalid config server.security.abuse_detection.request_flood.block_duration; using %s", defaults.RequestFlood.BlockDuration)
		cfg.RequestFlood.BlockDuration = defaults.RequestFlood.BlockDuration
		blockDuration = defaults.RequestFlood.BlockDurationValue
	}
	cfg.RequestFlood.BlockDurationValue = blockDuration
}

func validateBlocklists(cfg *BlocklistsConfig) {
	if cfg.Action == "" {
		cfg.Action = "reject"
	}
	cfg.Action = strings.ToLower(strings.TrimSpace(cfg.Action))
	if cfg.Action != "reject" && cfg.Action != "drop" {
		log.Printf("WARN: invalid config server.security.blocklists.action; using reject")
		cfg.Action = "reject"
	}
	if cfg.ExtraSources == nil {
		cfg.ExtraSources = []BlocklistSourceEntry{}
	}
	seen := map[string]bool{"firehol_level1": true}
	valid := make([]BlocklistSourceEntry, 0, len(cfg.ExtraSources))
	for index, source := range cfg.ExtraSources {
		source.ID = strings.TrimSpace(source.ID)
		source.Type = strings.ToLower(strings.TrimSpace(source.Type))
		source.URL = strings.TrimSpace(source.URL)
		source.Format = strings.ToLower(strings.TrimSpace(source.Format))
		if source.Format == "" {
			source.Format = "auto"
		}
		u, err := url.Parse(source.URL)
		invalidFormat := source.Format != "auto" && source.Format != "plain" && source.Format != "cidr" && source.Format != "hosts"
		invalidTypeFormat := (source.Format == "cidr" || source.Format == "hosts") && source.Type != "ip"
		if source.ID == "" || !blocklistIDPattern.MatchString(source.ID) || seen[source.ID] || (source.Type != "ip" && source.Type != "domain") || invalidFormat || invalidTypeFormat || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
			log.Printf("WARN: invalid config server.security.blocklists.extra_sources[%d]; entry skipped", index)
			continue
		}
		seen[source.ID] = true
		valid = append(valid, source)
	}
	cfg.ExtraSources = valid
}

var blocklistIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func validateIPEntries(name string, entries *[]IPListEntry) {
	valid := make([]IPListEntry, 0, len(*entries))
	for index, entry := range *entries {
		value := strings.TrimSpace(entry.CIDR)
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			address, addressErr := netip.ParseAddr(value)
			if addressErr != nil {
				log.Printf("WARN: invalid config server.security.%s[%d].cidr; entry skipped", name, index)
				continue
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		entry.CIDR = prefix.Masked().String()
		valid = append(valid, entry)
	}
	*entries = valid
}

func validateGeoIP(cfg *GeoIPConfig) {
	if cfg.DenyCountries == nil {
		cfg.DenyCountries = []string{}
	}
	if cfg.AllowCountries == nil {
		cfg.AllowCountries = []string{}
	}
	clean := func(values []string) []string {
		seen := make(map[string]bool, len(values))
		result := make([]string, 0, len(values))
		for _, value := range values {
			value = strings.ToUpper(strings.TrimSpace(value))
			if len(value) != 2 || value[0] < 'A' || value[0] > 'Z' || value[1] < 'A' || value[1] > 'Z' || seen[value] {
				continue
			}
			seen[value] = true
			result = append(result, value)
		}
		return result
	}
	cfg.DenyCountries = clean(cfg.DenyCountries)
	cfg.AllowCountries = clean(cfg.AllowCountries)
	cfg.UnknownBehavior = strings.ToLower(strings.TrimSpace(cfg.UnknownBehavior))
	if cfg.UnknownBehavior != "allow" && cfg.UnknownBehavior != "deny" {
		cfg.UnknownBehavior = "allow"
	}
	cfg.TorBehavior = strings.ToLower(strings.TrimSpace(cfg.TorBehavior))
	if cfg.TorBehavior != "allow" && cfg.TorBehavior != "deny" {
		cfg.TorBehavior = "allow"
	}
	if cfg.Presets == nil {
		cfg.Presets = map[string][]string{}
	}
	for originalName, values := range cfg.Presets {
		name := strings.TrimSpace(originalName)
		if name == "" || strings.ContainsAny(name, "\r\n") {
			delete(cfg.Presets, originalName)
			continue
		}
		if name != originalName {
			delete(cfg.Presets, originalName)
		}
		cfg.Presets[name] = clean(values)
	}
	if cfg.ContentRestrictions == nil {
		cfg.ContentRestrictions = map[string][]string{}
	}
	restrictions := make(map[string][]string, len(cfg.ContentRestrictions))
	for selector, contentIDs := range cfg.ContentRestrictions {
		selector = strings.ToUpper(strings.TrimSpace(selector))
		if !validContentRestrictionSelector(selector) {
			log.Printf("WARN: ignoring invalid GeoIP content restriction selector")
			continue
		}
		seen := make(map[string]bool, len(contentIDs))
		for _, contentID := range contentIDs {
			if !validGeoIPContentID(contentID) {
				log.Printf("WARN: ignoring invalid GeoIP content restriction ID for selector %s", selector)
				continue
			}
			if !seen[contentID] {
				seen[contentID] = true
				restrictions[selector] = append(restrictions[selector], contentID)
			}
		}
	}
	cfg.ContentRestrictions = restrictions
}

func validContentRestrictionSelector(selector string) bool {
	if selector == "UNKNOWN" || selector == "TOR" {
		return true
	}
	return len(selector) == 2 && selector[0] >= 'A' && selector[0] <= 'Z' && selector[1] >= 'A' && selector[1] <= 'Z'
}

func validGeoIPContentID(contentID string) bool {
	resourceType, canonicalID, ok := strings.Cut(contentID, ":")
	if !ok || resourceType != "word" || len(canonicalID) != 5 {
		return false
	}
	for _, digit := range canonicalID {
		if digit < '1' || digit > '6' {
			return false
		}
	}
	return true
}

func validateMetrics(cfg *MetricsConfig) {
	defaults := defaultConfig().Server.Metrics
	validBuckets := func(values, fallback []float64) []float64 {
		if len(values) == 0 {
			return append([]float64(nil), fallback...)
		}
		previous := 0.0
		for _, value := range values {
			if value <= previous {
				return append([]float64(nil), fallback...)
			}
			previous = value
		}
		return values
	}
	cfg.DurationBuckets = validBuckets(cfg.DurationBuckets, defaults.DurationBuckets)
	cfg.SizeBuckets = validBuckets(cfg.SizeBuckets, defaults.SizeBuckets)
}

func validateSSL(cfg *SSLConfig) {
	if cfg.MinVersion == "" {
		cfg.MinVersion = "TLS1.2"
	}
	switch strings.ToUpper(strings.TrimSpace(cfg.MinVersion)) {
	case "TLS1.2", "TLS1.3":
		cfg.MinVersion = strings.ToUpper(strings.TrimSpace(cfg.MinVersion))
	default:
		log.Printf("WARN: invalid config server.ssl.min_version; using TLS1.2")
		cfg.MinVersion = "TLS1.2"
	}
	challenge := strings.ToLower(strings.TrimSpace(cfg.LetsEncrypt.Challenge))
	switch challenge {
	case "", "http-01", "tls-alpn-01", "dns-01":
		if challenge == "" {
			challenge = "http-01"
		}
		cfg.LetsEncrypt.Challenge = challenge
	default:
		log.Printf("WARN: invalid config server.ssl.letsencrypt.challenge; using http-01")
		cfg.LetsEncrypt.Challenge = "http-01"
	}
	cfg.LetsEncrypt.DNSProvider = strings.ToLower(strings.TrimSpace(cfg.LetsEncrypt.DNSProvider))
	if cfg.LetsEncrypt.Domains == nil {
		cfg.LetsEncrypt.Domains = []string{}
	}
	for index, domain := range cfg.LetsEncrypt.Domains {
		cfg.LetsEncrypt.Domains[index] = strings.TrimSpace(domain)
	}
}

func validateHelpContent(cfg *HelpPagesConfig) {
	switch content := cfg.Content.(type) {
	case nil, string:
		return
	case map[string]any:
		for _, value := range content {
			if _, ok := value.(string); !ok {
				log.Printf("invalid config server.pages.help.content; using empty Markdown")
				cfg.Content = ""
				return
			}
		}
	case map[string]string:
		return
	}
	log.Printf("invalid config server.pages.help.content; using empty Markdown")
	cfg.Content = ""
}

func validateContactPage(cfg *ContactPageConfig) {
	if cfg == nil {
		return
	}
	cfg.Captcha = strings.ToLower(strings.TrimSpace(cfg.Captcha))
	if cfg.Captcha == "" {
		cfg.Captcha = "simple"
	}
	if cfg.Captcha != "simple" && cfg.Captcha != "recaptcha" && cfg.Captcha != "hcaptcha" {
		log.Printf("WARN: invalid config server.pages.contact.captcha; using simple")
		cfg.Captcha = "simple"
	}
	options := &cfg.Antispam
	defaults := defaultConfig().Server.Pages.Contact.Antispam
	if options.MinFillSeconds < 0 || options.MinFillSeconds > 3600 {
		options.MinFillSeconds = defaults.MinFillSeconds
	}
	if options.MaxAgeSeconds <= 0 || options.MaxAgeSeconds > 604800 {
		options.MaxAgeSeconds = defaults.MaxAgeSeconds
	}
	if options.MinFillSeconds > options.MaxAgeSeconds {
		options.MinFillSeconds = defaults.MinFillSeconds
	}
	for _, value := range []*int{&options.PerIP, &options.PerEmail, &options.Global, &options.MaxLinks, &options.Strikes, &options.BanHours, &options.DuplicateWindowHours} {
		if *value < 0 || *value > 1000000 {
			*value = 0
		}
	}
	if _, err := time.ParseDuration(strings.TrimSpace(options.Window)); err != nil || strings.TrimSpace(options.Window) == "" {
		options.Window = defaults.Window
	}
	if options.ReviewMinSeconds < 0 || options.ReviewMinSeconds > 3600 {
		options.ReviewMinSeconds = defaults.ReviewMinSeconds
	}
	if options.ReviewMaxSeconds <= 0 || options.ReviewMaxSeconds > 604800 {
		options.ReviewMaxSeconds = defaults.ReviewMaxSeconds
	}
	if options.ReviewMinSeconds >= options.ReviewMaxSeconds {
		options.ReviewMinSeconds = defaults.ReviewMinSeconds
		options.ReviewMaxSeconds = defaults.ReviewMaxSeconds
	}
	options.BlockedWords = normalizeContactList(options.BlockedWords)
	options.BlockedEmailDomains = normalizeContactList(options.BlockedEmailDomains)
}

func normalizeContactList(values []string) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

func validateBranding(cfg *BrandingConfig) {
	if cfg == nil {
		return
	}
	for name, entry := range cfg.Content {
		key := "server.branding.content." + name
		if name != "header" && name != "about" && name != "privacy" && name != "footer" && name != "terms" {
			log.Printf("invalid config %s; ignoring entry", key)
			delete(cfg.Content, name)
			continue
		}
		format := strings.ToLower(strings.TrimSpace(entry.Format))
		if format == "" {
			format = "md"
			entry.Format = format
		}
		if (format != "md" && format != "html" && format != "txt") || ((name == "header" || name == "footer") && format != "html") || !validBrandingBody(entry.Body) {
			log.Printf("invalid config %s; ignoring entry", key)
			delete(cfg.Content, name)
			continue
		}
		cfg.Content[name] = entry
	}
	for key, value := range map[string]*string{"server.branding.logo": &cfg.Logo, "server.branding.favicon": &cfg.Favicon} {
		if *value != "" && !validBrandingImageSource(*value) {
			log.Printf("invalid config %s; using embedded default", key)
			*value = ""
		}
	}
}

func validBrandingImageSource(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return true
	}
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		parsed, err := url.Parse(value)
		return err == nil && strings.EqualFold(parsed.Scheme, "https") && parsed.Host != "" && parsed.User == nil
	}
	if strings.HasPrefix(strings.ToLower(value), "data:") {
		if len(value) > 256*1024 {
			return false
		}
		parts := strings.SplitN(value[5:], ",", 2)
		if len(parts) != 2 {
			return false
		}
		mediaType := strings.ToLower(strings.TrimSpace(strings.Split(parts[0], ";")[0]))
		allowed := map[string]bool{"image/png": true, "image/jpeg": true, "image/webp": true, "image/x-icon": true, "image/svg+xml": true}
		if !allowed[mediaType] {
			return false
		}
		var data []byte
		var err error
		if strings.HasSuffix(strings.ToLower(parts[0]), ";base64") {
			data, err = base64.StdEncoding.DecodeString(parts[1])
		} else {
			var decoded string
			decoded, err = url.PathUnescape(parts[1])
			data = []byte(decoded)
		}
		return err == nil && len(data) <= 256*1024
	}
	if filepath.Base(value) != value || value == "." || value == ".." || strings.ContainsAny(value, `/\\`) {
		return false
	}
	switch strings.ToLower(filepath.Ext(value)) {
	case ".svg", ".png", ".ico", ".webp", ".jpg":
		return true
	default:
		return false
	}
}

func validateSEO(cfg *SEOConfig) {
	if cfg == nil {
		return
	}
	if len([]rune(cfg.TitleSeparator)) > 8 || cfg.TitleSeparator == "" {
		log.Printf("invalid config server.seo.title_separator; using default")
		cfg.TitleSeparator = " - "
	}
	if cfg.OpenGraph.Type == "" {
		cfg.OpenGraph.Type = "website"
	}
	if !regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`).MatchString(cfg.OpenGraph.Type) {
		log.Printf("invalid config server.seo.opengraph.type; using default")
		cfg.OpenGraph.Type = "website"
	}
	if cfg.Twitter.Card != "summary" && cfg.Twitter.Card != "summary_large_image" {
		log.Printf("invalid config server.seo.twitter.card; using default")
		cfg.Twitter.Card = "summary_large_image"
	}
	if cfg.OGImage != "" && !validBrandingImageSource(cfg.OGImage) {
		log.Printf("invalid config server.seo.og_image; using embedded default")
		cfg.OGImage = ""
	}
	if canonical := strings.TrimSpace(cfg.Canonical); canonical != "" {
		parsed, err := url.Parse(canonical)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			log.Printf("invalid config server.seo.canonical; using request origin")
			cfg.Canonical = ""
		} else {
			cfg.Canonical = strings.TrimRight(parsed.String(), "/")
		}
	}
	if len(cfg.MetaTags) > 20 {
		log.Printf("invalid config server.seo.meta_tags; keeping first 20 valid entries")
	}
	metaName := regexp.MustCompile(`^[a-z0-9:_.-]+$`)
	reserved := map[string]bool{"description": true, "keywords": true, "author": true, "robots": true, "viewport": true}
	if len(cfg.MetaTags) > 20 {
		keys := make([]string, 0, len(cfg.MetaTags))
		for key := range cfg.MetaTags {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys[20:] {
			delete(cfg.MetaTags, key)
		}
	}
	for name, value := range cfg.MetaTags {
		if !metaName.MatchString(name) || reserved[name] {
			log.Printf("invalid config server.seo.meta_tags.%s; ignoring entry", name)
			delete(cfg.MetaTags, name)
			continue
		}
		cfg.MetaTags[name] = strings.TrimSpace(value)
	}
	validateVerification(&cfg.Verification)
	if cfg.Sitemap.MaxURLs < 1 || cfg.Sitemap.MaxURLs > 50000 {
		log.Printf("invalid config server.seo.sitemap.max_urls; using default")
		cfg.Sitemap.MaxURLs = 50000
	}
	if cfg.Feed.MaxItems < 1 || cfg.Feed.MaxItems > 200 {
		log.Printf("invalid config server.seo.feed.max_items; using default")
		cfg.Feed.MaxItems = 50
	}
}

func validateAccent(cfg *WebUIConfig) {
	if cfg == nil {
		return
	}
	if cfg.Theme != "dark" && cfg.Theme != "light" && cfg.Theme != "auto" {
		log.Printf("invalid config web.ui.theme; using dark")
		cfg.Theme = "dark"
	}
	if strings.TrimSpace(cfg.Accent) == "" {
		return
	}
	if !regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`).MatchString(strings.TrimSpace(cfg.Accent)) {
		log.Printf("invalid config web.ui.accent; using built-in accent")
		cfg.Accent = ""
		return
	}
	cfg.Accent = strings.ToLower(strings.TrimSpace(cfg.Accent))
}

func validateVerification(cfg *VerificationConfig) {
	if cfg == nil {
		return
	}
	patterns := map[string]*string{
		"google": &cfg.Google, "bing": &cfg.Bing, "yandex": &cfg.Yandex,
		"baidu": &cfg.Baidu, "pinterest": &cfg.Pinterest, "facebook": &cfg.Facebook,
	}
	constraints := map[string]struct {
		pattern string
		max     int
	}{
		"google": {`^[a-zA-Z0-9_-]+$`, 43}, "bing": {`^[A-F0-9]+$`, 32},
		"yandex": {`^[a-f0-9]+$`, 32}, "baidu": {`^[a-zA-Z0-9]+$`, 32},
		"pinterest": {`^[a-f0-9]+$`, 32}, "facebook": {`^[a-z0-9]+$`, 64},
	}
	for name, value := range patterns {
		if *value == "" {
			continue
		}
		rule := constraints[name]
		if len(*value) > rule.max || !regexp.MustCompile(rule.pattern).MatchString(*value) {
			log.Printf("invalid config server.seo.verification.%s; ignoring value", name)
			*value = ""
		}
	}
	namePattern := regexp.MustCompile(`^[A-Za-z0-9_:-]+$`)
	valid := cfg.Custom[:0]
	for _, tag := range cfg.Custom {
		if (tag.Name == "") == (tag.Property == "") || (tag.Name != "" && !namePattern.MatchString(tag.Name)) || (tag.Property != "" && !namePattern.MatchString(tag.Property)) || strings.TrimSpace(tag.Content) == "" || len(tag.Content) > 256 {
			log.Printf("invalid config server.seo.verification.custom; ignoring entry")
			continue
		}
		valid = append(valid, tag)
	}
	cfg.Custom = valid
}

func validBrandingBody(value any) bool {
	validText := func(text string) bool { return len(text) <= 256*1024 }
	switch body := value.(type) {
	case string:
		return validText(body)
	case map[string]string:
		for language, text := range body {
			if strings.TrimSpace(language) == "" || !validText(text) {
				return false
			}
		}
		return true
	case map[string]any:
		for language, raw := range body {
			text, ok := raw.(string)
			if strings.TrimSpace(language) == "" || !ok || !validText(text) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func configDocument(cfg *ServerConfig) (map[string]any, error) {
	data, err := marshalConfigYAML(cfg)
	if err != nil {
		return nil, err
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	return document, nil
}

func decodeConfigMap(document map[string]any, cfg *ServerConfig) error {
	data, err := marshalConfigYAML(document)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, cfg)
}

func validConfigDocument(document map[string]any) bool {
	return decodeConfigMap(document, defaultConfig()) == nil
}

// NormalizeDatabaseDriver maps supported configuration aliases to driver names.
func NormalizeDatabaseDriver(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	case "postgres", "pgsql", "postgresql", "pgx":
		return "pgx"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "sqlserver"
	default:
		return strings.ToLower(strings.TrimSpace(driver))
	}
}

func seedDatabaseEnvironment(document map[string]any, sourceSets ...map[string]string) {
	var sources map[string]string
	if len(sourceSets) > 0 {
		sources = sourceSets[0]
	}
	fromFile := func(key string) bool { return sources[key] != "" }
	environmentValues := func(names ...string) []string {
		var found []string
		for _, name := range names {
			if value, ok := os.LookupEnv(name); ok && strings.TrimSpace(value) != "" {
				found = append(found, name)
			}
		}
		return found
	}
	databaseValues := ensureConfigMapPath(document, "server", "database")
	databaseURL, _ := databaseValues["url"].(string)
	databaseEnvironment := environmentValues("DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN", "DATABASE_DRIVER")
	if strings.TrimSpace(databaseURL) != "" {
		if value, ok := os.LookupEnv("DATABASE_URL"); ok && strings.TrimSpace(value) != "" && strings.TrimSpace(value) != strings.TrimSpace(databaseURL) {
			log.Printf("WARN: DATABASE_URL differs from the saved database connection and is ignored")
		}
		if len(databaseEnvironment) > 0 {
			log.Printf("WARN: %s ignored because a database URL is already configured", strings.Join(databaseEnvironment, ", "))
		}
	} else if endpoint, ok := os.LookupEnv("DATABASE_URL"); ok && strings.TrimSpace(endpoint) != "" {
		databaseValues["url"] = strings.TrimSpace(endpoint)
		if selected := databaseURLDriver(endpoint); selected != "" {
			databaseValues["driver"] = selected
		}
		if len(databaseEnvironment) > 0 {
			log.Printf("WARN: %s ignored because DATABASE_URL is set", strings.Join(databaseEnvironment, ", "))
		}
	} else {
		databaseType, hasDatabaseType := os.LookupEnv("DB_TYPE")
		legacyType, hasLegacyType := os.LookupEnv("DATABASE_DRIVER")
		if hasDatabaseType && hasLegacyType && NormalizeDatabaseDriver(databaseType) != NormalizeDatabaseDriver(legacyType) {
			log.Printf("WARN: DB_TYPE takes precedence over DATABASE_DRIVER because both are set")
		}
		selectedType := ""
		if hasDatabaseType && strings.TrimSpace(databaseType) != "" {
			selectedType = NormalizeDatabaseDriver(databaseType)
		} else if hasLegacyType && strings.TrimSpace(legacyType) != "" {
			selectedType = NormalizeDatabaseDriver(legacyType)
		}
		if selectedType != "" && !fromFile("server.database.driver") {
			databaseValues["driver"] = selectedType
		}
		if host, ok := os.LookupEnv("DB_HOST"); ok && strings.TrimSpace(host) != "" && !fromFile("server.database.url") {
			host = strings.TrimSpace(host)
			if selectedType == "" {
				if databaseURLDriver(host) == "libsql" {
					selectedType = "libsql"
				} else if strings.HasPrefix(strings.ToLower(host), "file:") || filepath.IsAbs(host) || isWindowsAbsolutePath(host) {
					selectedType = "sqlite"
				} else {
					selectedType = "invalid"
					log.Printf("ERROR: DB_TYPE is required for DB_HOST unless DB_HOST is a file path")
				}
			}
			switch selectedType {
			case "sqlite":
				if strings.HasPrefix(strings.ToLower(host), "file:") || filepath.IsAbs(host) || isWindowsAbsolutePath(host) {
					databaseValues["url"] = host
				} else {
					databaseValues["url"] = "unsupported://database-host-requires-file-path"
					log.Printf("ERROR: DB_HOST must be an absolute SQLite file path for DB_TYPE=sqlite")
				}
			case "libsql":
				if databaseURLDriver(host) == "libsql" {
					databaseValues["url"] = host
				} else {
					databaseValues["url"] = "libsql://" + strings.TrimLeft(host, "/")
				}
			case "pgx", "mysql", "sqlserver":
				databaseURL, err := separateDatabaseURL(selectedType, host, os.Getenv("DB_PORT"), os.Getenv("DB_NAME"), os.Getenv("DB_USER"), os.Getenv("DB_PASSWORD"))
				if err != nil {
					log.Printf("ERROR: separate database settings are invalid for DB_TYPE=%s", selectedType)
					databaseValues["url"] = "unsupported://invalid-database-settings"
				} else {
					databaseValues["url"] = databaseURL
				}
			case "invalid":
				databaseValues["url"] = "unsupported://database-type-required"
			}
		}
		if selectedType == "libsql" && strings.TrimSpace(os.Getenv("DB_TOKEN")) != "" {
			databaseValues["token"] = os.Getenv("DB_TOKEN")
		}
		if ignored := environmentValues("DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD"); len(ignored) > 0 && selectedType != "pgx" && selectedType != "mysql" && selectedType != "sqlserver" {
			log.Printf("WARN: %s are ignored because the selected database driver does not use these settings", strings.Join(ignored, ", "))
		}
	}

	cacheValues := ensureConfigMapPath(document, "server", "cache")
	cacheURL, _ := cacheValues["url"].(string)
	cacheEnvironment := environmentValues("CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD")
	if strings.TrimSpace(cacheURL) != "" {
		if value, ok := os.LookupEnv("CACHE_URL"); ok && strings.TrimSpace(value) != "" && strings.TrimSpace(value) != strings.TrimSpace(cacheURL) {
			log.Printf("WARN: CACHE_URL differs from the saved cache connection and is ignored")
		}
		if len(cacheEnvironment) > 0 {
			log.Printf("WARN: %s ignored because a cache URL is already configured", strings.Join(cacheEnvironment, ", "))
		}
	} else if endpoint, ok := os.LookupEnv("CACHE_URL"); ok && strings.TrimSpace(endpoint) != "" {
		endpoint = strings.TrimSpace(endpoint)
		cacheValues["url"] = endpoint
		if selected := cacheURLType(endpoint); selected != "" {
			cacheValues["type"] = selected
		}
		if len(cacheEnvironment) > 0 {
			log.Printf("WARN: %s ignored because CACHE_URL is set", strings.Join(cacheEnvironment, ", "))
		}
	} else {
		cacheType, typeSet := os.LookupEnv("CACHE_TYPE")
		cacheHost, hostSet := os.LookupEnv("CACHE_HOST")
		if typeSet && strings.TrimSpace(cacheType) != "" && sources["server.cache.type"] == "" {
			cacheValues["type"] = strings.ToLower(strings.TrimSpace(cacheType))
		} else if hostSet && strings.TrimSpace(cacheHost) != "" && !fromFile("server.cache.type") {
			cacheValues["type"] = "valkey"
		}
		if hostSet && strings.TrimSpace(cacheHost) != "" && !fromFile("server.cache.host") && !fromFile("server.cache.url") {
			cacheHost = strings.TrimSpace(cacheHost)
			if strings.HasPrefix(strings.ToLower(cacheHost), "unix://") {
				cacheValues["host"] = cacheHost
			} else {
				cacheValues["host"] = cacheHost
			}
		}
		unixSocketHost := strings.HasPrefix(strings.ToLower(strings.TrimSpace(cacheHost)), "unix://")
		for _, item := range []struct{ env, key string }{{"CACHE_PORT", "port"}, {"CACHE_DB", "db"}} {
			if unixSocketHost && item.key == "port" {
				continue
			}
			if value, ok := os.LookupEnv(item.env); ok && strings.TrimSpace(value) != "" && !fromFile("server.cache."+item.key) {
				parsed, err := strconv.Atoi(strings.TrimSpace(value))
				if err != nil || parsed < 0 || (item.key == "port" && (parsed < 1 || parsed > 65535)) {
					log.Printf("WARN: invalid %s; using the configured cache default", item.env)
					continue
				}
				cacheValues[item.key] = parsed
			}
		}
		if value, ok := os.LookupEnv("CACHE_USER"); ok && !fromFile("server.cache.username") {
			cacheValues["username"] = value
		}
	}
}

func separateDatabaseURL(driver, host, port, name, username, password string) (string, error) {
	scheme := map[string]string{"pgx": "postgres", "mysql": "mysql", "sqlserver": "sqlserver"}[driver]
	if scheme == "" || strings.TrimSpace(host) == "" || strings.TrimSpace(name) == "" || strings.TrimSpace(username) == "" {
		return "", errors.New("remote database host, name, and username are required")
	}
	endpoint := strings.TrimSpace(host)
	unixSocket := strings.HasPrefix(endpoint, "unix://")
	if unixSocket && driver != "pgx" && driver != "mysql" {
		return "", errors.New("database Unix sockets are supported only by PostgreSQL and MySQL")
	}
	if unixSocket {
		parsedSocket, err := url.Parse(endpoint)
		if err != nil || !strings.HasPrefix(parsedSocket.Path, "/") || parsedSocket.RawQuery != "" || parsedSocket.Fragment != "" {
			return "", errors.New("database Unix socket must be an absolute path")
		}
		endpoint = parsedSocket.Path
	}
	if unixSocket && strings.TrimSpace(port) != "" {
		return "", errors.New("DB_PORT cannot be used with a Unix database socket")
	}
	if unixSocket {
		endpoint = ""
	}
	if strings.Contains(endpoint, "://") {
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Host == "" {
			return "", errors.New("remote database host is invalid")
		}
		endpoint = parsed.Hostname()
	}
	if strings.TrimSpace(port) != "" {
		endpoint = net.JoinHostPort(endpoint, strings.TrimSpace(port))
	}
	parsed := &url.URL{Scheme: scheme, Host: endpoint, Path: "/" + strings.TrimSpace(name), User: url.UserPassword(strings.TrimSpace(username), password)}
	query := url.Values{}
	switch driver {
	case "pgx":
		query.Set("connect_timeout", "20")
		if unixSocket {
			query.Set("host", strings.TrimSpace(host)[len("unix://"):])
		}
	case "mysql":
		query.Set("ssl", "optional")
		if unixSocket {
			query.Set("socket", strings.TrimSpace(host)[len("unix://"):])
		}
	}
	if driver == "sqlserver" {
		query.Set("database", strings.TrimSpace(name))
		query.Set("encrypt", "true")
		parsed.Path = ""
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func isWindowsAbsolutePath(value string) bool {
	return len(value) >= 3 && ((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z')) && value[1] == ':' && (value[2] == '/' || value[2] == '\\')
}

func seedBrandingEnvironment(document, defaults map[string]any) {
	title, hasTitle := os.LookupEnv("APPLICATION_NAME")
	tagline, hasTagline := os.LookupEnv("APPLICATION_TAGLINE")
	if !hasTitle && !hasTagline {
		return
	}
	branding := ensureConfigMapPath(document, "server", "branding")
	defaultBranding, _ := configMapValue(defaults, "server", "branding").(map[string]any)
	if hasTitle && strings.TrimSpace(title) != "" {
		current, exists := branding["title"].(string)
		defaultTitle, _ := defaultBranding["title"].(string)
		if !exists || strings.TrimSpace(current) == "" || current == defaultTitle {
			branding["title"] = strings.TrimSpace(title)
		}
	}
	if hasTagline && strings.TrimSpace(tagline) != "" {
		current, exists := branding["tagline"].(string)
		defaultTagline, _ := defaultBranding["tagline"].(string)
		if !exists || strings.TrimSpace(current) == "" || current == defaultTagline {
			branding["tagline"] = strings.TrimSpace(tagline)
		}
	}
}

func seedSMTPEnvironment(document map[string]any) {
	smtp := ensureConfigMapPath(document, "server", "notifications", "email", "smtp")
	for _, item := range []struct{ env, key string }{{"SMTP_HOST", "host"}, {"SMTP_USERNAME", "username"}, {"SMTP_TLS", "tls"}} {
		if value, ok := os.LookupEnv(item.env); ok && value != "" {
			smtp[item.key] = value
		}
	}
	if value, ok := os.LookupEnv("SMTP_PORT"); ok && value != "" {
		if port, err := strconv.Atoi(value); err == nil && port >= 1 && port <= 65535 {
			smtp["port"] = port
		} else {
			log.Printf("WARN: invalid SMTP_PORT; using configured default")
		}
	}
	from := ensureConfigMapPath(document, "server", "notifications", "email", "from")
	for _, item := range []struct{ env, key string }{{"SMTP_FROM_NAME", "name"}, {"SMTP_FROM_EMAIL", "email"}} {
		if value, ok := os.LookupEnv(item.env); ok && value != "" {
			from[item.key] = value
		}
	}
}

func seedI2PEnvironment(document map[string]any) {
	if value, ok := os.LookupEnv("I2P_ENABLED"); ok {
		current, _ := configMapValue(document, "server", "i2p", "enabled").(bool)
		enabled := ParseBoolOrDefault("I2P_ENABLED", value, current)
		ensureConfigMapPath(document, "server", "i2p")["enabled"] = enabled
	}
}

func cacheURLType(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	switch strings.ToLower(parsed.Scheme) {
	case "valkey":
		return "valkey"
	case "redis", "rediss":
		return "redis"
	case "unix":
		return "valkey"
	default:
		return ""
	}
}

func migrateLegacyLogSettings(document map[string]any) {
	serverValues, ok := document["server"].(map[string]any)
	if !ok {
		return
	}
	legacy, ok := serverValues["logging"].(map[string]any)
	if !ok {
		return
	}
	logs := ensureConfigMapPath(document, "server", "logs")
	if value, exists := legacy["level"]; exists {
		if _, canonicalSet := logs["level"]; !canonicalSet {
			logs["level"] = value
		}
		delete(legacy, "level")
	}
	if value, exists := legacy["access_format"]; exists {
		access := ensureConfigMapPath(document, "server", "logs", "access")
		if _, canonicalSet := access["format"]; !canonicalSet {
			access["format"] = value
		}
		delete(legacy, "access_format")
	}
	for key, value := range legacy {
		if current, exists := logs[key]; exists {
			if oldMap, oldOK := value.(map[string]any); oldOK {
				if currentMap, currentOK := current.(map[string]any); currentOK {
					mergeAreaMigrationValues(oldMap, currentMap)
					logs[key] = oldMap
				}
			}
		} else {
			logs[key] = cloneConfigValue(value)
		}
		delete(legacy, key)
	}
	if len(legacy) == 0 {
		removeConfigMapPath(document, "server", "logging")
	}
}

func migrateLegacyDatabaseSettings(document map[string]any) {
	legacy, ok := document["database"].(map[string]any)
	if !ok {
		return
	}
	canonical := ensureConfigMapPath(document, "server", "database")
	for key, value := range legacy {
		if key == "primary" {
			primary, _ := value.(map[string]any)
			for primaryKey, primaryValue := range primary {
				if _, exists := canonical[primaryKey]; !exists {
					canonical[primaryKey] = cloneConfigValue(primaryValue)
				}
			}
			continue
		}
		if key == "type" {
			key = "driver"
		}
		if _, exists := canonical[key]; !exists {
			canonical[key] = cloneConfigValue(value)
		}
	}
	delete(document, "database")
}

func migrateLegacySettings(document map[string]any) {
	migrateLegacyLogSettings(document)
	migrateLegacyDatabaseSettings(document)
	migrateLegacyWebSettings(document)
	migrateLegacySecuritySettings(document)
	migrateLegacyCSRFSettings(document)
	migrateLegacyBrandingSettings(document)
	migrateLegacySchedulerSettings(document)
	migrateSchedulerTaskSettings(document)
	migrateLegacyAdminSettings(document)
	migrateLegacyHTTPSPort(document)
	migrateLegacySSLSettings(document)
	removeLegacySettings(document)
}

func migrateLegacySSLSettings(document map[string]any) {
	if configMapValue(document, "server", "ssl", "dns01", "credentials_encrypted") == nil && configMapValue(document, "server", "ssl", "letsencrypt", "credentials_encrypted") == nil {
		migrateLegacyDNSProviderPaths(document)
	}
	letsencrypt, _ := configMapValue(document, "server", "ssl", "letsencrypt").(map[string]any)
	for _, key := range []string{"validated_at", "domain", "domains"} {
		delete(letsencrypt, key)
	}
}

func migrateLegacyDNSProviderPaths(document map[string]any) {
	dns01, _ := configMapValue(document, "server", "ssl", "dns01").(map[string]any)
	letsencrypt, _ := configMapValue(document, "server", "ssl", "letsencrypt").(map[string]any)
	dns01Provider, hasDNS01Provider := dns01["provider"]
	letsencryptProvider, hasLetsEncryptProvider := letsencrypt["provider"]
	_, hasCanonicalProvider := letsencrypt["dns_provider"]
	conflictingLegacyProviders := hasDNS01Provider && hasLetsEncryptProvider && fmt.Sprint(dns01Provider) != fmt.Sprint(letsencryptProvider) && !hasCanonicalProvider
	if !conflictingLegacyProviders {
		moveLegacyValue(document, dns01, "provider", "server", "ssl", "letsencrypt", "dns_provider")
		letsencrypt, _ = configMapValue(document, "server", "ssl", "letsencrypt").(map[string]any)
		moveLegacyValue(document, letsencrypt, "provider", "server", "ssl", "letsencrypt", "dns_provider")
	} else {
		log.Printf("ERROR: conflicting legacy DNS provider settings; preserve both until the migration can be resolved")
	}
	if len(dns01) == 0 {
		removeConfigMapPath(document, "server", "ssl", "dns01")
	}
}

func removeLegacySettings(document map[string]any) {
	for _, legacyPath := range [][]string{
		{"web", "llms", "enabled"},
		{"server", "privacy", "content"},
		{"server", "mcp"},
		{"server", "rate_limit", "enabled"},
		{"server", "rate_limit", "requests"},
		{"server", "rate_limit", "window"},
		{"server", "scheduler", "enabled"},
		{"server", "maintenance_mode"},
		{"server", "i18n", "auto_detect"},
		{"server", "i18n", "rtl_languages"},
		{"server", "i18n", "show_selector"},
		{"server", "i18n", "translations_dir"},
		{"server", "geoip", "enabled"},
		{"server", "geoip", "dir"},
		{"server", "geoip", "databases"},
		{"server", "geoip", "country_mode"},
		{"server", "database", "sqlite"},
		{"server", "database", "cache", "enabled"},
		{"server", "database", "cache", "offline_mode"},
		{"server", "metrics", "endpoint"},
		{"server", "notifications", "email_enabled"},
		{"server", "notifications", "webhook_enabled"},
		{"server", "secret_key"},
		{"web", "permissions_policy"},
		{"web", "honor_dnt"},
		{"web", "robots", "ai_bots"},
	} {
		removeConfigMapPath(document, legacyPath...)
	}
}

func migrateLegacyWebSettings(document map[string]any) {
	legacy, _ := configMapValue(document, "server", "web").(map[string]any)
	if legacy == nil {
		return
	}
	canonicalWeb, canonicalExists := document["web"]
	if canonicalExists {
		if _, ok := canonicalWeb.(map[string]any); !ok {
			return
		}
	}
	if cookieConsent, ok := legacy["cookie_consent"].(map[string]any); ok {
		moveLegacyValue(document, cookieConsent, "message", "server", "privacy", "consent", "message")
		moveLegacyValue(document, cookieConsent, "policy_url", "server", "privacy", "consent", "policy", "url")
		delete(legacy, "cookie_consent")
	}
	removeConfigMapPath(document, "server", "web")
	if canonicalExists {
		mergeAreaMigrationValues(legacy, canonicalWeb.(map[string]any))
	}
	document["web"] = legacy
}

func migrateLegacySecuritySettings(document map[string]any) {
	securityHeaders, _ := configMapValue(document, "server", "security_headers").(map[string]any)
	moveLegacyValue(document, securityHeaders, "hsts", "web", "hsts", "enabled")
	moveLegacyValue(document, securityHeaders, "hsts_max_age", "web", "hsts", "max_age_seconds")
	removeConfigMapPath(document, "server", "security_headers")
	moveLegacyMapPath(document, []string{"server", "security", "hsts"}, []string{"web", "hsts"})
	moveLegacyMapPath(document, []string{"server", "security", "nel"}, []string{"web", "headers", "nel"})
	moveLegacyMapPath(document, []string{"server", "security", "headers", "clear_site_data"}, []string{"web", "headers", "clear_site_data"})
	removeConfigMapPath(document, "server", "security", "headers")
}

func migrateLegacySchedulerSettings(document map[string]any) {
	legacy, _ := configMapValue(document, "server", "schedule").(map[string]any)
	if legacy == nil {
		return
	}
	tasks, _ := configMapValue(document, "server", "scheduler", "tasks").(map[string]any)
	knownTasks := defaultConfig().Server.Scheduler.Tasks
	invalidEntries := false
	for key, value := range legacy {
		schedule, ok := value.(string)
		if _, known := knownTasks[key]; !known || !ok || scheduleexpr.Validate(schedule) != nil {
			invalidEntries = true
			continue
		}
		if tasks == nil {
			tasks = ensureConfigMapPath(document, "server", "scheduler", "tasks")
		}
		if existing, exists := tasks[key].(map[string]any); exists {
			if current, set := existing["schedule"]; !set || current == nil || current == "" {
				existing["schedule"] = schedule
			}
		} else if _, exists := tasks[key]; !exists {
			tasks[key] = map[string]any{"schedule": schedule}
		}
		delete(legacy, key)
	}
	if len(legacy) == 0 {
		removeConfigMapPath(document, "server", "schedule")
	} else if invalidEntries {
		log.Printf("WARN: unknown or malformed legacy server.schedule entries were preserved")
	}
}

func migrateSchedulerTaskSettings(document map[string]any) {
	tasks, _ := configMapValue(document, "server", "scheduler", "tasks").(map[string]any)
	if tasks == nil {
		return
	}

	defaults := defaultConfig().Server.Scheduler.Tasks
	allowedKeys := map[string]struct{}{
		"enabled": {}, "schedule": {}, "retry_on_fail": {}, "retry_delay": {}, "timeout": {},
	}
	for taskID, rawTask := range tasks {
		task, ok := rawTask.(map[string]any)
		if !ok {
			continue
		}
		for key := range task {
			if _, allowed := allowedKeys[key]; !allowed {
				delete(task, key)
			}
		}

		defaultTask, isBuiltin := defaults[taskID]
		if !isBuiltin {
			continue
		}
		defaultValues := map[string]any{
			"enabled": defaultTask.Enabled, "schedule": defaultTask.Schedule,
			"retry_on_fail": defaultTask.RetryOnFail, "retry_delay": defaultTask.RetryDelay,
			"timeout": "1h",
		}
		matchesDefaults := true
		for key, value := range task {
			if !reflect.DeepEqual(value, defaultValues[key]) {
				matchesDefaults = false
				break
			}
		}
		if matchesDefaults {
			delete(tasks, taskID)
		}
	}
	if len(tasks) == 0 {
		removeConfigMapPath(document, "server", "scheduler", "tasks")
	}
}

func migrateLegacyAdminSettings(document map[string]any) {
	admin, _ := configMapValue(document, "server", "admin").(map[string]any)
	if admin == nil {
		return
	}
	moveLegacyValue(document, admin, "email", "server", "contact", "admin", "email")
	for _, key := range []string{"path", "password", "token", "username", "two_factor"} {
		delete(admin, key)
	}
	if len(admin) == 0 {
		removeConfigMapPath(document, "server", "admin")
	}
}

func migrateLegacyHTTPSPort(document map[string]any) {
	server, _ := document["server"].(map[string]any)
	if server == nil {
		return
	}
	httpsPort, exists := server["https_port"]
	if !exists {
		return
	}
	portText := strings.TrimSpace(fmt.Sprint(server["port"]))
	httpsText := strings.TrimSpace(fmt.Sprint(httpsPort))
	if !strings.Contains(portText, ",") {
		port, portErr := strconv.Atoi(portText)
		securePort, secureErr := strconv.Atoi(httpsText)
		if portErr == nil && secureErr == nil && port > 0 && securePort > 0 {
			server["port"] = fmt.Sprintf("%s,%d", portText, securePort)
		}
	}
	delete(server, "https_port")
}

func moveLegacyValue(document map[string]any, source map[string]any, sourceKey string, destination ...string) {
	if source == nil {
		return
	}
	value, exists := source[sourceKey]
	if !exists {
		return
	}
	parent := ensureConfigMapPath(document, destination[:len(destination)-1]...)
	key := destination[len(destination)-1]
	if _, exists := parent[key]; !exists {
		parent[key] = cloneConfigValue(value)
	}
	delete(source, sourceKey)
}

func moveLegacyMapPath(document map[string]any, legacyPath, destinationPath []string) {
	legacy, _ := configMapValue(document, legacyPath...).(map[string]any)
	if legacy == nil {
		return
	}
	canonical, exists := configMapValue(document, destinationPath...).(map[string]any)
	if !exists || canonical == nil {
		canonical = make(map[string]any)
	}
	mergeAreaMigrationValues(legacy, canonical)
	parent := ensureConfigMapPath(document, destinationPath[:len(destinationPath)-1]...)
	parent[destinationPath[len(destinationPath)-1]] = legacy
	removeConfigMapPath(document, legacyPath...)
}

func migrateLegacyCSRFSettings(document map[string]any) {
	serverValues, _ := document["server"].(map[string]any)
	security, _ := serverValues["security"].(map[string]any)
	serverLegacy, _ := security["csrf"].(map[string]any)
	web, _ := document["web"].(map[string]any)
	webLegacy, _ := web["csrf"].(map[string]any)
	if len(serverLegacy) == 0 && len(webLegacy) == 0 {
		return
	}
	var canonical map[string]any
	if raw, exists := serverValues["csrf"]; exists {
		canonical, _ = raw.(map[string]any)
		if canonical == nil {
			if len(serverLegacy) > 0 {
				delete(security, "csrf")
			}
			if len(webLegacy) > 0 {
				delete(web, "csrf")
			}
			return
		}
	} else {
		canonical = ensureConfigMapPath(document, "server", "csrf")
	}
	for key, value := range serverLegacy {
		if _, exists := canonical[key]; !exists {
			canonical[key] = value
		}
	}
	for key, value := range webLegacy {
		if _, exists := canonical[key]; !exists {
			canonical[key] = value
		}
	}
	if len(serverLegacy) > 0 {
		delete(security, "csrf")
		if len(security) == 0 {
			delete(serverValues, "security")
		}
	}
	if len(webLegacy) > 0 {
		delete(web, "csrf")
		if len(web) == 0 {
			delete(document, "web")
		}
	}
}

func clearDefaultLegacyBrandingTargets(document map[string]any, sources map[string]string) {
	server, _ := document["server"].(map[string]any)
	branding, _ := server["branding"].(map[string]any)
	seo, _ := server["seo"].(map[string]any)
	for _, key := range []string{"title", "description"} {
		if _, exists := sources["server.branding."+key]; exists {
			continue
		}
		if _, serverAlias := server[key]; serverAlias {
			delete(branding, key)
		}
		if _, seoAlias := seo["default_"+key]; seoAlias {
			delete(branding, key)
		}
	}
}

func migrateLegacyBrandingSettings(document map[string]any) {
	if document == nil {
		return
	}
	serverValues := ensureConfigMapPath(document, "server")
	webValues := ensureConfigMapPath(document, "web")
	branding, hadBranding := serverValues["branding"].(map[string]any)
	seo, hadSEO := serverValues["seo"].(map[string]any)
	if branding == nil {
		branding = make(map[string]any)
	}
	if seo == nil {
		seo = make(map[string]any)
	}
	serverValues["branding"] = branding
	serverValues["seo"] = seo
	move := func(source, target map[string]any, key, destination string) {
		value, exists := source[key]
		if !exists {
			return
		}
		if current, found := target[destination]; !found || current == nil || current == "" {
			target[destination] = value
		}
		delete(source, key)
	}
	for _, key := range []string{"title", "description"} {
		move(serverValues, branding, key, key)
	}
	move(seo, branding, "default_title", "title")
	move(seo, branding, "default_description", "description")
	if twitter, ok := seo["twitter"].(map[string]any); ok {
		move(twitter, seo, "site", "twitter_handle")
		if len(twitter) == 0 {
			delete(seo, "twitter")
		}
	}
	if og, ok := seo["opengraph"].(map[string]any); ok {
		move(og, seo, "image", "og_image")
		delete(og, "description")
		if len(og) == 0 {
			delete(seo, "opengraph")
		}
	}
	delete(seo, "enabled")
	for _, key := range []string{"sitemap", "feed"} {
		if section, ok := seo[key].(map[string]any); ok {
			delete(section, "enabled")
		}
	}
	move(branding, branding, "logo_url", "logo")
	move(branding, branding, "favicon_url", "favicon")
	move(webValues, branding, "favicon_url", "favicon")
	ui, _ := webValues["ui"].(map[string]any)
	if ui == nil {
		ui = make(map[string]any)
	}
	for _, field := range [][2]string{{"favicon", "favicon"}, {"logo", "logo"}, {"title", "title"}, {"tagline", "tagline"}, {"description", "description"}, {"logo_url", "logo"}, {"favicon_url", "favicon"}} {
		move(ui, branding, field[0], field[1])
	}
	move(ui, ui, "primary_color", "accent")
	move(branding, ui, "primary_color", "accent")
	if len(ui) > 0 {
		webValues["ui"] = ui
	} else {
		delete(webValues, "ui")
	}
	if footer, ok := webValues["footer"].(map[string]any); ok {
		if value, exists := footer["custom_html"]; exists {
			content := ensureConfigMapPath(document, "server", "branding", "content")
			if _, canonical := content["footer"]; !canonical {
				content["footer"] = map[string]any{"format": "html", "body": value}
			}
			delete(footer, "custom_html")
		}
		if len(footer) == 0 {
			delete(webValues, "footer")
		}
	}
	if footerText, ok := branding["footer_text"].(string); ok {
		content := ensureConfigMapPath(document, "server", "branding", "content")
		if _, exists := content["footer"]; !exists {
			content["footer"] = map[string]any{"format": "html", "body": "<p>" + html.EscapeString(footerText) + "</p>"}
		}
		delete(branding, "footer_text")
	}
	if pages, ok := serverValues["pages"].(map[string]any); ok {
		content := ensureConfigMapPath(document, "server", "branding", "content")
		for _, name := range []string{"about", "privacy", "terms"} {
			page, _ := pages[name].(map[string]any)
			if value, exists := page["content"]; exists {
				if _, canonical := content[name]; !canonical {
					content[name] = map[string]any{"format": "md", "body": value}
				}
				delete(page, "content")
			}
			if len(page) == 0 {
				delete(pages, name)
			}
		}
		if len(pages) == 0 {
			delete(serverValues, "pages")
		}
	}
	delete(branding, "theme_color")
	delete(branding, "source_code_url")
	if len(branding) > 0 || hadBranding {
		serverValues["branding"] = branding
	} else {
		delete(serverValues, "branding")
	}
	if len(seo) > 0 || hadSEO {
		serverValues["seo"] = seo
	} else {
		delete(serverValues, "seo")
	}
	if len(serverValues) == 0 {
		delete(document, "server")
	}
	if len(webValues) == 0 {
		delete(document, "web")
	}
}

func ensureConfigMapPath(document map[string]any, path ...string) map[string]any {
	current := document
	for _, key := range path[:len(path)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			next = make(map[string]any)
			current[key] = next
		}
		current = next
	}
	last := path[len(path)-1]
	next, ok := current[last].(map[string]any)
	if !ok {
		next = make(map[string]any)
		current[last] = next
	}
	return next
}

func removeConfigMapPath(document map[string]any, path ...string) {
	current := document
	for _, key := range path[:len(path)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			return
		}
		current = next
	}
	delete(current, path[len(path)-1])
}

func databaseURLHasCredential(rawURL string) bool {
	rawURL = strings.TrimSpace(rawURL)
	if databaseCredentialOptionPattern.MatchString(rawURL) {
		return true
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if parsed.User != nil {
		return true
	}
	for key := range parsed.Query() {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
			return true
		}
	}
	return false
}

var databaseCredentialOptionPattern = regexp.MustCompile(`(?i)(?:^|[;?&\s])(?:password|pwd|token|auth_token|authToken|jwt)=`)

func extractLibSQLURLCredentials(rawURL string) (string, string, bool, bool, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", false, false, err
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return "", "", false, false, err
	}
	var token string
	hadToken := false
	queryKeys := make([]string, 0, len(query))
	for key := range query {
		queryKeys = append(queryKeys, key)
	}
	sort.Strings(queryKeys)
	for _, name := range []string{"authToken", "auth_token", "jwt"} {
		for _, key := range queryKeys {
			if !strings.EqualFold(key, name) {
				continue
			}
			hadToken = true
			if values := query[key]; token == "" && len(values) > 0 {
				token = values[0]
			}
			delete(query, key)
		}
	}
	hadTLS := false
	for key := range query {
		if strings.EqualFold(key, "tls") {
			delete(query, key)
			hadTLS = true
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), token, hadToken, hadTLS, nil
}

func hasEnvironmentReference(value string) bool { return strings.Contains(value, "${") }

func warnIgnoredDatabaseEnvironment(database DatabaseConfig) {
	if value, ok := os.LookupEnv("DATABASE_URL"); ok && strings.TrimSpace(value) != "" && value != database.URL {
		log.Printf("WARN: DATABASE_URL differs from the saved database connection and is ignored")
	}
	if value, ok := os.LookupEnv("DATABASE_DRIVER"); ok && strings.TrimSpace(value) != "" && NormalizeDatabaseDriver(value) != database.EffectiveDriver() {
		log.Printf("WARN: DATABASE_DRIVER differs from the saved database driver and is ignored")
	}
}

func warnIgnoredCacheEnvironment(cache CacheConfig) {
	if value, ok := os.LookupEnv("CACHE_URL"); ok && strings.TrimSpace(value) != "" && strings.TrimSpace(value) != cache.URL {
		log.Printf("WARN: CACHE_URL differs from the saved cache connection and is ignored")
	}
}

func databaseURLDriver(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	lowerURL := strings.ToLower(rawURL)
	if strings.Contains(lowerURL, "jdbc:") {
		return ""
	}
	if strings.HasPrefix(lowerURL, "server=") || strings.HasPrefix(lowerURL, "data source=") {
		return "sqlserver"
	}
	if strings.HasPrefix(lowerURL, "host=") && strings.Contains(lowerURL, "dbname=") {
		return "pgx"
	}
	if len(rawURL) >= 3 && ((rawURL[0] >= 'a' && rawURL[0] <= 'z') || (rawURL[0] >= 'A' && rawURL[0] <= 'Z')) && rawURL[1] == ':' && (rawURL[2] == '/' || rawURL[2] == '\\') {
		return "sqlite"
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	switch strings.ToLower(parsed.Scheme) {
	case "libsql", "https":
		return "libsql"
	case "postgres", "postgresql":
		return "pgx"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "sqlserver"
	case "file":
		return "sqlite"
	case "":
		return "sqlite"
	default:
		return ""
	}
}

// EffectiveDatabaseDriver returns the URL's driver when a URL is configured.
func (cfg DatabaseConfig) EffectiveDriver() string {
	if cfg.URL != "" {
		return databaseURLDriver(cfg.URL)
	}
	return NormalizeDatabaseDriver(cfg.Driver)
}

func validateDatabase(cfg *DatabaseConfig) {
	defaults := defaultConfig().Server.Database
	cfg.Driver = NormalizeDatabaseDriver(cfg.Driver)
	if cfg.Driver == "" {
		cfg.Driver = defaults.Driver
	}
	if cfg.URL != "" {
		if urlDriver := databaseURLDriver(cfg.URL); urlDriver != "" && urlDriver != cfg.Driver {
			log.Printf("WARN: server.database.url selects a different driver; URL scheme takes precedence")
			cfg.Driver = urlDriver
		}
	}
	if cfg.Driver != "sqlite" && cfg.Driver != "libsql" && cfg.Driver != "pgx" && cfg.Driver != "mysql" && cfg.Driver != "sqlserver" {
		log.Printf("invalid config server.database.driver; using sqlite")
		cfg.Driver = defaults.Driver
	}
	cache := &cfg.Cache
	if strings.TrimSpace(cache.Path) == "" {
		cache.Path = filepath.Join(paths.DataDir(), "db", "cache.db")
	}
	if !filepath.IsAbs(cache.Path) {
		cache.Path = filepath.Join(paths.DataDir(), cache.Path)
	}
	if cache.SyncInterval == "" {
		cache.SyncInterval = defaults.Cache.SyncInterval
	}
	if duration, err := time.ParseDuration(strings.TrimSpace(cache.SyncInterval)); err != nil || duration < time.Second {
		log.Printf("invalid config server.database.cache.sync_interval; using %s", defaults.Cache.SyncInterval)
		cache.SyncInterval = defaults.Cache.SyncInterval
	}
	cache.SyncIntervalTime, _ = time.ParseDuration(cache.SyncInterval)
	if cache.MaxAge == "" {
		cache.MaxAge = defaults.Cache.MaxAge
	}
	if duration, err := time.ParseDuration(strings.TrimSpace(cache.MaxAge)); err != nil || duration < time.Second {
		log.Printf("invalid config server.database.cache.max_age; using %s", defaults.Cache.MaxAge)
		cache.MaxAge = defaults.Cache.MaxAge
	}
	cache.MaxAgeDuration, _ = time.ParseDuration(cache.MaxAge)
}

func validateCache(cfg *CacheConfig) {
	defaults := defaultConfig().Server.Cache
	cfg.Type = strings.ToLower(strings.TrimSpace(cfg.Type))
	if cfg.Type == "" {
		cfg.Type = defaults.Type
	}
	switch cfg.Type {
	case "none", "memory", "valkey", "redis":
	default:
		log.Printf("invalid config server.cache.type; using %s", defaults.Type)
		cfg.Type = defaults.Type
	}
	cfg.URL = strings.TrimSpace(cfg.URL)
	if cfg.URL != "" {
		parsed, err := url.Parse(cfg.URL)
		validURL := err == nil && parsed.Hostname() != "" && (parsed.Scheme == "redis" || parsed.Scheme == "valkey" || parsed.Scheme == "rediss")
		if err == nil && parsed.Scheme == "unix" {
			query, queryErr := url.ParseQuery(parsed.RawQuery)
			database, databaseErr := strconv.Atoi(query.Get("db"))
			validURL = parsed.Host == "" && filepath.IsAbs(parsed.Path) && filepath.Clean(parsed.Path) == parsed.Path && parsed.Fragment == "" && queryErr == nil && len(query) <= 1 && (len(query) == 0 || (len(query) == 1 && len(query["db"]) == 1 && databaseErr == nil && database >= 0))
			if validURL {
				cfg.DB = database
			}
		}
		if !validURL {
			log.Printf("invalid config server.cache.url; using host and port settings")
			cfg.URL = ""
		} else if selected := cacheURLType(cfg.URL); selected != "" {
			cfg.Type = selected
			if parsed.Scheme == "unix" {
				cfg.TLS = false
			}
		}
	}
	cfg.Host = strings.TrimSpace(cfg.Host)
	if cfg.Host == "" {
		cfg.Host = defaults.Host
	}
	if cfg.URL == "" && strings.HasPrefix(strings.ToLower(cfg.Host), "unix://") {
		parsed, err := url.Parse(cfg.Host)
		if err != nil || parsed.Scheme != "unix" || parsed.Host != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !filepath.IsAbs(parsed.Path) || filepath.Clean(parsed.Path) != parsed.Path {
			log.Printf("invalid config server.cache.host Unix socket; using %s", defaults.Host)
			cfg.Host = defaults.Host
		} else {
			cfg.TLS = false
		}
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		log.Printf("invalid config server.cache.port; using %d", defaults.Port)
		cfg.Port = defaults.Port
	}
	if cfg.DB < 0 {
		log.Printf("invalid config server.cache.db; using 0")
		cfg.DB = defaults.DB
	}
	if cfg.PoolSize < 1 || cfg.PoolSize > 1000 {
		log.Printf("invalid config server.cache.pool_size; using %d", defaults.PoolSize)
		cfg.PoolSize = defaults.PoolSize
	}
	if cfg.MinIdle < 0 || cfg.MinIdle > cfg.PoolSize {
		log.Printf("invalid config server.cache.min_idle; using %d", defaults.MinIdle)
		cfg.MinIdle = defaults.MinIdle
	}
	if timeout, err := time.ParseDuration(strings.TrimSpace(cfg.Timeout)); err != nil || timeout <= 0 {
		log.Printf("invalid config server.cache.timeout; using %s", defaults.Timeout)
		cfg.Timeout = defaults.Timeout
		cfg.TimeoutDuration, _ = time.ParseDuration(defaults.Timeout)
	} else {
		cfg.Timeout = strings.TrimSpace(cfg.Timeout)
		cfg.TimeoutDuration = timeout
	}
	if ttl, err := time.ParseDuration(strings.TrimSpace(cfg.TTL)); err != nil || ttl <= 0 {
		log.Printf("invalid config server.cache.ttl; using %s", defaults.TTL)
		cfg.TTL = defaults.TTL
		cfg.TTLDuration, _ = time.ParseDuration(defaults.TTL)
	} else {
		cfg.TTL = strings.TrimSpace(cfg.TTL)
		cfg.TTLDuration = ttl
	}
	cfg.Prefix = strings.TrimSpace(cfg.Prefix)
	if cfg.Prefix == "" {
		cfg.Prefix = defaults.Prefix
	}
	for name, value := range map[string]*string{"tls_ca": &cfg.TLSCA, "tls_cert": &cfg.TLSCert, "tls_key": &cfg.TLSKey} {
		filename := strings.TrimSpace(*value)
		if filename != "" && (filepath.Base(filename) != filename || filename == "." || filename == "..") {
			log.Printf("invalid config server.cache.%s; must be a file name inside config_dir/ssl", name)
			filename = ""
		}
		*value = filename
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		log.Printf("invalid config server.cache.tls_cert/tls_key; both are required for a client certificate")
		cfg.TLSCert, cfg.TLSKey = "", ""
	}
}

var databaseEnvironmentReference = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(:-([^}]*))?\}`)

func resolveDatabaseReferences(value string) string {
	return databaseEnvironmentReference.ReplaceAllStringFunc(value, func(reference string) string {
		parts := databaseEnvironmentReference.FindStringSubmatch(reference)
		if len(parts) < 4 {
			return ""
		}
		if environment, ok := os.LookupEnv(parts[1]); ok && (environment != "" || parts[2] == "") {
			return environment
		}
		return parts[3]
	})
}

func invalidConfigPaths(document map[string]any) []string {
	invalid := make([]string, 0)
	for key, value := range document {
		collectInvalidConfigPaths([]string{key}, value, &invalid)
	}
	return invalid
}

func collectInvalidConfigPaths(path []string, value any, invalid *[]string) {
	document := configPathDocument(path, value)
	if validConfigDocument(document) {
		return
	}
	children, isMap := value.(map[string]any)
	if !isMap || len(children) == 0 {
		*invalid = append(*invalid, strings.Join(path, "."))
		return
	}
	for key, child := range children {
		childPath := append(append([]string(nil), path...), key)
		collectInvalidConfigPaths(childPath, child, invalid)
	}
}

func configPathDocument(path []string, value any) map[string]any {
	document := make(map[string]any)
	current := document
	for _, key := range path[:len(path)-1] {
		next := make(map[string]any)
		current[key] = next
		current = next
	}
	current[path[len(path)-1]] = value
	return document
}

func parseConfigDocument(data []byte) (map[string]any, []string, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, nil, err
	}
	if len(root.Content) == 0 {
		return make(map[string]any), nil, nil
	}
	if len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("configuration must be a YAML mapping")
	}
	invalidKeys := make([]string, 0)
	removeDuplicateConfigKeys(root.Content[0], "", &invalidKeys)
	var document map[string]any
	if err := root.Content[0].Decode(&document); err != nil {
		return nil, nil, err
	}
	return document, invalidKeys, nil
}

func removeDuplicateConfigKeys(node *yaml.Node, prefix string, invalidKeys *[]string) {
	if node.Kind != yaml.MappingNode {
		for _, child := range node.Content {
			removeDuplicateConfigKeys(child, prefix, invalidKeys)
		}
		return
	}
	counts := make(map[string]int)
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index]
		if key.Kind == yaml.ScalarNode {
			counts[key.Value]++
		}
	}
	content := make([]*yaml.Node, 0, len(node.Content))
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Kind != yaml.ScalarNode || counts[key.Value] > 1 {
			if key.Kind == yaml.ScalarNode && counts[key.Value] > 1 {
				path := key.Value
				if prefix != "" {
					path = prefix + "." + path
				}
				*invalidKeys = append(*invalidKeys, path)
			}
			continue
		}
		path := key.Value
		if prefix != "" {
			path = prefix + "." + path
		}
		removeDuplicateConfigKeys(value, path, invalidKeys)
		content = append(content, key, value)
	}
	node.Content = content
}

func mergeConfigMap(target, source, defaults map[string]any) {
	for key, value := range source {
		if value == nil {
			if defaultValue, exists := defaults[key]; exists {
				target[key] = cloneConfigValue(defaultValue)
			} else {
				delete(target, key)
			}
			continue
		}
		sourceMap, isMap := value.(map[string]any)
		if !isMap {
			target[key] = cloneConfigValue(value)
			continue
		}
		targetMap, ok := target[key].(map[string]any)
		if !ok {
			targetMap = make(map[string]any)
			target[key] = targetMap
		}
		defaultMap, _ := defaults[key].(map[string]any)
		mergeConfigMap(targetMap, sourceMap, defaultMap)
	}
}

func resetInvalidConfigKeys(target, defaults map[string]any, invalidKeys []string, source string) {
	seen := make(map[string]struct{}, len(invalidKeys))
	for _, path := range invalidKeys {
		if _, exists := seen[path]; exists {
			continue
		}
		seen[path] = struct{}{}
		parts := strings.Split(path, ".")
		resetConfigPath(target, defaults, parts)
		line := configSourceLine(source, parts)
		if line > 0 {
			log.Printf("invalid configuration key %s in %s:%d; using its default", path, source, line)
		} else {
			log.Printf("invalid configuration key %s in %s; using its default", path, source)
		}
	}
}

func configSourceLine(source string, path []string) int {
	if len(path) == 0 {
		return 0
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return 0
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil || len(root.Content) == 0 {
		return 0
	}
	node := root.Content[0]
	for _, part := range path {
		if node.Kind != yaml.MappingNode {
			return 0
		}
		var next *yaml.Node
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind == yaml.ScalarNode && key.Value == part {
				next = value
				break
			}
		}
		if next == nil {
			return 0
		}
		node = next
	}
	return node.Line
}

func resetConfigPath(target, defaults map[string]any, parts []string) {
	if len(parts) == 0 {
		return
	}
	key := parts[0]
	if len(parts) == 1 {
		if value, ok := defaults[key]; ok {
			target[key] = cloneConfigValue(value)
		} else {
			delete(target, key)
		}
		return
	}
	targetChild, _ := target[key].(map[string]any)
	defaultChild, _ := defaults[key].(map[string]any)
	if targetChild != nil {
		resetConfigPath(targetChild, defaultChild, parts[1:])
	}
}

func cloneConfigMap(source map[string]any) map[string]any {
	result := make(map[string]any, len(source))
	for key, value := range source {
		result[key] = cloneConfigValue(value)
	}
	return result
}

func cloneConfigValue(value any) any {
	switch value := value.(type) {
	case map[string]any:
		return cloneConfigMap(value)
	case []any:
		result := make([]any, len(value))
		for index, item := range value {
			result[index] = cloneConfigValue(item)
		}
		return result
	default:
		return value
	}
}

func cacheConfigDocument(path string, document map[string]any) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return
	}
	parsedConfigDocuments.Lock()
	parsedConfigDocuments.documents[absolute] = cloneConfigMap(document)
	parsedConfigDocuments.Unlock()
}

func cachedConfigDocument(path string) (map[string]any, bool) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, false
	}
	parsedConfigDocuments.RLock()
	document, ok := parsedConfigDocuments.documents[absolute]
	if ok {
		document = cloneConfigMap(document)
	}
	parsedConfigDocuments.RUnlock()
	return document, ok
}

func validConfigDocumentCopy(document map[string]any, invalidPaths, invalidKeys []string) map[string]any {
	copy := cloneConfigMap(document)
	for _, invalid := range append(append([]string(nil), invalidPaths...), invalidKeys...) {
		removeConfigMapPath(copy, strings.Split(invalid, ".")...)
	}
	return copy
}

func cloneSecretsConfig(source SecretsConfig) SecretsConfig {
	result := source
	if source.Raw != nil {
		result.Raw = cloneConfigValue(source.Raw).(map[string]interface{})
	}
	result.EncryptionKey = append([]byte(nil), source.EncryptionKey...)
	result.DNSCredentials = cloneStringMap(source.DNSCredentials)
	result.LegacyAppSecrets = cloneStringMap(source.LegacyAppSecrets)
	result.GeneratedKeys = append([]string(nil), source.GeneratedKeys...)
	return result
}

func resolveConfigDropInDirectory(configDir string) (string, error) {
	serverDir := filepath.Join(configDir, "server.d")
	legacyDir := filepath.Join(configDir, "yaml.d")
	_, serverErr := os.Lstat(serverDir)
	legacyInfo, legacyErr := os.Lstat(legacyDir)
	if serverErr == nil {
		if legacyErr == nil {
			log.Printf("WARN: both server.d and yaml.d exist; using server.d")
		}
		return serverDir, nil
	}
	if !os.IsNotExist(serverErr) {
		return "", fmt.Errorf("inspect configuration drop-in directory %s: %w", serverDir, serverErr)
	}
	if os.IsNotExist(legacyErr) {
		return serverDir, nil
	}
	if legacyErr != nil {
		return "", fmt.Errorf("inspect legacy configuration drop-in directory %s: %w", legacyDir, legacyErr)
	}
	if !legacyInfo.IsDir() || legacyInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("legacy configuration drop-in path %s must be a real directory", legacyDir)
	}
	if err := os.Rename(legacyDir, serverDir); err == nil {
		return serverDir, nil
	} else {
		log.Printf("WARN: cannot rename yaml.d to server.d; reading legacy directory in place: %v", err)
		return legacyDir, nil
	}
}

func configDropInDirectory(configDir string) string {
	directory, err := resolveConfigDropInDirectory(configDir)
	if err != nil {
		log.Printf("WARN: cannot resolve configuration drop-in directory: %v", err)
		return filepath.Join(configDir, "server.d")
	}
	return directory
}

func loadConfigAreaFiles(merged, defaults map[string]any, strict, retainInvalid bool, sources, winners map[string]string, areaDir string) (map[string]any, error) {
	directoryInfo, err := os.Lstat(areaDir)
	if os.IsNotExist(err) {
		return merged, nil
	}
	if err != nil {
		log.Printf("inspect configuration area directory %s: %v", areaDir, err)
		if strict {
			return merged, err
		}
		return merged, nil
	}
	if !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		log.Printf("ignore configuration area directory %s: expected a real directory", areaDir)
		if strict {
			return merged, fmt.Errorf("configuration area path %s must be a real directory", areaDir)
		}
		return merged, nil
	}
	if err := secureConfigPath(areaDir, 0700); err != nil {
		log.Printf("ignore configuration area directory %s: %v", areaDir, err)
		if strict {
			return merged, err
		}
		return merged, nil
	}
	resolvedDir, err := filepath.EvalSymlinks(areaDir)
	if err != nil {
		log.Printf("resolve configuration area directory %s: %v", areaDir, err)
		if strict {
			return merged, err
		}
		return merged, nil
	}
	entries, err := os.ReadDir(areaDir)
	if err != nil {
		log.Printf("read configuration area directory %s: %v", areaDir, err)
		if strict {
			return merged, err
		}
		return merged, nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		areaFile := filepath.Join(areaDir, name)
		fileInfo, err := os.Lstat(areaFile)
		if err != nil {
			log.Printf("inspect configuration area file %s: %v", areaFile, err)
			if strict {
				return merged, err
			}
			continue
		}
		resolvedFile := areaFile
		if fileInfo.Mode()&os.ModeSymlink != 0 {
			resolvedFile, err = filepath.EvalSymlinks(areaFile)
			if err != nil {
				log.Printf("resolve configuration area file %s: %v", areaFile, err)
				if strict {
					return merged, err
				}
				continue
			}
		}
		relative, err := filepath.Rel(resolvedDir, resolvedFile)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			log.Printf("ignore configuration area file %s: symlink target is outside %s", areaFile, filepath.Base(areaDir))
			if strict {
				return merged, fmt.Errorf("configuration area file %s resolves outside %s", areaFile, filepath.Base(areaDir))
			}
			continue
		}
		resolvedInfo, err := os.Stat(resolvedFile)
		if err != nil || !resolvedInfo.Mode().IsRegular() {
			log.Printf("ignore configuration area file %s: expected a regular file", areaFile)
			if strict {
				return merged, fmt.Errorf("configuration area file %s must be regular", areaFile)
			}
			continue
		}
		if err := secureConfigPath(resolvedFile, 0600); err != nil {
			log.Printf("ignore configuration area file %s: %v", areaFile, err)
			if strict {
				return merged, err
			}
			continue
		}
		data, err := os.ReadFile(resolvedFile)
		if err != nil {
			log.Printf("read configuration area file %s: %v", areaFile, err)
			if strict {
				return merged, err
			}
			continue
		}
		document, invalidKeys, err := parseConfigDocument(data)
		if err != nil {
			log.Printf("parse configuration area file %s: %v", areaFile, err)
			if strict && !retainInvalid {
				return merged, fmt.Errorf("parse configuration area file %s: %w", areaFile, err)
			}
			if cached, ok := cachedConfigDocument(areaFile); ok {
				candidate := cloneConfigMap(merged)
				mergeConfigMap(candidate, cached, defaults)
				merged = candidate
				trackConfigDocument(sources, winners, cached, resolvedFile, nil, nil)
				log.Printf("retaining last good configuration area file %s", areaFile)
			}
			continue
		}
		candidate := cloneConfigMap(merged)
		mergeConfigMap(candidate, document, defaults)
		resetInvalidConfigKeys(candidate, defaults, invalidConfigPaths(document), areaFile)
		resetInvalidConfigKeys(candidate, defaults, invalidKeys, areaFile)
		if !validConfigDocument(candidate) {
			log.Printf("ignore configuration area file %s: values have invalid types", areaFile)
			if strict {
				return merged, fmt.Errorf("configuration area file %s has invalid values", areaFile)
			}
			continue
		}
		merged = candidate
		trackConfigDocument(sources, winners, document, resolvedFile, invalidConfigPaths(document), invalidKeys)
		cacheConfigDocument(areaFile, validConfigDocumentCopy(document, invalidConfigPaths(document), invalidKeys))
		log.Printf("loaded configuration area file %s", areaFile)
	}
	return merged, nil
}

func trackConfigSources(sources, winners map[string]string, values map[string]any, file string) {
	var visit func(map[string]any, string)
	visit = func(current map[string]any, prefix string) {
		keys := make([]string, 0, len(current))
		for key := range current {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			path := key
			if prefix != "" {
				path = prefix + "." + key
			}
			if nested, ok := current[key].(map[string]any); ok {
				if previous, exists := sources[path]; exists && previous != file {
					winners[path] = file
					delete(sources, path)
				}
				visit(nested, path)
				continue
			}
			for sourcePath, previous := range sources {
				if strings.HasPrefix(sourcePath, path+".") {
					if previous != file {
						winners[sourcePath] = file
					}
					delete(sources, sourcePath)
				}
			}
			if previous, exists := sources[path]; exists && previous != file {
				winners[path] = file
			}
			sources[path] = file
		}
	}
	visit(values, "")
}

func trackConfigDocument(sources, winners map[string]string, document map[string]any, file string, invalidPaths, invalidKeys []string) {
	validDocument := cloneConfigMap(document)
	for _, path := range append(append([]string(nil), invalidPaths...), invalidKeys...) {
		removeConfigMapPath(validDocument, strings.Split(path, ".")...)
	}
	trackConfigSources(sources, winners, validDocument, file)
}

// WatchConfig reloads validated settings when server.yml or a server.d drop-in changes.
func WatchConfig(ctx context.Context, cfg *ServerConfig) <-chan struct{} {
	return WatchConfigWithCallback(ctx, cfg, nil)
}

// WatchConfigWithCallback reloads settings and invokes onReload after a good reload.
func WatchConfigWithCallback(ctx context.Context, cfg *ServerConfig, onReload func()) <-chan struct{} {
	return WatchConfigWithAuditCallbacks(ctx, cfg, onReload, nil, nil)
}

// WatchConfigWithAuditCallbacks reports validated key changes and rejected reloads without exposing values.
func WatchConfigWithAuditCallbacks(ctx context.Context, cfg *ServerConfig, onReload func(), onChanged func([]string, []IPListEntry, []IPListEntry), onRejected func()) <-chan struct{} {
	done := make(chan struct{})
	if cfg == nil {
		close(done)
		return done
	}
	previous := configurationSignature()
	ticker := time.NewTicker(time.Second)
	go func() {
		defer close(done)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				signature := configurationSignature()
				if signature == previous {
					continue
				}
				previous = signature
				reloaded, err := LoadForReload(cfg)
				if err != nil {
					log.Printf("configuration reload rejected; last-known-good settings remain active")
					if onRejected != nil {
						onRejected()
					}
					continue
				}
				changedKeys := changedConfigKeys(cfg.raw, reloaded.raw)
				cfg.ReadLock()
				previousAllowlist := append([]IPListEntry(nil), cfg.Server.Security.Allowlist...)
				cfg.ReadUnlock()
				nextAllowlist := append([]IPListEntry(nil), reloaded.Server.Security.Allowlist...)
				cfg.ApplyReload(reloaded)
				if len(changedKeys) > 0 && onChanged != nil {
					onChanged(changedKeys, previousAllowlist, nextAllowlist)
				}
				if onReload != nil {
					onReload()
				}
			}
		}
	}()
	return done
}

func changedConfigKeys(previous, next map[string]any) []string {
	oldValues := make(map[string]any)
	newValues := make(map[string]any)
	flattenConfigValues(previous, "", oldValues)
	flattenConfigValues(next, "", newValues)
	keys := make([]string, 0)
	for key, oldValue := range oldValues {
		if newValue, ok := newValues[key]; !ok || !reflect.DeepEqual(oldValue, newValue) {
			keys = append(keys, key)
		}
	}
	for key := range newValues {
		if _, ok := oldValues[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func flattenConfigValues(values map[string]any, prefix string, output map[string]any) {
	for key, value := range values {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if child, ok := value.(map[string]any); ok {
			flattenConfigValues(child, path, output)
			continue
		}
		output[path] = value
	}
}

func configurationSignature() string {
	configDir := paths.ConfigDir()
	areaDir := configDropInDirectory(configDir)
	sources := []string{
		filepath.Join(configDir, "server.yml"),
		filepath.Join(configDir, "secrets.yml"),
		areaDir,
		filepath.Join(configDir, "assets"),
	}
	if entries, err := os.ReadDir(areaDir); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasPrefix(name, ".") && (strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")) {
				sources = append(sources, filepath.Join(areaDir, name))
			}
		}
	}
	assetDir := filepath.Join(configDir, "assets")
	assetDirInfo, assetDirErr := os.Lstat(assetDir)
	if assetDirErr == nil && assetDirInfo.IsDir() && assetDirInfo.Mode()&os.ModeSymlink == 0 {
		if entries, err := os.ReadDir(assetDir); err == nil {
			for _, entry := range entries {
				sources = append(sources, filepath.Join(assetDir, entry.Name()))
			}
		}
	}
	sort.Strings(sources)
	var signature strings.Builder
	for _, source := range sources {
		info, err := os.Lstat(source)
		if err != nil {
			_, _ = fmt.Fprintf(&signature, "%s:missing:%v\n", source, err)
			continue
		}
		target := source
		if info.Mode()&os.ModeSymlink != 0 {
			if source == assetDir || filepath.Dir(source) == assetDir {
				link, linkErr := os.Readlink(source)
				if linkErr != nil {
					_, _ = fmt.Fprintf(&signature, "%s:unreadable-link:%v\n", source, linkErr)
					continue
				}
				_, _ = fmt.Fprintf(&signature, "%s:symlink:%s:%d:%d\n", source, link, info.ModTime().UnixNano(), info.Mode())
				continue
			}
			resolved, resolveErr := filepath.EvalSymlinks(source)
			if resolveErr != nil {
				_, _ = fmt.Fprintf(&signature, "%s:unresolved:%v\n", source, resolveErr)
				continue
			}
			target = resolved
			info, err = os.Stat(target)
			if err != nil {
				_, _ = fmt.Fprintf(&signature, "%s:unstatable:%v\n", source, err)
				continue
			}
		}
		_, _ = fmt.Fprintf(&signature, "%s:%d:%d:%d\n", target, info.Size(), info.ModTime().UnixNano(), info.Mode())
	}
	return signature.String()
}

func validateTokens(cfg *TokensConfig) {
	if cfg.MaxLinked <= 0 {
		log.Printf("invalid config server.tokens.max_linked; using 25")
		cfg.MaxLinked = 25
	}
	if cfg.IdlePurgeDays < 0 {
		log.Printf("invalid config server.tokens.idle_purge_days; using 0")
		cfg.IdlePurgeDays = 0
	}
	seconds, ok := parseTokenCookieMaxAge(cfg.CookieMaxAge)
	if !ok {
		log.Printf("invalid config server.tokens.cookie_max_age; using 1y")
		cfg.CookieMaxAge = "1y"
		seconds = 365 * 24 * 60 * 60
	}
	cfg.CookieMaxAgeSec = seconds
}

func validateUpdate(cfg *UpdateConfig) {
	branch := strings.ToLower(strings.TrimSpace(cfg.Branch))
	switch branch {
	case "stable", "beta":
		cfg.Branch = branch
	case "devel", "daily", "rolling", "dev", "development":
		cfg.Branch = "devel"
	default:
		cfg.Branch = "stable"
	}
	if cfg.DeferDays < 0 || cfg.DeferDays > 365 {
		cfg.DeferDays = 0
	}
}

func validateBackup(cfg *BackupConfig) {
	if cfg.Retention.MaxBackups < 1 || cfg.Retention.MaxBackups > 365 {
		cfg.Retention.MaxBackups = 1
	}
	if cfg.Retention.KeepWeekly < 0 || cfg.Retention.KeepWeekly > 52 {
		cfg.Retention.KeepWeekly = 0
	}
	if cfg.Retention.KeepMonthly < 0 || cfg.Retention.KeepMonthly > 12 {
		cfg.Retention.KeepMonthly = 0
	}
	if cfg.Retention.KeepYearly < 0 || cfg.Retention.KeepYearly > 10 {
		cfg.Retention.KeepYearly = 0
	}
	if strings.TrimSpace(cfg.Retention.MaxTotalSize) == "" {
		cfg.Retention.MaxTotalSize = "10%"
	}
	if cfg.DiskThreshold <= 0 || cfg.DiskThreshold > 99 {
		cfg.DiskThreshold = 90
	}
}

func validateMaintenance(cfg *MaintenanceConfig) {
	defaults := MaintenanceConfig{
		SelfHealing: MaintenanceSelfHealingConfig{RetryInterval: "30s", RetryIntervalDuration: 30 * time.Second},
		Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7},
		Notify:      MaintenanceNotifyConfig{OnEnter: true, OnExit: true},
	}
	interval, err := time.ParseDuration(strings.TrimSpace(cfg.SelfHealing.RetryInterval))
	if err != nil || interval <= 0 {
		log.Printf("invalid config server.maintenance.self_healing.retry_interval; using %s", defaults.SelfHealing.RetryInterval)
		cfg.SelfHealing.RetryInterval = defaults.SelfHealing.RetryInterval
		interval = defaults.SelfHealing.RetryIntervalDuration
	}
	cfg.SelfHealing.RetryIntervalDuration = interval
	if cfg.SelfHealing.MaxAttempts < 0 {
		log.Printf("invalid config server.maintenance.self_healing.max_attempts; using 0")
		cfg.SelfHealing.MaxAttempts = 0
	}
	if cfg.Cleanup.DiskThreshold < 1 || cfg.Cleanup.DiskThreshold > 99 {
		log.Printf("invalid config server.maintenance.cleanup.disk_threshold; using %d", defaults.Cleanup.DiskThreshold)
		cfg.Cleanup.DiskThreshold = defaults.Cleanup.DiskThreshold
	}
	if cfg.Cleanup.LogRetentionDays < 1 || cfg.Cleanup.LogRetentionDays > 3650 {
		log.Printf("invalid config server.maintenance.cleanup.log_retention_days; using %d", defaults.Cleanup.LogRetentionDays)
		cfg.Cleanup.LogRetentionDays = defaults.Cleanup.LogRetentionDays
	}
}

func validateDiskLowNotifications(cfg *DiskLowNotificationConfig) {
	if !(cfg.ThresholdPercent > 0 && cfg.ThresholdPercent < 100) {
		log.Printf("invalid config server.notifications.disk_low.threshold_percent; using 85")
		cfg.ThresholdPercent = 85
	}
	repeat, err := time.ParseDuration(cfg.Repeat)
	if err != nil || repeat <= 0 || strings.TrimSpace(cfg.Repeat) == "" {
		log.Printf("invalid config server.notifications.disk_low.repeat; using 24h")
		cfg.Repeat = "24h"
	}
}

func validateDatabaseErrorNotifications(cfg *DatabaseErrorNotificationConfig) {
	if cfg.Failures < 1 {
		log.Printf("invalid config server.notifications.database_error.failures; using 3")
		cfg.Failures = 3
	}
	repeat, err := time.ParseDuration(cfg.Repeat)
	if err != nil || repeat <= 0 || strings.TrimSpace(cfg.Repeat) == "" {
		log.Printf("invalid config server.notifications.database_error.repeat; using 24h")
		cfg.Repeat = "24h"
	}
}

func validateWebUINotifications(cfg *WebUINotificationConfig) {
	if cfg.Position != "top-right" && cfg.Position != "top-left" && cfg.Position != "bottom-right" && cfg.Position != "bottom-left" {
		log.Printf("invalid config server.notifications.webui.position; using top-right")
		cfg.Position = "top-right"
	}
	if cfg.Duration < 0 {
		log.Printf("invalid config server.notifications.webui.duration; using 3")
		cfg.Duration = 3
	}
	if cfg.WarningDuration < 0 {
		log.Printf("invalid config server.notifications.webui.warning_duration; using 5")
		cfg.WarningDuration = 5
	}
}

func validateRestore(cfg *RestoreConfig) {
	defaults := RestoreConfig{MaxArchiveSize: "1G", MaxExpandedSize: "4G", MaxFiles: 10000, MaxFileSize: "512M", MaxRatio: 100}
	if !validConfigSize(cfg.MaxArchiveSize) {
		log.Printf("invalid config server.restore.max_archive_size; using %s", defaults.MaxArchiveSize)
		cfg.MaxArchiveSize = defaults.MaxArchiveSize
	}
	if !validConfigSize(cfg.MaxExpandedSize) {
		log.Printf("invalid config server.restore.max_expanded_size; using %s", defaults.MaxExpandedSize)
		cfg.MaxExpandedSize = defaults.MaxExpandedSize
	}
	if !validConfigSize(cfg.MaxFileSize) {
		log.Printf("invalid config server.restore.max_file_size; using %s", defaults.MaxFileSize)
		cfg.MaxFileSize = defaults.MaxFileSize
	}
	if cfg.MaxFiles < 1 {
		log.Printf("invalid config server.restore.max_files; using %d", defaults.MaxFiles)
		cfg.MaxFiles = defaults.MaxFiles
	}
	if cfg.MaxRatio < 1 {
		log.Printf("invalid config server.restore.max_ratio; using %d", defaults.MaxRatio)
		cfg.MaxRatio = defaults.MaxRatio
	}
}

func validateScheduler(cfg *SchedulerConfig) {
	defaultTimezone := "America/New_York"
	if strings.TrimSpace(cfg.Timezone) == "" {
		cfg.Timezone = defaultTimezone
	}
	if _, err := time.LoadLocation(cfg.Timezone); err != nil {
		log.Printf("invalid scheduler.timezone %q, using %s", cfg.Timezone, defaultTimezone)
		cfg.Timezone = defaultTimezone
		if _, err := time.LoadLocation(cfg.Timezone); err != nil {
			log.Printf("scheduler default timezone %q unavailable, using UTC", cfg.Timezone)
			cfg.Timezone = "UTC"
		}
	}
	duration, err := time.ParseDuration(cfg.CatchUpWindow)
	if err != nil || duration <= 0 || duration > 30*24*time.Hour {
		log.Printf("invalid server.scheduler.catch_up_window, using 1h")
		cfg.CatchUpWindow = "1h"
		duration = time.Hour
	}
	cfg.CatchUpDuration = duration
	for name, task := range cfg.Tasks {
		taskTimeout, err := time.ParseDuration(strings.TrimSpace(task.Timeout))
		if err != nil || taskTimeout <= 0 {
			if strings.TrimSpace(task.Timeout) != "" {
				log.Printf("invalid server.scheduler.tasks.%s.timeout; using 1h", name)
			}
			task.Timeout = "1h"
		}
		cfg.Tasks[name] = task
	}
}

func validateTor(cfg *TorConfig) {
	defaults := defaultConfig().Server.Tor
	if cfg.MaxCircuits < 1 || cfg.MaxCircuits > 128 {
		log.Printf("invalid server.tor.max_circuits; using %d", defaults.MaxCircuits)
		cfg.MaxCircuits = defaults.MaxCircuits
	}
	if cfg.StartupTimeout < 10 || cfg.StartupTimeout > 300 {
		log.Printf("invalid server.tor.startup_timeout; using %d", defaults.StartupTimeout)
		cfg.StartupTimeout = defaults.StartupTimeout
	}
	if cfg.CircuitTimeout < 10 || cfg.CircuitTimeout > 300 {
		log.Printf("invalid server.tor.circuit_timeout; using %d", defaults.CircuitTimeout)
		cfg.CircuitTimeout = defaults.CircuitTimeout
	}
	if cfg.BootstrapTimeout < 30 || cfg.BootstrapTimeout > 600 {
		log.Printf("invalid server.tor.bootstrap_timeout; using %d", defaults.BootstrapTimeout)
		cfg.BootstrapTimeout = defaults.BootstrapTimeout
	}
	if cfg.MaxStreamsPerCircuit < 10 || cfg.MaxStreamsPerCircuit > 500 {
		log.Printf("invalid server.tor.max_streams_per_circuit; using %d", defaults.MaxStreamsPerCircuit)
		cfg.MaxStreamsPerCircuit = defaults.MaxStreamsPerCircuit
	}
	if cfg.NumIntroPoints < 3 || cfg.NumIntroPoints > 10 {
		log.Printf("invalid server.tor.num_intro_points; using %d", defaults.NumIntroPoints)
		cfg.NumIntroPoints = defaults.NumIntroPoints
	}
	if cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 {
		log.Printf("invalid server.tor.virtual_port; using %d", defaults.VirtualPort)
		cfg.VirtualPort = defaults.VirtualPort
	}
	if !validConfigSize(strings.ReplaceAll(cfg.BandwidthRate, " ", "")) {
		log.Printf("invalid server.tor.bandwidth_rate; using %s", defaults.BandwidthRate)
		cfg.BandwidthRate = defaults.BandwidthRate
	}
	if !validConfigSize(strings.ReplaceAll(cfg.BandwidthBurst, " ", "")) {
		log.Printf("invalid server.tor.bandwidth_burst; using %s", defaults.BandwidthBurst)
		cfg.BandwidthBurst = defaults.BandwidthBurst
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.MaxMonthlyBandwidth), "unlimited") && !validConfigSize(strings.ReplaceAll(cfg.MaxMonthlyBandwidth, " ", "")) {
		log.Printf("invalid server.tor.max_monthly_bandwidth; using %s", defaults.MaxMonthlyBandwidth)
		cfg.MaxMonthlyBandwidth = defaults.MaxMonthlyBandwidth
	}
}

func validateI2P(cfg *I2PConfig) {
	defaults := defaultConfig().Server.I2P
	if strings.TrimSpace(cfg.SAMAddress) == "" {
		cfg.SAMAddress = defaults.SAMAddress
	}
	if cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 {
		log.Printf("invalid server.i2p.virtual_port; using %d", defaults.VirtualPort)
		cfg.VirtualPort = defaults.VirtualPort
	}
	if cfg.InboundLength < 0 || cfg.InboundLength > 7 {
		log.Printf("invalid server.i2p.inbound_length; using %d", defaults.InboundLength)
		cfg.InboundLength = defaults.InboundLength
	}
	if cfg.OutboundLength < 0 || cfg.OutboundLength > 7 {
		log.Printf("invalid server.i2p.outbound_length; using %d", defaults.OutboundLength)
		cfg.OutboundLength = defaults.OutboundLength
	}
	if cfg.InboundQuantity < 1 || cfg.InboundQuantity > 16 {
		log.Printf("invalid server.i2p.inbound_quantity; using %d", defaults.InboundQuantity)
		cfg.InboundQuantity = defaults.InboundQuantity
	}
	if cfg.OutboundQuantity < 1 || cfg.OutboundQuantity > 16 {
		log.Printf("invalid server.i2p.outbound_quantity; using %d", defaults.OutboundQuantity)
		cfg.OutboundQuantity = defaults.OutboundQuantity
	}
	if cfg.SignatureType < 0 || cfg.SignatureType > 65535 {
		log.Printf("invalid server.i2p.signature_type; using %d", defaults.SignatureType)
		cfg.SignatureType = defaults.SignatureType
	}
	if cfg.BootstrapTimeout < 30 || cfg.BootstrapTimeout > 600 {
		log.Printf("invalid server.i2p.bootstrap_timeout; using %d", defaults.BootstrapTimeout)
		cfg.BootstrapTimeout = defaults.BootstrapTimeout
	}
}

func validConfigSize(value string) bool {
	value = strings.ToUpper(strings.TrimSpace(value))
	for _, suffix := range []string{"KIB", "MIB", "GIB", "KB", "MB", "GB", "K", "M", "G", "B"} {
		if strings.HasSuffix(value, suffix) {
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix))
			break
		}
	}
	amount, err := strconv.ParseUint(value, 10, 63)
	return err == nil && amount > 0
}

func parseTokenCookieMaxAge(value string) (int, bool) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return 0, false
	}
	var unit time.Duration
	var amount string
	switch {
	case strings.HasSuffix(value, "y"):
		unit, amount = 365*24*time.Hour, strings.TrimSuffix(value, "y")
	case strings.HasSuffix(value, "d"):
		unit, amount = 24*time.Hour, strings.TrimSuffix(value, "d")
	case strings.HasSuffix(value, "h"):
		unit, amount = time.Hour, strings.TrimSuffix(value, "h")
	case strings.HasSuffix(value, "m"):
		unit, amount = time.Minute, strings.TrimSuffix(value, "m")
	case strings.HasSuffix(value, "s"):
		unit, amount = time.Second, strings.TrimSuffix(value, "s")
	default:
		return 0, false
	}
	count, err := strconv.Atoi(amount)
	if err != nil || count <= 0 {
		return 0, false
	}
	multiplier := int64(unit / time.Second)
	maximum := int64(10 * 365 * 24 * 60 * 60)
	if int64(count) > maximum/multiplier {
		return 0, false
	}
	return int(int64(count) * multiplier), true
}

func validateI18N(cfg *I18NConfig) {
	if !i18n.IsSupported(cfg.DefaultLanguage) {
		log.Printf("invalid config server.i18n.default_language; using en")
		cfg.DefaultLanguage = "en"
	}
	cfg.DefaultLanguage = strings.ToLower(strings.TrimSpace(cfg.DefaultLanguage))
	if len(cfg.AvailableLanguages) == 0 {
		cfg.AvailableLanguages = i18n.Codes()
		return
	}
	seen := make(map[string]bool, len(cfg.AvailableLanguages))
	valid := true
	for index, language := range cfg.AvailableLanguages {
		language = strings.ToLower(strings.TrimSpace(language))
		if !i18n.IsSupported(language) || seen[language] {
			valid = false
			break
		}
		seen[language] = true
		cfg.AvailableLanguages[index] = language
	}
	for _, required := range i18n.RequiredCodes() {
		if !seen[required] {
			valid = false
			break
		}
	}
	if !valid {
		log.Printf("invalid config server.i18n.available_languages; using all embedded locales")
		cfg.AvailableLanguages = i18n.Codes()
	}
}

func loadSecrets(path string, mergedConfig map[string]any) (SecretsConfig, bool, error) {
	var secrets SecretsConfig
	legacyAppSecrets, err := readLegacyAppSecrets(mergedConfig)
	if err != nil {
		return secrets, false, err
	}
	secrets.LegacyAppSecrets = legacyAppSecrets
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return secrets, false, fmt.Errorf("secrets file must be a regular file: %s", path)
		}
	}
	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, &secrets.Raw); err != nil {
			secrets.SecretsUnreadable = true
			secrets.SecretsUnreadableLine = yamlErrorLine(err.Error())
			secrets.Raw = make(map[string]interface{})
			return secrets, false, nil
		}
		if secrets.Raw == nil {
			secrets.Raw = make(map[string]interface{})
		}
		if err := os.Chmod(path, 0600); err != nil {
			return secrets, false, fmt.Errorf("secure secrets file permissions: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return secrets, false, err
	}
	if secrets.Raw == nil {
		secrets.Raw = make(map[string]interface{})
	}
	serverValues, _ := secrets.Raw["server"].(map[string]interface{})
	if serverValues == nil {
		serverValues = make(map[string]interface{})
	}
	secrets.Server.Token, _ = serverValues["token"].(string)
	generatedToken := secrets.Server.Token == ""
	if generatedToken {
		secrets.Server.Token, err = randomOperatorToken()
		if err != nil {
			return secrets, false, err
		}
		serverValues["token"] = secrets.Server.Token
	}
	migratedRemoteLogCredentials := migrateRemoteLogCredentials(serverValues, mergedConfig)
	generatedKeys := make([]string, 0, 3)
	metrics, _ := serverValues["metrics"].(map[string]interface{})
	if metrics == nil {
		metrics = make(map[string]interface{})
	}
	metricsAuth, _ := metrics["auth"].(map[string]interface{})
	if metricsAuth == nil {
		metricsAuth = make(map[string]interface{})
	}
	metricsTokens, _ := metricsAuth["tokens"].(map[string]interface{})
	if metricsTokens == nil {
		metricsTokens = make(map[string]interface{})
	}
	for _, name := range []string{"prometheus", "grafana", "loki"} {
		if existing, _ := metricsTokens[name].(string); strings.TrimSpace(existing) == "" {
			token, tokenErr := randomPrefixedToken("mtr_")
			if tokenErr != nil {
				return secrets, false, tokenErr
			}
			metricsTokens[name] = token
			generatedKeys = append(generatedKeys, "server.metrics.auth.tokens."+name)
		}
	}
	contactConfig, _ := configMapValue(mergedConfig, "server.contact").(map[string]any)
	contactSecrets, _ := serverValues["contact"].(map[string]interface{})
	if contactSecrets == nil {
		contactSecrets = make(map[string]interface{})
	}
	for role, roleValue := range contactConfig {
		roleConfig, _ := roleValue.(map[string]any)
		configuredWebhooks, _ := roleConfig["webhooks"].(map[string]any)
		if len(configuredWebhooks) == 0 {
			continue
		}
		roleSecrets, _ := contactSecrets[role].(map[string]interface{})
		if roleSecrets == nil {
			roleSecrets = make(map[string]interface{})
		}
		webhookSecrets, _ := roleSecrets["webhooks"].(map[string]interface{})
		if webhookSecrets == nil {
			webhookSecrets = make(map[string]interface{})
		}
		for transport, configuredURL := range configuredWebhooks {
			if strings.TrimSpace(fmt.Sprint(configuredURL)) == "" {
				continue
			}
			secretName := transport + "_secret"
			if existing, _ := webhookSecrets[secretName].(string); strings.TrimSpace(existing) != "" {
				continue
			}
			rawSecret := make([]byte, 32)
			if _, err := rand.Read(rawSecret); err != nil {
				return secrets, false, err
			}
			webhookSecrets[secretName] = base64.RawStdEncoding.EncodeToString(rawSecret)
			generatedKeys = append(generatedKeys, "server.contact."+role+".webhooks."+secretName)
		}
		roleSecrets["webhooks"] = webhookSecrets
		contactSecrets[role] = roleSecrets
	}
	metricsAuth["tokens"] = metricsTokens
	metrics["auth"] = metricsAuth
	serverValues["metrics"] = metrics
	if len(contactSecrets) > 0 {
		serverValues["contact"] = contactSecrets
	}
	databaseConfig, _ := configMapValue(mergedConfig, "server", "database").(map[string]any)
	databaseURL, _ := databaseConfig["url"].(string)
	databaseToken, _ := databaseConfig["token"].(string)
	databaseSecrets, _ := serverValues["database"].(map[string]interface{})
	if databaseSecrets == nil {
		databaseSecrets = make(map[string]interface{})
	}
	migratedDatabaseCredentials := false
	if strings.TrimSpace(databaseToken) != "" {
		if existing, _ := databaseSecrets["token"].(string); strings.TrimSpace(existing) == "" {
			databaseSecrets["token"] = databaseToken
		}
	}
	resolvedDatabaseURL := resolveDatabaseReferences(databaseURL)
	if databaseURLDriver(resolvedDatabaseURL) == "libsql" {
		normalizedURL, embeddedToken, hadToken, hadTLSOption, normalizeErr := extractLibSQLURLCredentials(resolvedDatabaseURL)
		if normalizeErr != nil {
			log.Printf("WARN: server.database.url has invalid libSQL query parameters; credentials were not migrated")
		} else {
			if databaseConfig != nil && normalizedURL != resolvedDatabaseURL {
				databaseConfig["url"] = normalizedURL
				databaseURL = normalizedURL
				migratedDatabaseCredentials = true
			}
			if hadToken {
				if existing, _ := databaseSecrets["token"].(string); strings.TrimSpace(existing) == "" {
					databaseSecrets["token"] = embeddedToken
					migratedDatabaseCredentials = true
				} else if existing != embeddedToken {
					log.Printf("WARN: server.database.token already exists; dropping the libSQL URL token")
				}
			}
			if hadTLSOption {
				log.Printf("WARN: libSQL URL tls query parameter is ignored; configure trust in the system trust store")
			}
		}
	}
	if databaseURLHasCredential(databaseURL) && !hasEnvironmentReference(databaseURL) {
		migratedDatabaseCredentials = true
		if existing, _ := databaseSecrets["url"].(string); strings.TrimSpace(existing) == "" {
			databaseSecrets["url"] = databaseURL
		}
		removeConfigMapPath(mergedConfig, "server", "database", "url")
	}
	if strings.TrimSpace(databaseToken) != "" && !hasEnvironmentReference(databaseToken) {
		migratedDatabaseCredentials = true
		if existing, _ := databaseSecrets["token"].(string); strings.TrimSpace(existing) == "" {
			databaseSecrets["token"] = databaseToken
		}
		removeConfigMapPath(mergedConfig, "server", "database", "token")
	}
	if len(databaseSecrets) > 0 {
		serverValues["database"] = databaseSecrets
	}
	cacheConfig, _ := configMapValue(mergedConfig, "server", "cache").(map[string]any)
	cacheURL, _ := cacheConfig["url"].(string)
	cacheSecrets, _ := serverValues["cache"].(map[string]interface{})
	if cacheSecrets == nil {
		cacheSecrets = make(map[string]interface{})
	}
	migratedCacheCredentials := false
	if databaseURLHasCredential(cacheURL) && !hasEnvironmentReference(cacheURL) {
		migratedCacheCredentials = true
		if existing, _ := cacheSecrets["url"].(string); strings.TrimSpace(existing) == "" {
			cacheSecrets["url"] = cacheURL
		}
		removeConfigMapPath(mergedConfig, "server", "cache", "url")
	}
	if len(cacheSecrets) > 0 {
		serverValues["cache"] = cacheSecrets
	}
	securityValues, _ := serverValues["security"].(map[string]interface{})
	if securityValues == nil {
		securityValues = make(map[string]interface{})
	}
	encodedKey, _ := securityValues["encryption_key"].(string)
	generatedKey := encodedKey == ""
	if generatedKey {
		secrets.EncryptionKey = make([]byte, 32)
		if _, err := rand.Read(secrets.EncryptionKey); err != nil {
			return secrets, false, err
		}
		encodedKey = base64.RawStdEncoding.EncodeToString(secrets.EncryptionKey)
		securityValues["encryption_key"] = encodedKey
		securityValues["encryption_key_version"] = 1
	} else {
		secrets.EncryptionKey, err = base64.RawStdEncoding.DecodeString(encodedKey)
		if err != nil {
			secrets.EncryptionKey, err = base64.StdEncoding.DecodeString(encodedKey)
		}
		if err != nil || len(secrets.EncryptionKey) != 32 {
			return secrets, false, fmt.Errorf("server.security.encryption_key must be a base64-encoded 32-byte key")
		}
	}
	_, hasKeyVersion := securityValues["encryption_key_version"]
	if !hasKeyVersion {
		securityValues["encryption_key_version"] = 1
	}
	serverValues["security"] = securityValues
	backupPassword, migratedBackupPassword, unreadableBackupPassword, backupPasswordErr := loadBackupPassword(serverValues, secrets.EncryptionKey)
	if backupPasswordErr != nil {
		return secrets, false, backupPasswordErr
	}
	secrets.BackupPassword = backupPassword
	secrets.BackupPasswordUnreadable = unreadableBackupPassword
	migratedLegacyDNSCredentials, legacyDNSErr := migrateLegacyEncryptedDNSCredentials(serverValues, mergedConfig, secrets.EncryptionKey)
	if legacyDNSErr != nil {
		log.Printf("ERROR: legacy DNS credential migration failed: %v", legacyDNSErr)
		secrets.DNSCredentialMigrationDegraded = true
		migratedLegacyDNSCredentials = false
	}
	dnsCredentials, migratedDNSCredentials, credentialsErr := loadDNSCredentials(serverValues, mergedConfig, secrets.EncryptionKey)
	if credentialsErr != nil {
		return secrets, false, credentialsErr
	}
	secrets.DNSCredentials = dnsCredentials
	migratedCaptchaSecret, captchaSecretErr := loadContactCaptchaSecret(serverValues, mergedConfig)
	if captchaSecretErr != nil {
		return secrets, false, captchaSecretErr
	}
	secrets.Raw["server"] = serverValues
	migratedDNSCredentials = migratedDNSCredentials || migratedLegacyDNSCredentials
	if generatedToken || generatedKey || len(generatedKeys) > 0 || !hasKeyVersion || migratedDNSCredentials || migratedCaptchaSecret || migratedDatabaseCredentials || migratedCacheCredentials || migratedRemoteLogCredentials || migratedBackupPassword {
		if err := saveSecrets(path, secrets); err != nil {
			return secrets, false, err
		}
	}
	if migratedDNSCredentials {
		if err := removeDNSCredentialsFromConfig(filepath.Dir(path), migratedLegacyDNSCredentials); err != nil {
			return secrets, false, err
		}
	}
	if migratedCaptchaSecret {
		if err := removeContactCaptchaSecretFromConfig(filepath.Dir(path)); err != nil {
			return secrets, false, err
		}
	}
	if migratedDatabaseCredentials || migratedCacheCredentials {
		if err := removeDatabaseCredentialsFromConfig(filepath.Dir(path)); err != nil {
			return secrets, false, err
		}
	}
	if migratedRemoteLogCredentials {
		if err := removeRemoteLogCredentialsFromConfig(filepath.Dir(path)); err != nil {
			return secrets, false, err
		}
	}
	secrets.GeneratedOperatorToken = generatedToken
	secrets.OperatorTokenInvalid = !operatorTokenPattern.MatchString(secrets.Server.Token)
	secrets.GeneratedEncryptionKey = generatedKey
	secrets.GeneratedKeys = generatedKeys
	return secrets, generatedToken, nil
}

func loadBackupPassword(serverValues map[string]interface{}, key []byte) (string, bool, bool, error) {
	backupValues, _ := serverValues["backup"].(map[string]interface{})
	if backupValues == nil {
		return "", false, false, nil
	}
	rawValue, exists := backupValues["encryption_password"]
	if !exists || rawValue == "" {
		return "", false, false, nil
	}
	value, ok := rawValue.(string)
	if !ok || value == "" {
		return "", false, true, nil
	}
	if strings.HasPrefix(value, encryptedSecretPrefix) {
		password, err := decryptSecret(key, value)
		if err != nil {
			return "", false, true, nil
		}
		return password, false, false, nil
	}
	encoded, err := encryptSecret(key, value)
	if err != nil {
		return "", false, false, fmt.Errorf("encrypt backup password: %w", err)
	}
	backupValues["encryption_password"] = encoded
	serverValues["backup"] = backupValues
	return value, true, false, nil
}

// SetBackupPasswordInSecretsYAML encrypts a restore-provided password with the
// encryption key carried by the restored secrets file.
func SetBackupPasswordInSecretsYAML(data []byte, password string) ([]byte, error) {
	if strings.TrimSpace(password) == "" {
		return nil, errors.New("backup password is empty")
	}
	document := make(map[string]any)
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return nil, errors.New("restored secrets file is invalid")
		}
	}
	serverValues, _ := document["server"].(map[string]any)
	securityValues, _ := serverValues["security"].(map[string]any)
	encodedKey, _ := securityValues["encryption_key"].(string)
	key, err := base64.RawStdEncoding.DecodeString(encodedKey)
	if err != nil {
		key, err = base64.StdEncoding.DecodeString(encodedKey)
	}
	if err != nil || len(key) != 32 {
		return nil, errors.New("restored secrets file has no valid encryption key")
	}
	encodedPassword, err := encryptSecret(key, password)
	if err != nil {
		return nil, fmt.Errorf("encrypt restored backup password: %w", err)
	}
	if serverValues == nil {
		serverValues = make(map[string]any)
		document["server"] = serverValues
	}
	backupValues, _ := serverValues["backup"].(map[string]any)
	if backupValues == nil {
		backupValues = make(map[string]any)
		serverValues["backup"] = backupValues
	}
	backupValues["encryption_password"] = encodedPassword
	return marshalConfigYAML(document)
}

func yamlErrorLine(message string) int {
	const prefix = "yaml: line "
	index := strings.Index(message, prefix)
	if index < 0 {
		return 0
	}
	lineText := message[index+len(prefix):]
	lineText, _, _ = strings.Cut(lineText, ":")
	line, _ := strconv.Atoi(lineText)
	return line
}

func readLegacyAppSecrets(document map[string]any) (map[string]string, error) {
	legacy := make(map[string]string)
	for _, name := range []string{"installation_secret", "installation_secret_previous", "installation_secret_previous_expires", "encryption_key_previous", "encryption_key_previous_expires"} {
		value := configMapValue(document, "server", "security", name)
		if value == nil {
			continue
		}
		text, ok := value.(string)
		if !ok || strings.TrimSpace(text) == "" {
			return nil, fmt.Errorf("legacy server.security.%s must be a nonempty string", name)
		}
		legacy[name] = text
	}
	if len(legacy) == 0 {
		return nil, nil
	}
	return legacy, nil
}

// RemoveLegacyAppSecretsFromConfig deletes rotation values after their database import succeeds.
func RemoveLegacyAppSecretsFromConfig(configDir string) error {
	files := []string{filepath.Join(configDir, "server.yml")}
	areaDir := configDropInDirectory(configDir)
	resolvedAreaDir := ""
	if areaInfo, err := os.Lstat(areaDir); err == nil {
		if !areaInfo.IsDir() || areaInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("configuration area directory must be a real directory")
		}
		resolvedAreaDir, err = filepath.EvalSymlinks(areaDir)
		if err != nil {
			return fmt.Errorf("resolve configuration area directory: %w", err)
		}
		entries, err := os.ReadDir(areaDir)
		if err != nil {
			return fmt.Errorf("inspect legacy security secrets: %w", err)
		}
		for _, entry := range entries {
			if !entry.IsDir() && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
				files = append(files, filepath.Join(areaDir, entry.Name()))
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect legacy security secrets: %w", err)
	}
	legacyNames := []string{"installation_secret", "installation_secret_previous", "installation_secret_previous_expires", "encryption_key_previous", "encryption_key_previous_expires"}
	for _, path := range files {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect legacy security secrets in %s: %w", filepath.Base(path), err)
		}
		writePath := path
		if info.Mode()&os.ModeSymlink != 0 {
			if filepath.Dir(path) != areaDir {
				continue
			}
			writePath, err = filepath.EvalSymlinks(path)
			if err != nil {
				return fmt.Errorf("resolve legacy security secrets in %s: %w", filepath.Base(path), err)
			}
			relative, relErr := filepath.Rel(resolvedAreaDir, writePath)
			if relErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				continue
			}
			info, err = os.Stat(writePath)
			if err != nil {
				return fmt.Errorf("inspect legacy security secrets in %s: %w", filepath.Base(path), err)
			}
		}
		if !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(writePath)
		if err != nil {
			return fmt.Errorf("read legacy security secrets in %s: %w", filepath.Base(path), err)
		}
		var document map[string]any
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy security secrets in %s: %w", filepath.Base(path), err)
		}
		security, _ := configMapValue(document, "server", "security").(map[string]any)
		changed := false
		for _, name := range legacyNames {
			if _, found := security[name]; found {
				delete(security, name)
				changed = true
			}
		}
		if !changed {
			continue
		}
		if err := writePrivateConfigAtomically(path+".bak", data); err != nil {
			return fmt.Errorf("back up migrated security values in %s: %w", filepath.Base(path), err)
		}
		if len(security) == 0 {
			removeConfigMapPath(document, "server", "security")
		}
		server, _ := configMapValue(document, "server").(map[string]any)
		if len(server) == 0 {
			removeConfigMapPath(document, "server")
		}
		encoded, err := marshalConfigYAML(document)
		if err != nil {
			return fmt.Errorf("encode migrated configuration %s: %w", filepath.Base(path), err)
		}
		if err := writePrivateConfigAtomically(writePath, encoded); err != nil {
			return err
		}
	}
	return nil
}

func removeDNSCredentialsFromConfig(configDir string, removeLegacyFields ...bool) error {
	removeLegacy := len(removeLegacyFields) == 0 || removeLegacyFields[0]
	paths := []string{filepath.Join(configDir, "server.yml")}
	areaDir := configDropInDirectory(configDir)
	resolvedAreaDir := ""
	if areaInfo, err := os.Lstat(areaDir); err == nil {
		if !areaInfo.IsDir() || areaInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("configuration area directory must be a real directory")
		}
		resolvedAreaDir, err = filepath.EvalSymlinks(areaDir)
		if err != nil {
			return fmt.Errorf("resolve configuration area directory: %w", err)
		}
		entries, err := os.ReadDir(areaDir)
		if err != nil {
			return fmt.Errorf("inspect configuration area files: %w", err)
		}
		for _, entry := range entries {
			if !entry.IsDir() && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
				paths = append(paths, filepath.Join(areaDir, entry.Name()))
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect configuration area files: %w", err)
	}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect legacy DNS credentials in %s: %w", filepath.Base(path), err)
		}
		writePath := path
		if info.Mode()&os.ModeSymlink != 0 {
			if filepath.Dir(path) != areaDir {
				continue
			}
			writePath, err = filepath.EvalSymlinks(path)
			if err != nil {
				continue
			}
			relative, relErr := filepath.Rel(resolvedAreaDir, writePath)
			if relErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				continue
			}
			info, err = os.Stat(writePath)
			if err != nil {
				return fmt.Errorf("inspect legacy DNS credentials in %s: %w", filepath.Base(path), err)
			}
		}
		if !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(writePath)
		if err != nil {
			return fmt.Errorf("read legacy DNS credentials in %s: %w", filepath.Base(path), err)
		}
		var document map[string]any
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy DNS credentials in %s: %w", filepath.Base(path), err)
		}
		serverValues, _ := document["server"].(map[string]any)
		sslValues, _ := serverValues["ssl"].(map[string]any)
		letsencrypt, _ := sslValues["letsencrypt"].(map[string]any)
		_, canonicalFound := letsencrypt["dns_credentials"]
		_, legacyLetsEncryptFound := letsencrypt["credentials_encrypted"]
		legacyDNS01Value := configMapValue(document, "server", "ssl", "dns01", "credentials_encrypted")
		legacyDNS01Provider := configMapValue(document, "server", "ssl", "dns01", "provider")
		legacyLetsEncryptProvider := configMapValue(document, "server", "ssl", "letsencrypt", "provider")
		if !canonicalFound && (!removeLegacy || !legacyLetsEncryptFound && legacyDNS01Value == nil && legacyDNS01Provider == nil && legacyLetsEncryptProvider == nil) {
			continue
		}
		delete(letsencrypt, "dns_credentials")
		if removeLegacy {
			delete(letsencrypt, "credentials_encrypted")
			removeConfigMapPath(document, "server", "ssl", "dns01", "credentials_encrypted")
			migrateLegacyDNSProviderPaths(document)
			dns01, _ := configMapValue(document, "server", "ssl", "dns01").(map[string]any)
			if len(dns01) == 0 {
				removeConfigMapPath(document, "server", "ssl", "dns01")
			}
		}
		if len(letsencrypt) == 0 {
			delete(sslValues, "letsencrypt")
		}
		if len(sslValues) == 0 {
			delete(serverValues, "ssl")
		}
		if len(serverValues) == 0 {
			delete(document, "server")
		}
		encoded, err := marshalConfigYAML(document)
		if err != nil {
			return fmt.Errorf("encode migrated configuration %s: %w", filepath.Base(path), err)
		}
		if err := writePrivateConfigAtomically(writePath, encoded); err != nil {
			return err
		}
	}
	return nil
}

func removeDatabaseCredentialsFromConfig(configDir string) error {
	files := []string{filepath.Join(configDir, "server.yml")}
	areaDir := configDropInDirectory(configDir)
	if entries, err := os.ReadDir(areaDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
				files = append(files, filepath.Join(areaDir, entry.Name()))
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect database credentials in configuration area files: %w", err)
	}
	for _, file := range files {
		info, err := os.Lstat(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect database credentials in %s: %w", filepath.Base(file), err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if !strings.HasPrefix(file, areaDir+string(os.PathSeparator)) {
				continue
			}
			resolved, resolveErr := filepath.EvalSymlinks(file)
			if resolveErr != nil {
				continue
			}
			relative, relativeErr := filepath.Rel(areaDir, resolved)
			if relativeErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
				continue
			}
			file = resolved
			info, err = os.Stat(file)
			if err != nil {
				return fmt.Errorf("inspect database credentials in %s: %w", filepath.Base(file), err)
			}
		}
		if !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("read database credentials in %s: %w", filepath.Base(file), err)
		}
		var document map[string]any
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse database credentials in %s: %w", filepath.Base(file), err)
		}
		_, migratedLegacyDatabase := document["database"]
		migrateLegacyDatabaseSettings(document)
		serverValues, _ := document["server"].(map[string]any)
		databaseValues, _ := serverValues["database"].(map[string]any)
		changed := migratedLegacyDatabase
		if databaseValues != nil {
			endpoint, _ := databaseValues["url"].(string)
			token, _ := databaseValues["token"].(string)
			resolvedEndpoint := resolveDatabaseReferences(endpoint)
			if databaseURLDriver(resolvedEndpoint) == "libsql" {
				if normalized, _, _, _, normalizeErr := extractLibSQLURLCredentials(resolvedEndpoint); normalizeErr == nil && normalized != resolvedEndpoint {
					databaseValues["url"] = normalized
					changed = true
				}
			}
			if databaseURLHasCredential(resolvedEndpoint) {
				if databaseURLDriver(resolvedEndpoint) == "libsql" {
					if normalized, _, _, _, normalizeErr := extractLibSQLURLCredentials(resolvedEndpoint); normalizeErr == nil {
						databaseValues["url"] = normalized
						changed = changed || normalized != endpoint
					} else {
						delete(databaseValues, "url")
						changed = true
					}
				} else {
					delete(databaseValues, "url")
					changed = true
				}
			}
			if strings.TrimSpace(token) != "" && !hasEnvironmentReference(token) {
				delete(databaseValues, "token")
				changed = true
			}
			if len(databaseValues) == 0 {
				delete(serverValues, "database")
			}
		}
		cacheValues, _ := serverValues["cache"].(map[string]any)
		if cacheValues != nil {
			endpoint, _ := cacheValues["url"].(string)
			if databaseURLHasCredential(endpoint) && !hasEnvironmentReference(endpoint) {
				delete(cacheValues, "url")
				changed = true
			}
			if len(cacheValues) == 0 {
				delete(serverValues, "cache")
			}
		}
		if !changed {
			continue
		}
		if len(serverValues) == 0 {
			delete(document, "server")
		}
		encoded, err := marshalConfigYAML(document)
		if err != nil {
			return fmt.Errorf("encode migrated database configuration %s: %w", filepath.Base(file), err)
		}
		if err := writePrivateConfigAtomically(file, encoded); err != nil {
			return err
		}
	}
	return nil
}

func marshalConfigYAML(value any) ([]byte, error) {
	data, err := yaml.Marshal(value)
	if err != nil {
		return nil, err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	orderConfigYAMLNode(&document, reflect.TypeOf(ServerConfig{}), nil)
	return yaml.Marshal(&document)
}

func orderConfigYAMLNode(node *yaml.Node, valueType reflect.Type, path []string) {
	if node == nil {
		return
	}
	if valueType != nil && valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
	}
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			orderConfigYAMLNode(child, valueType, path)
		}
	case yaml.SequenceNode:
		var elementType reflect.Type
		if valueType != nil && (valueType.Kind() == reflect.Array || valueType.Kind() == reflect.Slice) {
			elementType = valueType.Elem()
		} else if valueType != nil && valueType.Kind() == reflect.Map {
			elementType = valueType.Elem()
		}
		for _, child := range node.Content {
			orderConfigYAMLNode(child, elementType, path)
		}
	case yaml.MappingNode:
		entries := make([]yamlMapEntry, 0, len(node.Content)/2)
		for index := 0; index+1 < len(node.Content); index += 2 {
			keyNode, valueNode := node.Content[index], node.Content[index+1]
			key := keyNode.Value
			entries = append(entries, yamlMapEntry{key: keyNode, value: valueNode, rank: configYAMLKeyRank(path, valueType, key)})
		}
		sort.SliceStable(entries, func(i, j int) bool {
			if entries[i].rank != entries[j].rank {
				return entries[i].rank < entries[j].rank
			}
			return entries[i].key.Value < entries[j].key.Value
		})
		node.Content = node.Content[:0]
		for _, entry := range entries {
			node.Content = append(node.Content, entry.key, entry.value)
			orderConfigYAMLNode(entry.value, configYAMLFieldType(valueType, entry.key.Value), appendConfigYAMLPath(path, entry.key.Value))
		}
	}
}

type yamlMapEntry struct {
	key   *yaml.Node
	value *yaml.Node
	rank  int
}

func configYAMLKeyRank(path []string, valueType reflect.Type, key string) int {
	if order := configYAMLExplicitOrder(path); len(order) != 0 {
		for index, candidate := range order {
			if key == candidate {
				return index
			}
		}
		return len(order)
	}
	if valueType != nil && valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
	}
	if valueType != nil && valueType.Kind() == reflect.Struct {
		for index := 0; index < valueType.NumField(); index++ {
			field := valueType.Field(index)
			tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if tag == "" {
				tag = strings.ToLower(field.Name)
			}
			if tag == key {
				return index
			}
		}
	}
	return int(^uint(0) >> 1)
}

func configYAMLExplicitOrder(path []string) []string {
	switch strings.Join(path, ".") {
	case "":
		return []string{"server", "data", "cli", "web"}
	case "server":
		return []string{
			"token", "port", "address", "fqdn", "mode", "api_version", "baseurl", "pidfile", "daemonize", "debug", "database", "cache", "ssl", "trusted_proxies",
			"branding", "seo", "cors", "csrf", "url_detection", "compression", "healthz", "i18n", "pages", "contact", "privacy", "compliance", "tracking",
			"security", "rate_limit", "geoip", "limits", "tokens", "logs", "metrics", "notifications", "tor", "i2p", "maintenance", "scheduler", "update", "backup", "restore", "import",
		}
	default:
		return nil
	}
}

func configYAMLFieldType(valueType reflect.Type, key string) reflect.Type {
	if valueType == nil {
		return nil
	}
	if valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
	}
	switch valueType.Kind() {
	case reflect.Struct:
		for index := 0; index < valueType.NumField(); index++ {
			field := valueType.Field(index)
			tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if tag == "" {
				tag = strings.ToLower(field.Name)
			}
			if tag == key && tag != "-" {
				return field.Type
			}
		}
	case reflect.Map:
		return valueType.Elem()
	}
	return nil
}

func appendConfigYAMLPath(path []string, key string) []string {
	result := make([]string, len(path)+1)
	copy(result, path)
	result[len(path)] = key
	return result
}

func writePrivateConfigAtomically(path string, data []byte) (returnErr error) {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".dns-credentials-*")
	if err != nil {
		return fmt.Errorf("create sanitized config file %s: %w", filepath.Base(path), err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace sanitized config file %s: %w", filepath.Base(path), err)
	}
	dir, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open configuration directory after secret migration: %w", err)
	}
	defer func() { returnErr = errors.Join(returnErr, dir.Close()) }()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync configuration directory after secret migration: %w", err)
	}
	return nil
}

func migrateLegacyEncryptedDNSCredentials(serverValues map[string]interface{}, mergedConfig map[string]any, key []byte) (bool, error) {
	dns01Provider := configMapValue(mergedConfig, "server", "ssl", "dns01", "provider")
	letsencryptProvider := configMapValue(mergedConfig, "server", "ssl", "letsencrypt", "provider")
	canonicalProvider := configMapValue(mergedConfig, "server", "ssl", "letsencrypt", "dns_provider")
	if canonicalProvider == nil && dns01Provider != nil && letsencryptProvider != nil && fmt.Sprint(dns01Provider) != fmt.Sprint(letsencryptProvider) {
		return false, errors.New("conflicting legacy DNS provider values prevent credential migration")
	}
	legacyPaths := [][]string{
		{"server", "ssl", "dns01", "credentials_encrypted"},
		{"server", "ssl", "letsencrypt", "credentials_encrypted"},
	}
	var legacyCredentials map[string]string
	foundLegacy := false
	for _, legacyPath := range legacyPaths {
		rawValue := configMapValue(mergedConfig, legacyPath...)
		if rawValue == nil {
			continue
		}
		foundLegacy = true
		value, ok := rawValue.(string)
		if !ok || value == "" {
			return false, fmt.Errorf("legacy DNS credentials at %s must be an encrypted string", strings.Join(legacyPath, "."))
		}
		if !strings.HasPrefix(value, encryptedSecretPrefix) {
			return false, fmt.Errorf("legacy DNS credentials at %s must use enc:v1: encryption", strings.Join(legacyPath, "."))
		}
		plaintext, err := decryptSecret(key, value)
		if err != nil {
			return false, fmt.Errorf("decrypt legacy DNS credentials at %s: %w", strings.Join(legacyPath, "."), err)
		}
		credentials := make(map[string]string)
		if err := json.Unmarshal([]byte(plaintext), &credentials); err != nil || credentials == nil {
			return false, fmt.Errorf("legacy DNS credentials at %s must contain a JSON object of string values", strings.Join(legacyPath, "."))
		}
		if legacyCredentials == nil {
			legacyCredentials = make(map[string]string)
		}
		for name, credential := range credentials {
			if strings.TrimSpace(name) == "" || credential == "" {
				return false, fmt.Errorf("legacy DNS credentials at %s contain an empty name or value", strings.Join(legacyPath, "."))
			}
			if _, duplicate := legacyCredentials[name]; duplicate {
				return false, fmt.Errorf("legacy DNS credential name %q occurs in multiple legacy fields", name)
			}
			legacyCredentials[name] = credential
		}
	}
	if len(legacyCredentials) == 0 {
		if foundLegacy {
			migrateLegacyDNSProviderPaths(mergedConfig)
			removeLegacyDNSCredentialPathsFromMap(mergedConfig)
		}
		return foundLegacy, nil
	}
	canonical, _ := configMapValue(mergedConfig, "server", "ssl", "letsencrypt", "dns_credentials").(map[string]any)
	storedSSL, _ := serverValues["ssl"].(map[string]interface{})
	storedLetsEncrypt, _ := storedSSL["letsencrypt"].(map[string]interface{})
	stored, _ := storedLetsEncrypt["dns_credentials"].(map[string]interface{})
	for name := range legacyCredentials {
		if _, exists := canonical[name]; exists {
			return false, fmt.Errorf("legacy DNS credential %q collides with the canonical credential map", name)
		}
		if value, exists := stored[name]; exists && value != "" {
			return false, fmt.Errorf("legacy DNS credential %q collides with secrets.yml", name)
		}
	}
	validationCredentials := make(map[string]string, len(canonical)+len(stored)+len(legacyCredentials))
	storedValues := make(map[string]any, len(stored))
	for name, value := range stored {
		storedValues[name] = value
	}
	for _, values := range []map[string]any{canonical, storedValues} {
		for name, raw := range values {
			value, ok := raw.(string)
			if !ok || value == "" {
				continue
			}
			if strings.HasPrefix(value, encryptedSecretPrefix) {
				plaintext, err := decryptSecret(key, value)
				if err != nil {
					return false, fmt.Errorf("decrypt canonical DNS credential %q before legacy migration: %w", name, err)
				}
				value = plaintext
			}
			validationCredentials[name] = value
		}
	}
	for name, value := range legacyCredentials {
		validationCredentials[name] = value
	}
	provider, _ := configMapValue(mergedConfig, "server", "ssl", "letsencrypt", "dns_provider").(string)
	if provider == "" {
		provider, _ = configMapValue(mergedConfig, "server", "ssl", "dns01", "provider").(string)
	}
	if provider == "" {
		provider, _ = configMapValue(mergedConfig, "server", "ssl", "letsencrypt", "provider").(string)
	}
	if err := dnsprovider.Validate(provider, validationCredentials); err != nil {
		return false, fmt.Errorf("validate legacy DNS provider: %w", err)
	}
	migrateLegacyDNSProviderPaths(mergedConfig)
	canonical = ensureConfigMapPath(mergedConfig, "server", "ssl", "letsencrypt", "dns_credentials")
	for name, credential := range legacyCredentials {
		canonical[name] = credential
	}
	removeLegacyDNSCredentialPathsFromMap(mergedConfig)
	return true, nil
}

func removeLegacyDNSCredentialPathsFromMap(document map[string]any) {
	removeConfigMapPath(document, "server", "ssl", "dns01", "credentials_encrypted")
	removeConfigMapPath(document, "server", "ssl", "letsencrypt", "credentials_encrypted")
	migrateLegacyDNSProviderPaths(document)
	if values, _ := configMapValue(document, "server", "ssl", "dns01").(map[string]any); len(values) == 0 {
		removeConfigMapPath(document, "server", "ssl", "dns01")
	}
}

func loadDNSCredentials(serverValues map[string]interface{}, mergedConfig map[string]any, key []byte) (map[string]string, bool, error) {
	result := make(map[string]string)
	sslValues, _ := serverValues["ssl"].(map[string]interface{})
	if sslValues == nil {
		sslValues = make(map[string]interface{})
	}
	letsencrypt, _ := sslValues["letsencrypt"].(map[string]interface{})
	if letsencrypt == nil {
		letsencrypt = make(map[string]interface{})
	}
	stored, _ := letsencrypt["dns_credentials"].(map[string]interface{})
	if stored == nil {
		stored = make(map[string]interface{})
	}
	configured, _ := configMapValue(mergedConfig, "server.ssl.letsencrypt.dns_credentials").(map[string]any)
	changed := false
	for name, raw := range configured {
		if existing, _ := stored[name].(string); strings.TrimSpace(existing) != "" {
			continue
		}
		if plaintext, ok := raw.(string); ok && plaintext != "" {
			stored[name] = plaintext
			changed = true
		}
	}
	for name, raw := range stored {
		value, ok := raw.(string)
		if !ok || value == "" {
			continue
		}
		if strings.HasPrefix(value, encryptedSecretPrefix) {
			plaintext, err := decryptSecret(key, value)
			if err != nil {
				return nil, false, fmt.Errorf("decrypt server.ssl.letsencrypt.dns_credentials.%s: %w", name, err)
			}
			result[name] = plaintext
			continue
		}
		plaintext := value
		encoded, err := encryptSecret(key, plaintext)
		if err != nil {
			return nil, false, fmt.Errorf("encrypt server.ssl.letsencrypt.dns_credentials.%s: %w", name, err)
		}
		stored[name] = encoded
		result[name] = plaintext
		changed = true
	}
	letsencrypt["dns_credentials"] = stored
	sslValues["letsencrypt"] = letsencrypt
	serverValues["ssl"] = sslValues
	return result, changed, nil
}

func loadContactCaptchaSecret(serverValues map[string]interface{}, mergedConfig map[string]any) (bool, error) {
	pages, _ := serverValues["pages"].(map[string]interface{})
	if pages == nil {
		pages = make(map[string]interface{})
	}
	contact, _ := pages["contact"].(map[string]interface{})
	if contact == nil {
		contact = make(map[string]interface{})
	}
	stored, _ := contact["captcha_secret_key"].(string)
	configured, _ := configMapValue(mergedConfig, "server.pages.contact.captcha_secret_key").(string)
	configured = strings.TrimSpace(configured)
	migrated := configured != ""
	if strings.TrimSpace(stored) == "" && configured != "" {
		stored = configured
	}
	if stored != "" {
		contact["captcha_secret_key"] = stored
		pages["contact"] = contact
		serverValues["pages"] = pages
	}
	return migrated, nil
}

func removeContactCaptchaSecretFromConfig(configDir string) error {
	paths := []string{filepath.Join(configDir, "server.yml")}
	areaDir := configDropInDirectory(configDir)
	if entries, err := os.ReadDir(areaDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
				paths = append(paths, filepath.Join(areaDir, entry.Name()))
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var document map[string]any
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse configuration file %s: %w", filepath.Base(path), err)
		}
		server, _ := document["server"].(map[string]any)
		pages, _ := server["pages"].(map[string]any)
		contact, _ := pages["contact"].(map[string]any)
		if _, ok := contact["captcha_secret_key"]; !ok {
			continue
		}
		delete(contact, "captcha_secret_key")
		if len(contact) == 0 {
			delete(pages, "contact")
		}
		if len(pages) == 0 {
			delete(server, "pages")
		}
		if len(server) == 0 {
			delete(document, "server")
		}
		encoded, err := marshalConfigYAML(document)
		if err != nil {
			return err
		}
		if err := writePrivateConfigAtomically(path, encoded); err != nil {
			return err
		}
	}
	return nil
}

func migrateRemoteLogCredentials(serverValues map[string]interface{}, mergedConfig map[string]any) bool {
	if mergedConfig == nil {
		return false
	}
	keys := []string{"bearer_token", "username", "password"}
	var credentialValues map[string]interface{}
	changed := false
	for _, key := range keys {
		path := []string{"server", "logs", "remote", "loki", "auth", key}
		value := configMapValue(mergedConfig, path...)
		if value == nil {
			continue
		}
		if credentialValues == nil {
			logs, _ := serverValues["logs"].(map[string]interface{})
			if logs == nil {
				logs = make(map[string]interface{})
			}
			remote, _ := logs["remote"].(map[string]interface{})
			if remote == nil {
				remote = make(map[string]interface{})
			}
			loki, _ := remote["loki"].(map[string]interface{})
			if loki == nil {
				loki = make(map[string]interface{})
			}
			credentialValues, _ = loki["auth"].(map[string]interface{})
			if credentialValues == nil {
				credentialValues = make(map[string]interface{})
			}
			loki["auth"] = credentialValues
			remote["loki"] = loki
			logs["remote"] = remote
			serverValues["logs"] = logs
		}
		if plaintext, ok := value.(string); ok && strings.TrimSpace(plaintext) != "" {
			if existing, _ := credentialValues[key].(string); strings.TrimSpace(existing) == "" {
				credentialValues[key] = plaintext
			}
			log.Printf("WARN: moved remote log credentials from server configuration to secrets.yml")
		} else {
			log.Printf("WARN: removed invalid inline remote log credential from server configuration")
		}
		removeConfigMapPath(mergedConfig, path...)
		changed = true
	}
	return changed
}

func removeRemoteLogCredentialsFromConfig(configDir string) error {
	files := []string{filepath.Join(configDir, "server.yml")}
	areaDir := configDropInDirectory(configDir)
	if entries, err := os.ReadDir(areaDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
				files = append(files, filepath.Join(areaDir, entry.Name()))
			}
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect configuration for remote log credentials: %w", err)
	}
	for _, path := range files {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect remote log configuration %s: %w", filepath.Base(path), err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read remote log configuration %s: %w", filepath.Base(path), err)
		}
		var document map[string]any
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse remote log configuration %s: %w", filepath.Base(path), err)
		}
		changed := false
		for _, key := range []string{"bearer_token", "username", "password"} {
			if configMapValue(document, "server", "logs", "remote", "loki", "auth", key) != nil {
				removeConfigMapPath(document, "server", "logs", "remote", "loki", "auth", key)
				changed = true
			}
		}
		if !changed {
			continue
		}
		encoded, err := marshalConfigYAML(document)
		if err != nil {
			return fmt.Errorf("encode remote log configuration %s: %w", filepath.Base(path), err)
		}
		if err := writePrivateConfigAtomically(path, encoded); err != nil {
			return fmt.Errorf("remove remote log credentials from %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

func loadSecretsForReload(path string, configuration ...map[string]any) (SecretsConfig, error) {
	var empty SecretsConfig
	info, err := os.Lstat(path)
	if err != nil {
		return empty, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return empty, fmt.Errorf("secrets file must be a regular file: %s", path)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return empty, fmt.Errorf("secure secrets file: %w", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return empty, err
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return empty, fmt.Errorf("%w: %v", errMalformedSecretsFile, err)
	}
	serverValues, _ := raw["server"].(map[string]any)
	token, _ := serverValues["token"].(string)
	security, _ := serverValues["security"].(map[string]any)
	key, _ := security["encryption_key"].(string)
	if strings.TrimSpace(token) == "" || strings.TrimSpace(key) == "" {
		return empty, errors.New("secrets file is missing an existing operator token or encryption key")
	}
	var merged map[string]any
	if len(configuration) > 0 {
		merged = configuration[0]
	}
	secrets, generated, err := loadSecrets(path, merged)
	if err != nil {
		return empty, err
	}
	if generated || secrets.GeneratedEncryptionKey {
		return empty, errors.New("secrets reload would require generating a new credential")
	}
	return secrets, nil
}

func randomOperatorToken() (string, error) {
	return randomPrefixedToken("adm_")
}

func randomPrefixedToken(prefix string) (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	var token strings.Builder
	token.WriteString(prefix)
	for token.Len() < len(prefix)+32 {
		var bytes [64]byte
		if _, err := rand.Read(bytes[:]); err != nil {
			return "", err
		}
		for _, value := range bytes {
			if value >= 248 {
				continue
			}
			token.WriteByte(alphabet[int(value)%len(alphabet)])
			if token.Len() == len(prefix)+32 {
				break
			}
		}
	}
	return token.String(), nil
}

func saveSecrets(path string, secrets SecretsConfig) (returnErr error) {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	data, err := marshalConfigYAML(secrets.Raw)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".secrets.yml-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) && returnErr == nil {
			returnErr = fmt.Errorf("remove temporary secrets file: %w", err)
		}
	}()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		if closeErr := dir.Close(); closeErr != nil {
			return fmt.Errorf("sync secrets directory: %w (close directory: %v)", err, closeErr)
		}
		return fmt.Errorf("sync secrets directory: %w", err)
	}
	if err := dir.Close(); err != nil {
		return fmt.Errorf("close secrets directory: %w", err)
	}
	return nil
}

func migrateConfigAreaFiles(configFile string) {
	migrateConfigAreaFilesWithWriter(configFile, writePrivateConfigAtomically)
}

func migrateConfigAreaFilesWithWriter(configFile string, writeAtomic func(string, []byte) error) {
	configDir := filepath.Dir(configFile)
	areaDir, err := resolveConfigDropInDirectory(configDir)
	if err != nil {
		log.Printf("WARN: configuration key migration was skipped: %v", err)
		return
	}
	files := []string{configFile}
	entries, err := os.ReadDir(areaDir)
	if err == nil {
		for _, entry := range entries {
			if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || (!strings.HasSuffix(entry.Name(), ".yml") && !strings.HasSuffix(entry.Name(), ".yaml")) {
				continue
			}
			files = append(files, filepath.Join(areaDir, entry.Name()))
		}
	} else if !os.IsNotExist(err) {
		log.Printf("WARN: configuration key migration was skipped: %v", err)
		return
	}
	documents := make(map[string]map[string]any)
	contents := make(map[string][]byte)
	for _, file := range files {
		data, readErr := os.ReadFile(file)
		if os.IsNotExist(readErr) {
			continue
		}
		if readErr != nil {
			log.Printf("WARN: cannot read configuration file %s for legacy-key migration: %v", file, readErr)
			continue
		}
		var document map[string]any
		if err := yaml.Unmarshal(data, &document); err != nil || document == nil {
			continue
		}
		if server, exists := document["server"]; exists {
			if _, ok := server.(map[string]any); !ok {
				continue
			}
		}
		documents[file], contents[file] = document, data
	}
	mergeDocuments := func(source map[string]map[string]any) map[string]any {
		merged := make(map[string]any)
		for _, file := range files {
			if document := source[file]; document != nil {
				mergeConfigMap(merged, document, nil)
			}
		}
		return merged
	}
	effective := mergeDocuments(documents)
	migrateLegacySettings(effective)
	for _, file := range files {
		document := documents[file]
		if document == nil {
			continue
		}
		candidate := cloneConfigMap(document)
		migrateLegacySettings(candidate)
		if reflect.DeepEqual(candidate, document) {
			continue
		}
		proposed := make(map[string]map[string]any, len(documents))
		for name, source := range documents {
			proposed[name] = source
		}
		proposed[file] = candidate
		proposedEffective := mergeDocuments(proposed)
		migrateLegacySettings(proposedEffective)
		if !reflect.DeepEqual(effective, proposedEffective) {
			log.Printf("WARN: legacy settings in %s were retained because migration would change the effective configuration", file)
			continue
		}
		oldValues, newValues := map[string]any{}, map[string]any{}
		flattenConfigValues(document, "", oldValues)
		flattenConfigValues(candidate, "", newValues)
		keys := make([]string, 0)
		for key, old := range oldValues {
			if next, ok := newValues[key]; !ok || !reflect.DeepEqual(old, next) {
				keys = append(keys, key)
			}
		}
		for key, next := range newValues {
			if old, ok := oldValues[key]; !ok || !reflect.DeepEqual(old, next) {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		if err := writeAtomic(file+".bak", contents[file]); err != nil {
			log.Printf("WARN: cannot back up legacy settings in %s: %v", file, err)
			continue
		}
		if err := updateYAMLFileKeysWithWriter(file, keys, newValues, writeAtomic); err != nil {
			log.Printf("WARN: cannot migrate legacy settings in %s: %v", file, err)
			continue
		}
		documents[file] = candidate
		effective = proposedEffective
	}
}

func mergeAreaMigrationValues(target, higher map[string]any) {
	for key, higherValue := range higher {
		targetValue, exists := target[key]
		if !exists {
			target[key] = cloneConfigValue(higherValue)
			continue
		}
		targetMap, targetIsMap := targetValue.(map[string]any)
		higherMap, higherIsMap := higherValue.(map[string]any)
		if targetIsMap && higherIsMap {
			mergeAreaMigrationValues(targetMap, higherMap)
			continue
		}
		target[key] = cloneConfigValue(higherValue)
	}
}

// Save saves configuration to file
func Save(cfg *ServerConfig) (returnErr error) {
	configDir := paths.ConfigDir()
	if err := secureConfigDir(); err != nil {
		return err
	}
	configFile := filepath.Join(configDir, "server.yml")
	if info, err := os.Lstat(configFile); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return fmt.Errorf("configuration file must be a regular file: %s", configFile)
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect configuration file %s: %w", configFile, err)
	}
	document, err := configDocument(cfg)
	if err != nil {
		return err
	}
	if cfg.raw != nil {
		raw := cloneConfigMap(cfg.raw)
		mergeConfigMap(raw, document, nil)
		document = raw
	}
	if serverValues, ok := document["server"].(map[string]any); ok {
		if databaseValues, ok := serverValues["database"].(map[string]any); ok {
			if cfg.Server.Database.URLReference {
				if endpoint, ok := configMapValue(cfg.raw, "server", "database", "url").(string); ok {
					databaseValues["url"] = endpoint
				}
			} else if endpoint, ok := databaseValues["url"].(string); ok && databaseURLHasCredential(endpoint) {
				delete(databaseValues, "url")
			}
			if cfg.Server.Database.TokenReference {
				if token, ok := configMapValue(cfg.raw, "server", "database", "token").(string); ok {
					databaseValues["token"] = token
				}
			}
		}
		if cacheValues, ok := serverValues["cache"].(map[string]any); ok {
			if cfg.Server.Cache.URLReference {
				if endpoint, ok := configMapValue(cfg.raw, "server", "cache", "url").(string); ok {
					cacheValues["url"] = endpoint
				}
			} else if endpoint, ok := cacheValues["url"].(string); ok && databaseURLHasCredential(endpoint) {
				delete(cacheValues, "url")
			}
			if cfg.Server.Cache.PasswordReference {
				if password, ok := configMapValue(cfg.raw, "server", "cache", "password").(string); ok {
					cacheValues["password"] = password
				}
			} else {
				delete(cacheValues, "password")
			}
		}
	}
	if _, err := os.Lstat(configFile); os.IsNotExist(err) {
		defaults, err := configDocument(defaultConfig())
		if err != nil {
			return err
		}
		if err := saveChangedConfigValues(configDir, defaults, document, nil); err != nil {
			return err
		}
		if _, err := os.Lstat(configFile); os.IsNotExist(err) {
			return writePrivateConfigAtomically(configFile, []byte("{}\n"))
		}
		return nil
	}
	if cfg.raw == nil {
		defaults, err := configDocument(defaultConfig())
		if err != nil {
			return err
		}
		if err := saveChangedConfigValues(configDir, defaults, document, nil); err != nil {
			return err
		}
		if _, err := os.Lstat(configFile); os.IsNotExist(err) {
			return writePrivateConfigAtomically(configFile, []byte("{}\n"))
		}
		return err
	}
	return saveChangedConfigValues(configDir, cfg.raw, document, cfg.configSources)
}

func saveChangedConfigValues(configDir string, previous, next map[string]any, sources map[string]string) error {
	oldValues, newValues := map[string]any{}, map[string]any{}
	flattenConfigValues(previous, "", oldValues)
	flattenConfigValues(next, "", newValues)
	updates := make(map[string][]string)
	keys := make([]string, 0, len(newValues)+len(oldValues))
	for key, value := range newValues {
		if old, ok := oldValues[key]; !ok || !reflect.DeepEqual(old, value) {
			keys = append(keys, key)
		}
	}
	for key := range oldValues {
		if _, ok := newValues[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		file := sources[key]
		if file == "" {
			file = filepath.Join(configDir, "server.yml")
		}
		updates[file] = append(updates[file], key)
	}
	for file, changed := range updates {
		if err := updateYAMLFileKeys(file, changed, newValues); err != nil {
			return err
		}
	}
	return nil
}

func updateYAMLFileKeys(file string, keys []string, values map[string]any) error {
	return updateYAMLFileKeysWithWriter(file, keys, values, writePrivateConfigAtomically)
}

func updateYAMLFileKeysWithWriter(file string, keys []string, values map[string]any, writeAtomic func(string, []byte) error) error {
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(file); err == nil {
		info, statErr := os.Stat(file)
		if statErr != nil {
			return statErr
		}
		if info.Mode().Perm()&0222 == 0 {
			return fmt.Errorf("configuration file %s is read-only", filepath.Base(file))
		}
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse configuration file %s: %w", filepath.Base(file), err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read configuration file %s: %w", filepath.Base(file), err)
	}
	directoryInfo, err := os.Stat(filepath.Dir(file))
	if err != nil {
		return err
	}
	if directoryInfo.Mode().Perm()&0222 == 0 {
		return fmt.Errorf("configuration directory for %s is read-only", filepath.Base(file))
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("configuration file %s must contain a mapping", filepath.Base(file))
	}
	for _, key := range keys {
		path := strings.Split(key, ".")
		value, exists := values[key]
		if err := setYAMLNodePath(root.Content[0], path, value, exists); err != nil {
			return fmt.Errorf("update %s in %s: %w", key, filepath.Base(file), err)
		}
	}
	encoded, err := yaml.Marshal(root.Content[0])
	if err != nil {
		return err
	}
	return writeAtomic(file, encoded)
}

func setYAMLNodePath(parent *yaml.Node, path []string, value any, exists bool) error {
	if len(path) == 0 || parent.Kind != yaml.MappingNode {
		return errors.New("expected a mapping")
	}
	for i := 0; i < len(parent.Content); i += 2 {
		if parent.Content[i].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			if !exists {
				parent.Content = append(parent.Content[:i], parent.Content[i+2:]...)
				return nil
			}
			encoded, err := yaml.Marshal(value)
			if err != nil {
				return err
			}
			var replacement yaml.Node
			if err := yaml.Unmarshal(encoded, &replacement); err != nil {
				return err
			}
			updated := replacement.Content[0]
			updated.HeadComment, updated.LineComment, updated.FootComment = parent.Content[i+1].HeadComment, parent.Content[i+1].LineComment, parent.Content[i+1].FootComment
			parent.Content[i+1] = updated
			return nil
		}
		return setYAMLNodePath(parent.Content[i+1], path[1:], value, exists)
	}
	if !exists {
		return nil
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[0]}
	valueNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	parent.Content = append(parent.Content, keyNode, valueNode)
	if len(path) == 1 {
		encoded, err := yaml.Marshal(value)
		if err != nil {
			return err
		}
		var replacement yaml.Node
		if err := yaml.Unmarshal(encoded, &replacement); err != nil {
			return err
		}
		parent.Content[len(parent.Content)-1] = replacement.Content[0]
		return nil
	}
	return setYAMLNodePath(valueNode, path[1:], value, exists)
}

// SaveDatabaseSettings restores the selected node's database connection after
// importing another node's configuration files.
func SaveDatabaseSettings(cfg *ServerConfig, database DatabaseConfig) error {
	if cfg == nil {
		return errors.New("database configuration is unavailable")
	}
	database.URLReference = false
	database.TokenReference = false
	cfg.Server.Database = database
	if err := Save(cfg); err != nil {
		return err
	}
	path := filepath.Join(paths.ConfigDir(), "secrets.yml")
	secrets, err := loadSecretsForReload(path)
	if err != nil {
		return err
	}
	databaseSecrets := ensureConfigMapPath(secrets.Raw, "server", "database")
	if databaseURLHasCredential(database.URL) {
		databaseSecrets["url"] = database.URL
	} else {
		removeConfigMapPath(secrets.Raw, "server", "database", "url")
	}
	if strings.TrimSpace(database.Token) != "" {
		databaseSecrets["token"] = database.Token
	} else {
		removeConfigMapPath(secrets.Raw, "server", "database", "token")
	}
	return saveSecrets(path, secrets)
}

// SaveUpdateBranch updates only the server.update.branch drop-in value.
func SaveUpdateBranch(branch string) error {
	branch = strings.ToLower(strings.TrimSpace(branch))
	switch branch {
	case "stable", "beta":
	case "devel", "daily", "rolling", "dev", "development":
		branch = "devel"
	default:
		return fmt.Errorf("unsupported update channel %q", branch)
	}
	return saveMaintenanceValue("update", "branch", branch)
}

// SaveServerMode updates only server.mode in server.yml; see AI.md PART 8.
func SaveServerMode(mode string) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "production", "development", "debug":
	default:
		return fmt.Errorf("unsupported server mode %q", mode)
	}
	cfg, err := LoadFromFiles()
	if err != nil {
		return err
	}
	file := cfg.configSources["server.mode"]
	if file == "" {
		file = filepath.Join(paths.ConfigDir(), "server.yml")
	}
	return updateYAMLFileKeys(file, []string{"server.mode"}, map[string]any{"server.mode": mode})
}

func saveMaintenanceValue(section, key string, value any) error {
	if section == "" {
		return saveMaintenancePath([]string{key}, value)
	}
	return saveMaintenancePath([]string{section, key}, value)
}

var schedulerTaskIDPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func SaveSchedulerTaskEnabled(taskID string, enabled bool) error {
	if !schedulerTaskIDPattern.MatchString(taskID) {
		return errors.New("scheduler task ID is invalid")
	}
	return saveMaintenancePath([]string{"scheduler", "tasks", taskID, "enabled"}, enabled)
}

func saveMaintenancePath(path []string, value any) error {
	if len(path) == 0 {
		return errors.New("maintenance configuration path is required")
	}
	cfg, err := LoadFromFiles()
	if err != nil {
		return err
	}
	key := strings.Join(append([]string{"server"}, path...), ".")
	file := cfg.configSources[key]
	if file == "" {
		file = filepath.Join(paths.ConfigDir(), "server.yml")
	}
	values := map[string]any{key: value}
	return updateYAMLFileKeys(file, []string{key}, values)
}

func secureConfigDir() error {
	configDir := paths.ConfigDir()
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return fmt.Errorf("create configuration directory %s: %w", configDir, err)
	}
	info, err := os.Lstat(configDir)
	if err != nil {
		return fmt.Errorf("inspect configuration directory %s: %w", configDir, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("configuration path %s must be a real directory", configDir)
	}
	return secureConfigPath(configDir, 0700)
}

func secureConfigPath(path string, mode os.FileMode) error {
	if err := os.Chmod(path, mode); err == nil {
		return nil
	} else {
		info, statErr := os.Stat(path)
		if statErr != nil {
			return fmt.Errorf("secure configuration path %s: %w", path, errors.Join(err, statErr))
		}
		if info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("configuration path %s is group or world writable and cannot be secured: %w", path, err)
		}
		log.Printf("WARN: cannot set private permissions on read-only configuration path %s; using its safe existing mode", path)
		return nil
	}
}
