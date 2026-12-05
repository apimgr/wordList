package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	_ "time/tzdata"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/backup"
	"github.com/apimgr/wordList/src/blocklist"
	commonformat "github.com/apimgr/wordList/src/common/format"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/common/output"
	shellintegration "github.com/apimgr/wordList/src/common/shell"
	"github.com/apimgr/wordList/src/common/version"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/cve"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/geoip"
	i2pservice "github.com/apimgr/wordList/src/i2p"
	"github.com/apimgr/wordList/src/maintenance"
	"github.com/apimgr/wordList/src/metrics"
	"github.com/apimgr/wordList/src/mode"
	"github.com/apimgr/wordList/src/paths"
	openpgp "github.com/apimgr/wordList/src/pgp"
	"github.com/apimgr/wordList/src/privilege"
	"github.com/apimgr/wordList/src/remotelog"
	"github.com/apimgr/wordList/src/scheduler"
	"github.com/apimgr/wordList/src/server"
	serverbanner "github.com/apimgr/wordList/src/server/banner"
	sslmanager "github.com/apimgr/wordList/src/ssl"
	svcmgr "github.com/apimgr/wordList/src/svcmgr"
	torservice "github.com/apimgr/wordList/src/tor"
	"github.com/apimgr/wordList/src/update"
	"github.com/apimgr/wordList/src/words"
)

const overlayStartupWait = 5 * time.Second
const overlayStartupPollInterval = 100 * time.Millisecond

var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
)

type blocklistCacheSummary struct {
	Sources    []map[string]any `json:"sources"`
	TotalRules int              `json:"total_rules"`
}

func warmRuntimeMetadata(ctx context.Context, cache metadataCacheStore, blocklists *blocklist.Manager, geoIPManager *geoip.Manager) {
	if cache == nil {
		return
	}
	blocklistSummary := blocklistCacheSummary{Sources: make([]map[string]any, 0)}
	if blocklists != nil {
		for _, status := range blocklists.Status() {
			blocklistSummary.Sources = append(blocklistSummary.Sources, map[string]any{
				"id": status.ID, "rule_count": status.Count, "updated_at": status.UpdatedAt.UTC().Format(time.RFC3339),
			})
			blocklistSummary.TotalRules += status.Count
		}
	}
	if err := cache.SetMetadata(ctx, "security:blocklist", blocklistSummary, time.Hour); err != nil {
		log.Printf("WARN: blocklist cache summary could not be refreshed")
	}
	geoDatabases := make([]geoip.DatabaseInfo, 0)
	if geoIPManager != nil {
		var err error
		geoDatabases, err = geoIPManager.DatabaseInfo()
		if err != nil {
			log.Printf("WARN: GeoIP cache metadata could not be read")
			return
		}
	}
	if err := cache.SetMetadata(ctx, "geoip:info", map[string]any{"databases": geoDatabases}, 7*24*time.Hour); err != nil {
		log.Printf("WARN: GeoIP cache metadata could not be refreshed")
	}
}

type installedUpdateNotice struct {
	PreviousVersion string `json:"previous_version"`
	NewVersion      string `json:"new_version"`
}

const installedUpdateNoticeFile = ".wordList-update-installed.json"

func writeInstalledUpdateNotice(dataDir, previousVersion, newVersion string) error {
	if strings.TrimSpace(previousVersion) == "" || strings.TrimSpace(newVersion) == "" {
		return errors.New("update versions are required")
	}
	data, err := json.Marshal(installedUpdateNotice{PreviousVersion: previousVersion, NewVersion: newVersion})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dataDir, ".wordList-update-installed-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, filepath.Join(dataDir, installedUpdateNoticeFile))
}

func consumeInstalledUpdateNotice(dataDir string) (*installedUpdateNotice, error) {
	path := filepath.Join(dataDir, installedUpdateNoticeFile)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("installed update notice must be a private regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil {
		return nil, err
	}
	var notice installedUpdateNotice
	if err := json.Unmarshal(data, &notice); err != nil || notice.PreviousVersion == "" || notice.NewVersion == "" {
		return nil, errors.New("installed update notice is invalid")
	}
	return &notice, nil
}

func sendInstalledUpdateNotice(cfg *config.ServerConfig, mailer *email.Manager, startedElevated bool, dataDir string) {
	notice, err := consumeInstalledUpdateNotice(dataDir)
	if err != nil {
		log.Printf("WARN: installed update notice could not be consumed: %v", err)
		return
	}
	if notice == nil {
		return
	}
	server.RecordAudit(audit.Event{
		Event: "server.updated", Category: "server", Severity: "info",
		Actor: audit.Actor{Type: "system"}, Result: "success",
		Details: map[string]any{"old_version": notice.PreviousVersion, "new_version": notice.NewVersion},
	})
	enqueueAdminWebhook(context.Background(), "update.installed", "Update installed", "An application update was installed successfully.", "info")
	if cfg == nil || !startedElevated || runtime.GOOS == "windows" {
		return
	}
	cfg.ReadLock()
	enabled := cfg.Server.Update.AutoInstall && cfg.Server.Notifications.Email.Events.UpdateInstalled
	cfg.ReadUnlock()
	if enabled {
		sendOperatorEmail(cfg, mailer, true, "update_installed", map[string]string{
			"previous_version": notice.PreviousVersion,
			"new_version":      notice.NewVersion,
			"version":          notice.NewVersion,
		})
	}
}

func commandHelp(args []string, commands ...string) (string, bool) {
	for index := 0; index+1 < len(args); index++ {
		next := args[index+1]
		if next != "--help" && next != "-h" && next != "help" {
			continue
		}
		for _, command := range commands {
			if args[index] == "--"+command {
				return command, true
			}
		}
	}
	return "", false
}

func configuredSSLDomains(cfg *config.ServerConfig) []string {
	if cfg == nil {
		return nil
	}
	cfg.ReadLock()
	explicit := append([]string(nil), cfg.Server.SSL.LetsEncrypt.Domains...)
	cfg.ReadUnlock()
	if len(explicit) > 0 {
		return uniqueSSLDomains(explicit)
	}
	domains := make([]string, 0, 4)
	if fqdn := smtpDetectionFQDN(cfg); fqdn != "" {
		domains = append(domains, fqdn)
	}
	for _, value := range strings.Split(os.Getenv("DOMAIN"), ",") {
		if value = strings.TrimSpace(value); value != "" {
			domains = append(domains, value)
		}
	}
	return uniqueSSLDomains(domains)
}

func uniqueSSLDomains(values []string) []string {
	domains := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		domain := strings.TrimSpace(value)
		if domain == "" {
			continue
		}
		key := strings.ToLower(strings.TrimSuffix(domain, "."))
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		domains = append(domains, domain)
	}
	return domains
}

func publicInterfaceAddress(ipv6 bool) string {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, address := range addresses {
		prefix, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		ip := prefix.IP
		if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			continue
		}
		if ipv6 && ip.To4() == nil {
			return ip.String()
		}
		if !ipv6 && ip.To4() != nil {
			return ip.String()
		}
	}
	return ""
}

func publicLEDomains(ctx context.Context, domains []string) []string {
	public := make([]string, 0, len(domains))
	for _, candidate := range domains {
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(candidate), "."))
		labels := strings.Split(domain, ".")
		if net.ParseIP(domain) != nil || len(labels) < 2 || len(labels[len(labels)-1]) < 2 || hasNonPublicHostnameSuffix(domain) {
			log.Printf("WARN: skipping Let's Encrypt for invalid public hostname %q", candidate)
			continue
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addresses, err := net.DefaultResolver.LookupIPAddr(lookupCtx, domain)
		cancel()
		if err != nil || len(addresses) == 0 {
			log.Printf("WARN: skipping Let's Encrypt for hostname %q that is not publicly resolvable", candidate)
			continue
		}
		resolvedPublic := false
		for _, address := range addresses {
			ip := address.IP
			if ip != nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast() {
				resolvedPublic = true
				break
			}
		}
		if !resolvedPublic {
			log.Printf("WARN: skipping Let's Encrypt for hostname %q without a public address", candidate)
			continue
		}
		public = append(public, domain)
	}
	return public
}

func hasNonPublicHostnameSuffix(domain string) bool {
	for _, suffix := range []string{".onion", ".i2p", ".exit", ".local", ".localhost", ".test", ".example", ".invalid", ".lan", ".internal", ".home", ".localdomain", ".home.arpa", ".intranet", ".corp", ".private"} {
		if strings.HasSuffix(domain, suffix) {
			return true
		}
	}
	return false
}

func acmeConfig(cfg *config.ServerConfig, configDir string) sslmanager.ACMEConfig {
	settings := cfg.Server.SSL.LetsEncrypt
	return sslmanager.ACMEConfig{ConfigDir: filepath.Join(configDir, "ssl", "letsencrypt"), Email: settings.Email, Challenge: settings.Challenge, Staging: settings.Staging, DNSProvider: settings.DNSProvider, DNSCredentials: cloneCredentials(settings.DNSCredentials)}
}

func cloneCredentials(credentials map[string]string) map[string]string {
	result := make(map[string]string, len(credentials))
	for key, value := range credentials {
		result[key] = value
	}
	return result
}

func dnsCredentialsFingerprint(cfg *config.ServerConfig) string {
	if cfg == nil {
		return ""
	}
	cfg.ReadLock()
	provider := cfg.Server.SSL.LetsEncrypt.DNSProvider
	credentials := cloneCredentials(cfg.Server.SSL.LetsEncrypt.DNSCredentials)
	cfg.ReadUnlock()
	keys := make([]string, 0, len(credentials))
	for key := range credentials {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	hasher := sha256.New()
	_, _ = fmt.Fprintf(hasher, "%s\x00", provider)
	for _, key := range keys {
		_, _ = fmt.Fprintf(hasher, "%s\x00%s\x00", key, credentials[key])
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func syncDNSValidationFingerprint(ctx context.Context, store *database.Store, cfg *config.ServerConfig) error {
	if store == nil || cfg == nil {
		return errors.New("DNS validation state is unavailable")
	}
	fingerprint := dnsCredentialsFingerprint(cfg)
	previous, err := store.AppSecret(ctx, "dns_credentials_fingerprint")
	if err != nil {
		return err
	}
	if previous != fingerprint {
		if err := store.DeleteAppSecret(ctx, "dns_validated_at"); err != nil {
			return err
		}
	}
	return store.SetAppSecret(ctx, "dns_credentials_fingerprint", fingerprint)
}

func renewCertificates(ctx context.Context, lifecycle *sslmanager.Lifecycle, issuer *sslmanager.ACMEIssuer, cfg *config.ServerConfig, store *database.Store, mailer *email.Manager) error {
	if lifecycle == nil {
		return nil
	}
	if err := lifecycle.SetDomains(configuredSSLDomains(cfg)); err != nil {
		return fmt.Errorf("apply SSL certificate domains: %w", err)
	}
	inspected := lifecycle.Inspect()
	if issuer == nil {
		return auditExpiredCertificates(ctx, inspected, store)
	}
	if err := auditExpiredCertificates(ctx, inspected, store); err != nil {
		return err
	}
	before := make(map[string]sslmanager.CertificateStatus)
	for _, status := range inspected {
		before[status.Domain] = status
	}
	var firstErr error
	statuses := lifecycle.RenewDue(ctx, issuer)
	for _, status := range statuses {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := auditExpiredCertificates(ctx, []sslmanager.CertificateStatus{status}, store); err != nil {
			return err
		}
		previous := before[status.Domain]
		cfg.ReadLock()
		events := cfg.Server.Notifications.Email.Events
		challenge := cfg.Server.SSL.LetsEncrypt.Challenge
		cfg.ReadUnlock()
		logExpiry, urgentExpiry := sslExpiryNotice(status.DaysLeft)
		if status.Valid && logExpiry {
			log.Printf("WARN: SSL certificate expiring domain=%q days_left=%d expires_at=%q", status.Domain, status.DaysLeft, status.ExpiresAt.Format(time.RFC3339))
		}
		if status.Valid && urgentExpiry {
			webhookKey := fmt.Sprintf("ssl.webhook.expiring.%s.%s.%d", status.Domain, status.ExpiresAt.UTC().Format("2006-01-02"), status.DaysLeft)
			webhookQueued := false
			if store != nil {
				value, err := store.AppSecret(ctx, webhookKey)
				if err != nil {
					log.Printf("WARN: unable to read SSL expiry webhook state domain=%q", status.Domain)
				} else {
					webhookQueued = value == "sent"
				}
			}
			if !webhookQueued && enqueueAdminWebhook(ctx, "ssl.expiring", "SSL certificate expiring", "A server SSL certificate is approaching its expiration date.", "critical") && store != nil {
				if err := store.SetAppSecret(ctx, webhookKey, "sent"); err != nil {
					log.Printf("WARN: unable to persist SSL expiry webhook state domain=%q", status.Domain)
				}
			}
			key := fmt.Sprintf("ssl.expiring.%s.%s.%d", status.Domain, status.ExpiresAt.UTC().Format("2006-01-02"), status.DaysLeft)
			alreadySent := false
			if store != nil {
				value, err := store.AppSecret(ctx, key)
				if err != nil {
					log.Printf("WARN: unable to read SSL expiry notification state domain=%q", status.Domain)
				} else {
					alreadySent = value == "sent"
				}
			}
			if !alreadySent {
				if events.SSLExpiring {
					delivered := sendOperatorEmailContext(ctx, cfg, mailer, true, "ssl_expiring", sslEmailValues(cfg, status.Domain, status.DaysLeft, status.ExpiresAt, ""))
					if delivered && store != nil {
						if err := store.SetAppSecret(ctx, key, "sent"); err != nil {
							log.Printf("WARN: unable to persist SSL expiry notification state domain=%q", status.Domain)
						}
					}
				}
			}
		}
		if !previous.RenewalDue {
			continue
		}
		if status.Error != "" {
			enqueueAdminWebhook(ctx, "ssl.renewal_failed", "SSL renewal failed", "The server could not renew an SSL certificate.", "critical")
			if events.SSLRenewalFailed {
				sendOperatorEmailContext(ctx, cfg, mailer, true, "ssl_renewal_failed", sslEmailValues(cfg, status.Domain, previous.DaysLeft, previous.ExpiresAt, "certificate issuance failed"))
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("SSL renewal failed for %s", status.Domain)
			}
			continue
		}
		recordSSLUpdated(status)
		enqueueAdminWebhook(ctx, "ssl.renewed", "SSL certificate renewed", "A server SSL certificate was renewed successfully.", "info")
		if events.SSLRenewed {
			sendOperatorEmailContext(ctx, cfg, mailer, true, "ssl_renewed", sslEmailValues(cfg, status.Domain, status.DaysLeft, status.ExpiresAt, ""))
		}
		if strings.EqualFold(challenge, "dns-01") {
			if err := store.SetAppSecret(ctx, "dns_validated_at", time.Now().UTC().Format(time.RFC3339Nano)); err != nil && firstErr == nil {
				firstErr = errors.New("unable to persist DNS validation state")
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return firstErr
}

func recordSSLUpdated(status sslmanager.CertificateStatus) {
	server.RecordAudit(audit.Event{
		Event: "config.ssl_updated", Category: "configuration", Severity: "info",
		Actor: audit.Actor{Type: "system"}, Result: "success", Source: "scheduler",
		Details: map[string]any{"subject": status.Subject, "expires_at": status.ExpiresAt.UTC().Format(time.RFC3339)},
	})
}

func auditExpiredCertificates(ctx context.Context, statuses []sslmanager.CertificateStatus, store *database.Store) error {
	for _, status := range statuses {
		if err := ctx.Err(); err != nil {
			return err
		}
		key := "ssl.expired." + status.Domain
		if status.Error == "certificate is expired" {
			if store == nil {
				continue
			}
			reported, err := store.AppSecret(ctx, key)
			if err != nil {
				log.Printf("WARN: unable to read SSL expiration audit state domain=%q", status.Domain)
			}
			if reported == "reported" {
				continue
			}
			server.RecordAudit(audit.Event{
				Event: "config.ssl_expired", Category: "configuration", Severity: "error",
				Actor: audit.Actor{Type: "system"}, Result: "failure", Source: "scheduler",
				Details: map[string]any{"domain": status.Domain},
			})
			if err := store.SetAppSecret(ctx, key, "reported"); err != nil {
				log.Printf("WARN: unable to persist SSL expiration audit state domain=%q", status.Domain)
			}
			continue
		}
		if status.Valid && store != nil {
			if err := store.DeleteAppSecret(ctx, key); err != nil {
				log.Printf("WARN: unable to clear SSL expiration audit state domain=%q", status.Domain)
			}
		}
	}
	return nil
}

func sslExpiryNotice(days int) (logWarning, emailWarning bool) {
	switch days {
	case 30, 14:
		return true, false
	case 7, 3, 1:
		return true, true
	default:
		return false, false
	}
}

func sslEmailValues(cfg *config.ServerConfig, domain string, days int, expires time.Time, failure string) map[string]string {
	now := time.Now().UTC()
	cfg.ReadLock()
	appURL := server.BuildURL(nil, "")
	cfg.ReadUnlock()
	applicationFQDN := ""
	if parsed, err := url.Parse(appURL); err == nil {
		applicationFQDN = parsed.Hostname()
	}
	nextRetry := sslNextRetry(cfg, now)
	return map[string]string{
		"fqdn": applicationFQDN, "certificate_domain": domain,
		"expires_in": strconv.Itoa(days), "expiry_date": expires.UTC().Format(time.RFC3339),
		"valid_until": expires.UTC().Format(time.RFC3339), "timestamp": now.Format(time.RFC3339),
		"next_retry": nextRetry.Format(time.RFC3339), "error": failure,
	}
}

func sslNextRetry(cfg *config.ServerConfig, now time.Time) time.Time {
	cfg.ReadLock()
	task := cfg.Server.Scheduler.Tasks["ssl_renewal"]
	timezone := strings.TrimSpace(cfg.Server.Scheduler.Timezone)
	cfg.ReadUnlock()
	location := time.UTC
	if timezone != "" {
		if configured, err := time.LoadLocation(timezone); err == nil {
			location = configured
		}
	}
	if task.RetryOnFail {
		delay, err := time.ParseDuration(task.RetryDelay)
		if err != nil || delay <= 0 {
			delay = 5 * time.Minute
		}
		return now.Add(delay).UTC()
	}
	schedule := schedulerTaskSchedule(cfg, "ssl_renewal", "0 3 * * *")
	nextRetry, _ := scheduler.NextRun(schedule, location, now)
	if nextRetry.IsZero() {
		nextRetry = now.Add(24 * time.Hour)
	}
	return nextRetry.UTC()
}

func listenerPort(listener net.Listener) int {
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return 0
	}
	value, _ := strconv.Atoi(port)
	return value
}

func serverTLSConfig(cfg *config.ServerConfig, domains []string, lifecycle *sslmanager.Lifecycle, issuer *sslmanager.ACMEIssuer) (*tls.Config, error) {
	minimum := uint16(tls.VersionTLS12)
	if strings.EqualFold(strings.TrimSpace(cfg.Server.SSL.MinVersion), "TLS1.3") {
		minimum = tls.VersionTLS13
	}
	result := &tls.Config{MinVersion: minimum}
	if certPath, keyPath := strings.TrimSpace(cfg.Server.SSL.Cert), strings.TrimSpace(cfg.Server.SSL.Key); certPath != "" && keyPath != "" {
		pair, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load configured TLS certificate: %w", err)
		}
		result.Certificates = []tls.Certificate{pair}
	}
	if len(result.Certificates) == 0 && lifecycle != nil {
		for _, status := range lifecycle.Inspect() {
			if !status.Valid || status.Certificate == "" {
				continue
			}
			keyPath := filepath.Join(filepath.Dir(status.Certificate), "privkey.pem")
			if filepath.Base(status.Certificate) == "cert.pem" {
				keyPath = filepath.Join(filepath.Dir(status.Certificate), "key.pem")
			}
			pair, err := tls.LoadX509KeyPair(status.Certificate, keyPath)
			if err == nil {
				result.Certificates = []tls.Certificate{pair}
				break
			}
		}
	}
	if len(result.Certificates) == 0 && lifecycle != nil {
		result.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			for _, status := range lifecycle.Inspect() {
				if !status.Valid || status.Certificate == "" || hello != nil && hello.ServerName != "" && !strings.EqualFold(hello.ServerName, status.Domain) {
					continue
				}
				keyPath := filepath.Join(filepath.Dir(status.Certificate), "privkey.pem")
				if filepath.Base(status.Certificate) == "cert.pem" {
					keyPath = filepath.Join(filepath.Dir(status.Certificate), "key.pem")
				}
				pair, err := tls.LoadX509KeyPair(status.Certificate, keyPath)
				if err == nil {
					return &pair, nil
				}
			}
			return nil, errors.New("HTTPS certificate is not currently available")
		}
	}
	if len(result.Certificates) == 0 && result.GetCertificate == nil {
		return nil, errors.New("HTTPS listener has no valid certificate")
	}
	if issuer != nil {
		result = issuer.TLSConfig(result)
	}
	return result, nil
}

func normalizeServiceArgs(args []string) []string {
	return append([]string(nil), args...)
}

func normalizeCommandArgs(args []string) []string {
	result := normalizeServiceArgs(args)
	for index, arg := range result {
		if arg != "--update" {
			continue
		}
		if index+1 == len(result) || strings.HasPrefix(result[index+1], "-") && result[index+1] != "--help" && result[index+1] != "-h" {
			result[index] = "--update=yes"
		}
		break
	}
	return result
}

func schedulerTaskEnabled(cfg *config.ServerConfig, name string, fallback bool) bool {
	cfg.ReadLock()
	task, ok := cfg.Server.Scheduler.Tasks[name]
	cfg.ReadUnlock()
	if !ok {
		return fallback
	}
	return task.Enabled
}

func smtpConfigFrom(cfg *config.ServerConfig) email.Config {
	cfg.ReadLock()
	settings := cfg.Server.Notifications.Email
	cfg.ReadUnlock()
	return email.Config{
		Host: settings.SMTP.Host, Port: settings.SMTP.Port,
		Username: settings.SMTP.Username, Password: settings.SMTP.Password,
		TLS: email.TLSMode(settings.SMTP.TLS),
	}
}

func smtpDetectionFQDN(cfg *config.ServerConfig) string {
	if cfg == nil {
		return ""
	}
	cfg.ReadLock()
	publicURL := server.BuildURL(nil, "")
	cfg.ReadUnlock()
	parsed, err := url.Parse(publicURL)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func reconfigureEmail(ctx context.Context, manager *email.Manager, settings email.Config) error {
	if ctx == nil {
		return errors.New("email configuration context is required")
	}
	checkContext, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return manager.Reconfigure(checkContext, settings)
}

func schedulerTaskSchedule(cfg *config.ServerConfig, name, fallback string) string {
	cfg.ReadLock()
	task, ok := cfg.Server.Scheduler.Tasks[name]
	cfg.ReadUnlock()
	if !ok || strings.TrimSpace(task.Schedule) == "" {
		return fallback
	}
	return task.Schedule
}

func configureSchedulerRetries(tasks *scheduler.Scheduler, cfg *config.ServerConfig) {
	cfg.ReadLock()
	settings := make(map[string]config.SchedulerTaskConfig, len(cfg.Server.Scheduler.Tasks))
	for name, task := range cfg.Server.Scheduler.Tasks {
		settings[name] = task
	}
	cfg.ReadUnlock()
	for _, task := range tasks.GetTasks() {
		setting, ok := settings[task.Name]
		if !ok {
			continue
		}
		timeout, timeoutErr := time.ParseDuration(setting.Timeout)
		if timeoutErr == nil && timeout > 0 {
			if err := tasks.SetTaskTimeout(task.Name, timeout); err != nil {
				log.Printf("scheduler task timeout configuration failed task=%q error=%q", task.Name, err)
			}
		}
		delay, err := time.ParseDuration(setting.RetryDelay)
		if err != nil || delay <= 0 {
			delay = 5 * time.Minute
		}
		if err := tasks.SetTaskRetryPolicy(task.Name, setting.RetryOnFail, delay); err != nil {
			log.Printf("scheduler retry policy configuration failed task=%q error=%q", task.Name, err)
		}
	}
}

func torServiceConfig(cfg *config.ServerConfig) torservice.Config {
	cfg.ReadLock()
	settings := cfg.Server.Tor
	cfg.ReadUnlock()
	return torservice.Config{
		Binary: settings.Binary, Expose: settings.Expose, ContactEmail: settings.ContactEmail,
		UseNetwork: settings.UseNetwork, MaxCircuits: settings.MaxCircuits,
		StartupTimeout:   time.Duration(settings.StartupTimeout) * time.Second,
		CircuitTimeout:   time.Duration(settings.CircuitTimeout) * time.Second,
		BootstrapTimeout: time.Duration(settings.BootstrapTimeout) * time.Second,
		SafeLogging:      settings.SafeLogging, MaxStreamsPerCircuit: settings.MaxStreamsPerCircuit,
		CloseCircuitOnStreamLimit: settings.CloseCircuitOnStreamLimit, BandwidthRate: settings.BandwidthRate,
		BandwidthBurst: settings.BandwidthBurst, MaxMonthlyBandwidth: settings.MaxMonthlyBandwidth,
		NumIntroPoints: settings.NumIntroPoints, VirtualPort: settings.VirtualPort,
	}
}

func i2pServiceConfig(cfg *config.ServerConfig) i2pservice.Config {
	cfg.ReadLock()
	settings := cfg.Server.I2P
	cfg.ReadUnlock()
	return i2pservice.Config{
		Enabled: settings.Enabled, Expose: settings.Expose, Binary: settings.Binary,
		SAMAddress: settings.SAMAddress, VirtualPort: settings.VirtualPort,
		InboundLength: settings.InboundLength, OutboundLength: settings.OutboundLength,
		InboundQuantity: settings.InboundQuantity, OutboundQuantity: settings.OutboundQuantity,
		SignatureType:    settings.SignatureType,
		BootstrapTimeout: time.Duration(settings.BootstrapTimeout) * time.Second,
	}
}

func disableUnpersistedTaskWhenConfiguredOff(tasks *scheduler.Scheduler, cfg *config.ServerConfig, name string, fallback bool) {
	for _, task := range tasks.GetTasks() {
		if task.Name == name && !task.Persisted && !schedulerTaskEnabled(cfg, name, fallback) {
			tasks.DisableTask(name)
			return
		}
	}
}

func applyDebugSettings(cfg *config.ServerConfig) {
	if cfg == nil {
		return
	}
	cfg.ReadLock()
	settings := cfg.Server.Debug
	cfg.ReadUnlock()
	mode.ConfigureDebugLogging(settings.LogQueries, settings.LogCache)
	if mode.IsDebugEnabled() {
		runtime.SetBlockProfileRate(settings.BlockProfileRate)
		runtime.SetMutexProfileFraction(settings.MutexProfileFraction)
		return
	}
	runtime.SetBlockProfileRate(0)
	runtime.SetMutexProfileFraction(0)
}

func applySchedulerTaskEnablement(tasks *scheduler.Scheduler, cfg *config.ServerConfig) {
	if tasks == nil || cfg == nil {
		return
	}
	mandatory := map[string]bool{
		"health_probe": true, "healthcheck_self": true, "keyserver_retry": true,
		"ssl_renewal": true, "token_cleanup": true, "security_cleanup": true,
		"ip_block_cleanup": true, "log_rotation": true, "notification_queue": true,
		"tor_health": true, "i2p_health": true,
	}
	cfg.ReadLock()
	settings := make(map[string]config.SchedulerTaskConfig, len(cfg.Server.Scheduler.Tasks))
	timezone := cfg.Server.Scheduler.Timezone
	catchUpWindow := cfg.Server.Scheduler.CatchUpDuration
	for name, setting := range cfg.Server.Scheduler.Tasks {
		settings[name] = setting
	}
	cfg.ReadUnlock()
	location, err := time.LoadLocation(timezone)
	if err != nil {
		location = time.UTC
	}
	tasks.SetCatchUpWindow(catchUpWindow)
	for _, task := range tasks.GetTasks() {
		if mandatory[task.Name] {
			tasks.EnableTask(task.Name)
		}
		setting, exists := settings[task.Name]
		if !exists {
			continue
		}
		if !mandatory[task.Name] {
			if setting.Enabled {
				tasks.EnableTask(task.Name)
			} else {
				tasks.DisableTask(task.Name)
			}
		}
		if strings.TrimSpace(setting.Schedule) != "" {
			taskLocation := location
			if task.Name == "log_rotation" {
				taskLocation = time.UTC
			}
			if err := tasks.SetTaskSchedule(task.Name, setting.Schedule, taskLocation); err != nil {
				log.Printf("scheduler task schedule reload failed task=%q error=%q", task.Name, err)
			}
		}
	}
	configureSchedulerRetries(tasks, cfg)
}

func runShellCommand(command string, args []string, binaryName string) error {
	if len(args) > 1 {
		return fmt.Errorf("usage: --shell %s [SHELL]", command)
	}
	shellName := ""
	if len(args) == 1 {
		shellName = args[0]
	} else {
		shellName = shellintegration.Detect(os.Getenv("SHELL"))
	}
	var output string
	var err error
	switch command {
	case "completions":
		output, err = shellintegration.Completions(shellName, binaryName)
	case "init":
		output, err = shellintegration.Init(shellName, binaryName)
	default:
		return fmt.Errorf("usage: --shell {completions,init} [SHELL]")
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(os.Stdout, output)
	return err
}

func runLegacy(ctx context.Context, commandConfig *config.ServerConfig) error {
	server.ConfigureURLResolver(commandConfig)
	ctx, stopRuntime := context.WithCancel(ctx)
	defer stopRuntime()
	options := commandConfig.CLI.Runtime
	if command, ok := commandHelp(os.Args[1:], "shell", "service", "maintenance", "update"); ok {
		switch command {
		case "shell":
			fmt.Print(shellintegration.Help(executableName()))
		case "service":
			printServiceHelp(i18n.ResolveLanguage(options.Lang, ""))
		case "maintenance":
			printMaintenanceHelp(i18n.ResolveLanguage(options.Lang, ""))
		case "update":
			fmt.Println(i18n.Translate(i18n.ResolveLanguage(options.Lang, ""), "cli.server_update_help"))
		}
		os.Exit(0)
	}

	// CLI options are parsed by config.Load before startup begins.
	showHelp, showVersion, showStatus := &options.Help, &options.Version, &options.Status
	i2pEnabled := &options.I2P
	configDir, dataDir, cacheDir := &options.ConfigDir, &options.DataDir, &options.CacheDir
	logsDir, backupDir, pidFile := &options.LogDir, &options.BackupDir, &options.PIDFile
	address, port, baseURL := &options.Address, &options.Port, &options.BaseURL
	modeFlag, updateCmd, serviceCmd := &options.Mode, &options.Update, &options.Service
	maintenanceMode, daemon, debug := &options.Maintenance, &options.Daemon, &options.Debug
	color, shellCmd, cliArgs := &options.Color, &options.Shell, options.Args
	schedulerRunID := schedulerMaintenanceRunID(*maintenanceMode, cliArgs)
	if *shellCmd != "" {
		if err := runShellCommand(*shellCmd, cliArgs, executableName()); err != nil {
			return err
		}
		return nil
	}
	if normalized, err := config.NormalizeColorMode(*color); err != nil {
		return errors.New("--color must be auto or a boolean value")
	} else {
		if normalized == "" {
			*color = "auto"
		} else {
			*color = normalized
		}
	}
	var configuredColor *bool
	if *color == "on" || *color == "off" {
		value := *color == "on"
		configuredColor = &value
	}
	output.SetPreferences(configuredColor, options.Emoji)

	// Handle help
	if *showHelp {
		printHelp(i18n.ResolveLanguage(options.Lang, ""))
		os.Exit(0)
	}

	// Handle version
	if *showVersion {
		fmt.Print(version.Output(executableName(), Version, CommitID, BuildEpoch, i18n.ResolveLanguage(options.Lang, "")))
		os.Exit(0)
	}

	paths.InitAll(paths.Overrides{
		Config: *configDir,
		Data:   *dataDir,
		Cache:  *cacheDir,
		Log:    *logsDir,
		Backup: *backupDir,
		PID:    *pidFile,
	})
	paths.SetSystemMode(privilege.IsElevated())
	var commandIdentity *privilege.Identity
	if privilege.IsElevated() && commandNeedsServiceIdentity(*updateCmd, *maintenanceMode, cliArgs) {
		directories := privilege.Directories{
			Config: paths.ConfigDir(), Data: paths.DataDir(), Cache: paths.CacheDir(),
			Log: paths.LogDir(), Backup: paths.BackupDir(), PID: paths.PIDFile(), DB: paths.DatabaseDir(),
		}
		identity, err := privilege.PrepareSystem(directories)
		if err != nil {
			return fmt.Errorf("prepare service identity for command: %w", err)
		}
		commandIdentity = identity
		if !commandIsBinaryInstall(*updateCmd, *maintenanceMode, cliArgs) {
			if err := privilege.Drop(identity); err != nil {
				return fmt.Errorf("drop privileges for command: %w", err)
			}
		}
	}
	startup := privilege.ReadStartupSettings(paths.ConfigDir(), privilege.IsElevated())
	outputLanguage := i18n.ResolveLanguage(options.Lang, startup.DefaultLanguage)
	options.Lang = outputLanguage
	if *updateCmd != "" {
		updateCommand := func() error {
			return handleUpdateCommandWithBinaryReplacer(*updateCmd, cliArgs, commandBinaryReplacer(commandIdentity), outputLanguage)
		}
		var updateErr error
		if commandIdentity != nil && commandIsBinaryInstall(*updateCmd, *maintenanceMode, cliArgs) {
			updateErr = privilege.WithServiceIdentity(commandIdentity, updateCommand)
		} else {
			updateErr = updateCommand()
		}
		if updateErr != nil {
			message := i18n.TranslateFormat(outputLanguage, "cli.server_update_failed", map[string]string{"error": updateErr.Error()})
			fmt.Fprintf(os.Stderr, "%s: %s\n", executableName(), message)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if *showStatus {
		return checkStatus(outputLanguage)
	}
	if *serviceCmd != "" {
		if err := handleServiceCommandWithLanguage(*serviceCmd, outputLanguage); err != nil {
			message := i18n.TranslateFormat(outputLanguage, "cli.server_service_failed", map[string]string{"error": err.Error()})
			fmt.Fprintf(os.Stderr, "%s: %s\n", executableName(), message)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if *maintenanceMode != "" && schedulerRunID == "" {
		maintenanceCommand := func() error {
			return handleMaintenanceCommandWithBinaryReplacer(*maintenanceMode, cliArgs, commandBinaryReplacer(commandIdentity), options)
		}
		var maintenanceErr error
		if commandIdentity != nil && commandIsBinaryInstall(*updateCmd, *maintenanceMode, cliArgs) {
			maintenanceErr = privilege.WithServiceIdentity(commandIdentity, maintenanceCommand)
		} else {
			maintenanceErr = maintenanceCommand()
		}
		if maintenanceErr != nil {
			message := i18n.TranslateFormat(outputLanguage, "cli.server_maintenance_failed", map[string]string{
				"command": *maintenanceMode,
				"error":   maintenanceErr.Error(),
			})
			fmt.Fprintf(os.Stderr, "%s: %s\n", executableName(), message)
			exitCode := 1
			var codedError interface{ ExitCode() int }
			if errors.As(maintenanceErr, &codedError) {
				exitCode = codedError.ExitCode()
			}
			os.Exit(exitCode)
		}
		os.Exit(0)
	}
	if schedulerRunID != "" {
		if err := authorizeSchedulerMaintenance(commandConfig); err != nil {
			return err
		}
	}
	var err error
	startedElevated := privilege.IsElevated()
	backupDirectory := paths.BackupDir()
	directories := privilege.Directories{
		Config: paths.ConfigDir(), Data: paths.DataDir(), Cache: paths.CacheDir(),
		Log: paths.LogDir(), Backup: backupDirectory, PID: paths.PIDFile(), DB: paths.DatabaseDir(),
	}
	var identity *privilege.Identity
	auditGroupID := -1
	auditGroupName := ""
	if privilege.IsElevated() {
		identity, err = privilege.PrepareSystem(directories)
		if err != nil {
			log.Fatalf("Failed to prepare service identity and directories: %v", err)
		}
		var groupWarning string
		auditGroupID, groupWarning = privilege.PrepareAuditLogGroup(paths.LogDir(), startup.AuditGroup, identity)
		if groupWarning != "" {
			log.Printf("WARN: %s", groupWarning)
		} else {
			auditGroupName = strings.TrimSpace(startup.AuditGroup)
		}
	} else if err = privilege.PrepareUser(directories); err != nil {
		log.Fatalf("Failed to prepare user directories: %v", err)
	}
	var stagedUpdateFailure error
	var stagedUpdateFailureVersion string
	var stagedRollback *update.Recovery
	var rollbackNotice *update.Recovery
	updateAttempt := update.UpdateAttempt()
	if schedulerRunID == "" {
		currentPath, pathErr := os.Executable()
		if pathErr == nil {
			consumedAttempt, consumeErr := update.ConsumePendingUpdateAttempt(currentPath, Version, paths.DataDir())
			if updateAttempt == "" {
				updateAttempt = consumedAttempt
			}
			if consumeErr != nil {
				log.Fatalf("Failed to consume pending update attempt: %v", consumeErr)
			}
			canRecoverPendingUpdate := privilege.IsElevated() || runtime.GOOS != "windows"
			if canRecoverPendingUpdate {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				recovery, recoveryErr := update.RecoverPendingUpdate(ctx, currentPath, paths.DataDir(), Version, updateAttempt)
				cancel()
				if recoveryErr != nil {
					log.Fatalf("Failed to recover pending update: %v", recoveryErr)
				}
				switch recovery.State {
				case "finalized":
					if err := writeInstalledUpdateNotice(paths.DataDir(), recovery.Pending.PreviousVersion, recovery.Pending.AttemptedVersion); err != nil {
						log.Printf("WARN: installed update notice could not be persisted: %v", err)
					}
				case "rolled_back":
					stagedRollback = &recovery
				}
			}
		}
	}
	if schedulerRunID == "" && privilege.IsElevated() && updateAttempt == "" && update.StagedUpdateExists(paths.DataDir()) {
		stagedUpdateFailureVersion, _ = update.StagedVersion(paths.DataDir())
		currentPath, pathErr := os.Executable()
		buildEpoch, _ := strconv.ParseInt(BuildEpoch, 10, 64)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		applyErr := pathErr
		if applyErr == nil {
			applyErr = update.ApplyStagedUpdate(ctx, paths.DataDir(), currentPath, Version, buildEpoch)
		}
		cancel()
		if applyErr != nil {
			stagedUpdateFailure = applyErr
			log.Printf("WARN: staged update could not be applied: %s", sanitizeDatabaseError(applyErr.Error()))
		} else {
			if err := update.RestartSelf(); err != nil {
				log.Fatalf("Failed to restart after applying update: %v", err)
			}
		}
	}
	startup.Port, err = privilege.ChoosePort(*port, os.Getenv("PORT"), startup.Port, paths.IsApplicationContainer())
	if err != nil {
		log.Fatalf("Invalid startup port: %v", err)
	}
	if *address != "" {
		startup.Address = *address
	} else if listen := os.Getenv("LISTEN"); listen != "" {
		startup.Address = listen
	} else if startup.Address == "" {
		startup.Address = "[::]"
	}
	if schedulerRunID == "" && (*daemon || startup.Daemonize) && !paths.IsApplicationContainer() && !svcmgr.IsManagedProcess() {
		if err := privilege.Daemonize(os.Args[1:]); err != nil {
			log.Fatalf("Failed to daemonize server: %v", err)
		}
	}
	seededConfig, err := privilege.SeedFirstRunConfig(paths.ConfigDir(), startup)
	if err != nil {
		log.Fatalf("Failed to initialize configuration: %v", err)
	}
	var listeners []net.Listener
	if schedulerRunID != "" {
		listener, listenErr := net.Listen("tcp", "127.0.0.1:0")
		if listenErr != nil {
			return fmt.Errorf("create scheduler maintenance shutdown listener: %w", listenErr)
		}
		listeners = []net.Listener{listener}
	} else {
		listeners, err = privilege.BindConfiguredPorts(startup.Address, startup.Port)
		if err != nil {
			log.Fatalf("Failed to bind listeners before privilege drop: %v", err)
		}
	}
	if identity != nil {
		if schedulerRunID == "" {
			if err := privilege.ChownConfigTree(paths.ConfigDir(), identity); err != nil {
				log.Fatalf("Failed to transfer configuration ownership: %v", err)
			}
			if err := privilege.DropWithGroups(identity, auditGroupID); err != nil {
				log.Fatalf("Failed to drop privileges: %v", err)
			}
		}
	}
	if err := privilege.VerifyWritable(paths.BackupDir()); err != nil {
		log.Printf("WARN: backup directory is not writable: %v", err)
	}
	pidPath := ""
	if schedulerRunID == "" && startup.PIDFileEnabled && !paths.IsApplicationContainer() {
		pidPath = paths.PIDFile()
		if err := privilege.CreatePIDFile(pidPath); err != nil {
			for _, listener := range listeners {
				_ = listener.Close()
			}
			log.Fatalf("Failed to initialize PID file: %v", err)
		}
	}

	// Load configuration
	var cfg *config.ServerConfig
	if seededConfig {
		cfg, err = config.LoadFirstRun()
	} else {
		cfg, err = config.LoadFromFiles()
	}
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	if options.Set["i2p"] {
		cfg.Server.I2P.Enabled = *i2pEnabled
	}
	portFromOverride := *port != "" || os.Getenv("PORT") != ""
	if !startup.PortConfigured && !portFromOverride {
		cfg.Server.Port = startup.Port
	}
	if seededConfig || (!startup.PortConfigured && !portFromOverride) {
		if err := config.Save(cfg); err != nil {
			log.Fatalf("Failed to save initialized configuration: %v", err)
		}
	}
	debugProvided := options.Set["debug"]
	if err := mode.InitializeWithConfig(*modeFlag, cfg.Server.Mode, *debug, debugProvided); err != nil {
		log.Printf("WARN: invalid mode: %v", err)
	}
	applyDebugSettings(cfg)
	if cfg.Secrets.GeneratedOperatorToken && schedulerRunID == "" {
		if _, err := fmt.Fprintf(os.Stdout, "Initial operator token (save this now): %s\n", cfg.Secrets.Server.Token); err != nil {
			log.Printf("unable to display initial operator token: %v", err)
			os.Exit(2)
		}
	}

	// Override config with CLI flags
	if *address != "" {
		cfg.Server.Address = *address
	} else if listen := os.Getenv("LISTEN"); listen != "" {
		cfg.Server.Address = listen
	}
	if *port != "" {
		cfg.Server.Port = *port
	} else if listenPort := os.Getenv("PORT"); listenPort != "" {
		cfg.Server.Port = listenPort
	}
	if *baseURL != "" {
		cfg.Server.BaseURL = *baseURL
	}
	var auditLogger *audit.Logger
	startedAt := time.Now().UTC()
	var remoteLogDropsBeforeMetrics atomic.Uint64
	remoteLogs, remoteErr := remotelog.New(cfg.Server.Logs.Remote, paths.ConfigDir(), "wordList", remoteLogSecretValues(cfg), func(message string) {
		fmt.Fprintf(os.Stderr, "WARN: %s\n", message)
	}, func(count uint64) {
		if registry := server.MetricsRegistry(); registry != nil {
			registry.RecordRemoteLogDropped(count)
		} else {
			remoteLogDropsBeforeMetrics.Add(count)
		}
	})
	if remoteErr != nil {
		fmt.Fprintf(os.Stderr, "WARN: remote log delivery is unavailable: %v\n", remoteErr)
	}
	if remoteLogs != nil {
		defer func() { _ = remoteLogs.Close() }()
		server.SetRemoteLogSink(remoteLogs.Publish)
		server.SetRemoteLokiStatus(func() any { return remoteLogs.LokiStatus() })
		defer server.SetRemoteLogSink(nil)
		defer server.SetRemoteLokiStatus(nil)
	}
	applicationLogs, err := NewLogOutput(paths.LogDir(), cfg, os.Stdout)
	if err != nil {
		log.Fatalf("Failed to open application logs: %v", err)
	}
	applicationLogs.SetRemoteLogManager(remoteLogs)
	previousLogOutput := log.Writer()
	previousSlogLogger := slog.Default()
	slogLogger := slog.New(slog.NewTextHandler(slogOutputWriter{output: applicationLogs}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	slog.SetDefault(slogLogger)
	cfg.LogConfigurationOverrideWinners()
	log.SetOutput(slog.NewLogLogger(slogLogger.Handler(), slog.LevelInfo).Writer())
	defer func() {
		log.SetOutput(previousLogOutput)
		slog.SetDefault(previousSlogLogger)
		if err := applicationLogs.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "WARN: application log shutdown failed: %v\n", err)
		}
	}()
	accessLogs, err := openAccessLogSink(paths.LogDir(), cfg, os.Stdout)
	if err != nil {
		log.Fatalf("Failed to open access log: %v", err)
	}
	accessLogs.SetRemoteLogManager(remoteLogs)
	server.SetAccessLogOutput(accessLogs)
	server.SetSecurityLogConfig(cfg.Server.Logs.Security)
	stopLogSignals := startLogSignalHandler(ctx, startedAt, accessLogs, applicationLogs, func() error {
		if auditLogger == nil {
			return nil
		}
		return auditLogger.Reopen()
	})
	defer stopLogSignals()
	defer func() {
		server.SetAccessLogOutput(nil)
		if err := accessLogs.Close(); err != nil {
			log.Printf("WARN: access log shutdown failed: %v", err)
		}
	}()

	// Load word data
	if err := words.Load(); err != nil {
		log.Fatalf("Failed to load words: %v", err)
	}
	databasePath := filepath.Join(paths.DatabaseDir(), "server.db")
	store, err := openConfiguredDatabase(cfg, databasePath, 25)
	if err != nil {
		log.Printf("ERROR: database unavailable during startup; entering health-only maintenance mode: %s", sanitizeDatabaseError(err.Error()))
		serveDatabaseStartupMaintenance(cfg, listeners, databasePath, pidPath, backupDirectory, remoteLogs, err)
		return nil
	}
	var databaseCache *database.SQLiteCache
	var startupDegradedError error
	var startupDegradedAt time.Time
	if cfg.Server.Database.EffectiveDriver() == "libsql" {
		cachePath := cfg.Server.Database.Cache.Path
		if strings.TrimSpace(cachePath) == "" {
			cachePath = filepath.Join(paths.DatabaseDir(), "cache.db")
		}
		cache, databaseCacheErr := database.OpenSQLiteCache(cachePath, cfg.Server.Database.Cache.MaxAgeDuration, true)
		if databaseCacheErr == nil {
			databaseCacheErr = cache.SetEncryptionKey(cfg.Secrets.EncryptionKey)
		}
		if databaseCacheErr == nil {
			databaseCacheErr = store.AttachCache(cache)
		}
		if databaseCacheErr != nil {
			if cache != nil {
				_ = cache.Close()
			}
			if probeErr := store.Probe(context.Background()); probeErr != nil {
				_ = store.Close()
				log.Printf("ERROR: database unavailable during startup and the local mirror could not be opened")
				serveDatabaseStartupMaintenance(cfg, listeners, databasePath, pidPath, backupDirectory, remoteLogs, probeErr)
				return nil
			}
			log.Printf("WARN: local database mirror unavailable; remote database remains active")
		} else {
			databaseCache = cache
			if probeErr := store.Probe(context.Background()); probeErr != nil {
				snapshotReady, snapshotErr := cache.HasSnapshot(context.Background())
				if snapshotErr != nil || !snapshotReady {
					_ = cache.Close()
					_ = store.Close()
					log.Printf("ERROR: database unavailable during startup and the local mirror has no complete snapshot")
					serveDatabaseStartupMaintenance(cfg, listeners, databasePath, pidPath, backupDirectory, remoteLogs, probeErr)
					return nil
				}
				cache.SetDegraded(true)
				startupDegradedError = probeErr
				startupDegradedAt = cache.DegradedSince()
				log.Printf("ERROR: Database degraded: the remote database is unreachable (%s); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns.", sanitizeDatabaseError(probeErr.Error()))
			}
		}
	}
	defer func() {
		if databaseCache != nil {
			_ = databaseCache.Close()
		}
	}()
	if len(cfg.Secrets.LegacyAppSecrets) > 0 {
		if store.DatabaseDegraded() {
			log.Printf("WARN: legacy database secrets remain pending because the remote database is degraded")
		} else {
			if err := store.ImportLegacySecuritySecrets(context.Background(), cfg.Secrets.LegacyAppSecrets, cfg.Secrets.EncryptionKey); err != nil {
				_ = store.Close()
				log.Fatalf("Failed to import legacy security secrets: %v", err)
			}
			if err := config.RemoveLegacyAppSecretsFromConfig(paths.ConfigDir()); err != nil {
				_ = store.Close()
				log.Fatalf("Failed to remove imported legacy security secrets: %v", err)
			}
			cfg.Secrets.LegacyAppSecrets = nil
		}
	}
	store.SetOwnerTokenLookupEnabled(cfg.Server.Cache.Type != "none")
	if store.DatabaseDegraded() {
		log.Printf("WARN: pending encryption key rotation recovery waits for the remote database")
	} else if err := recoverEncryptionKeyRotation(context.Background(), cfg, store); err != nil {
		_ = store.Close()
		log.Fatalf("Failed to recover encryption-key rotation: %v", err)
	}
	if err := store.BackfillOwnerTokenPrefixes(context.Background(), cfg.Secrets.EncryptionKey); err != nil {
		_ = store.Close()
		log.Fatalf("Failed to migrate owner-token prefixes: %v", err)
	}
	if store.DatabaseDegraded() {
		log.Printf("WARN: pending installation secret rotation recovery waits for the remote database")
	} else if err := recoverInstallationSecretRotation(context.Background(), cfg, store); err != nil {
		_ = store.Close()
		log.Fatalf("Failed to recover installation-secret rotation: %v", err)
	}
	rateLimitCache, cacheErr := openRateLimitCache(cfg.Server.Cache, paths.ConfigDir())
	if cacheErr != nil {
		log.Printf("WARN: external rate-limit cache configuration is unavailable; using memory fallback")
		rateLimitCache = unavailableRateLimitCache{err: cacheErr}
	}
	if rateLimitCache != nil {
		if attachErr := store.AttachRateLimitCounterCache(rateLimitCache); attachErr != nil {
			log.Printf("WARN: external rate-limit cache could not be attached: %v", attachErr)
		}
	}
	var runtimeMetadataCache metadataCacheStore
	switch cfg.Server.Cache.Type {
	case "memory":
		runtimeMetadataCache = newMemoryMetadataCache()
	case "redis", "valkey":
		runtimeMetadataCache, _ = rateLimitCache.(metadataCacheStore)
		if runtimeMetadataCache == nil {
			log.Printf("WARN: runtime metadata cache is unavailable; dataset summaries will not be cached")
		}
	}
	databaseMonitor := newDatabaseMonitor()
	var recoveredOnStartup bool
	var startupReplayCount, startupConflictCount int
	var startupOutageSince time.Time
	if databaseCache != nil {
		cache := databaseCache
		pendingJournal, journalErr := cache.HasPendingJournal(context.Background())
		if journalErr != nil {
			log.Printf("WARN: local database write journal could not be inspected")
			cache.SetDegraded(true)
		} else if pendingJournal {
			cache.SetDegraded(true)
			outageSince, _ := cache.JournalSince(context.Background())
			replayed, conflicts, recoveryErr := cache.Recover(context.Background(), store, func(table, key, localUpdatedAt, remoteUpdatedAt string) {
				server.RecordAudit(schedulerAuditEvent("database.sync_conflict", "scheduler", "warning", "conflict", "", map[string]any{"table": table, "row_key": key, "local_updated_at": localUpdatedAt, "remote_updated_at": remoteUpdatedAt}))
			})
			if recoveryErr != nil {
				log.Printf("WARN: pending database mirror journal could not be recovered")
			} else {
				recoveredOnStartup = true
				startupReplayCount, startupConflictCount, startupOutageSince = replayed, conflicts, outageSince
				server.RecordAudit(schedulerAuditEvent("database.recovered", "scheduler", "info", "success", "", map[string]any{"conflicts": conflicts}))
				enqueueAdminWebhook(context.Background(), "database.recovered", "Database recovered", "The remote database is available and the local mirror is synchronized.", "info")
			}
		} else if syncErr := cache.Sync(context.Background(), store); syncErr != nil {
			log.Printf("WARN: initial database cache synchronization failed; cache will not serve reads until a sync completes")
		}
		cache.Start(context.Background(), store, cfg.Server.Database.Cache.SyncIntervalTime)
	}
	if store.DatabaseDegraded() {
		log.Printf("WARN: DNS validation state synchronization is deferred until the remote database recovers")
	} else if err := syncDNSValidationFingerprint(context.Background(), store, cfg); err != nil {
		log.Printf("ERROR: unable to synchronize DNS validation state: %v", err)
	}
	if store.DatabaseDegraded() {
		log.Printf("WARN: scheduled security secret validation is deferred until the remote database recovers")
	} else if !cfg.Secrets.SecretsUnreadable {
		if err := store.EnsureSecuritySecrets(context.Background(), cfg.Secrets.GeneratedOperatorToken, time.Now().UTC()); err != nil {
			_ = store.Close()
			log.Fatalf("Failed to initialize security secrets: %v", err)
		}
	} else {
		log.Printf("WARN: installation secrets are unavailable until %s is repaired", filepath.Join(paths.ConfigDir(), "secrets.yml"))
	}
	installationSecret, secretErr := store.InstallationSecret(context.Background())
	var pgpFiles *openpgp.Files
	var pgpKeyservers *openpgp.KeyserverState
	if secretErr != nil {
		log.Printf("WARN: PGP key storage unavailable: installation secret could not be loaded: %v", secretErr)
	} else if files, filesErr := openpgp.NewFiles(paths.ConfigDir(), installationSecret); filesErr != nil {
		log.Printf("WARN: PGP key storage unavailable: %v", filesErr)
	} else {
		pgpFiles = files
		fingerprint, _ := store.AppSecret(context.Background(), "pgp.fingerprint")
		if _, recoveryErr := pgpFiles.RecoverStaged(fingerprint); recoveryErr != nil {
			log.Printf("ERROR: PGP rotation recovery failed; security report submission is unavailable: %v", recoveryErr)
			pgpFiles = nil
		}
	}
	server.SetPGPFiles(pgpFiles)
	if pgpFiles != nil {
		if pair, pairErr := pgpFiles.LoadPair(); pairErr == nil {
			if archiveErr := pgpFiles.SavePublicArchive(pair); archiveErr != nil {
				log.Printf("WARN: PGP public-key retry archive unavailable: %v", archiveErr)
			}
		}
		pgpKeyservers, err = openpgp.OpenKeyserverState(paths.ConfigDir())
		if err != nil {
			log.Printf("WARN: PGP keyserver retries unavailable: %v", err)
		}
	}
	auditStartedAt := time.Now().UTC()
	cfg.ReadLock()
	auditConfig := cfg.Server.Logs.Audit
	serverMode := cfg.Server.Mode
	cfg.ReadUnlock()
	cveManager, cveErr := cve.NewManager(cve.Config{
		DataDir:      paths.DataDir(),
		NVDSource:    cfg.Data.CVE.Source,
		NVDAPIKey:    cfg.Data.CVE.APIKey,
		TrivyEnabled: cfg.Data.Trivy.Enabled,
		TrivySource:  cfg.Data.Trivy.Source,
		Logger:       log.Printf,
	})
	if cveErr != nil {
		log.Printf("WARN: vulnerability database manager unavailable: %v", cveErr)
	} else {
		server.SetCVEManager(cveManager)
		if schedulerRunID == "" {
			go func() {
				if updateErr := cveManager.Update(context.Background()); updateErr != nil {
					log.Printf("WARN: initial vulnerability database update deferred: %v", updateErr)
				}
			}()
		}
	}
	if auditConfig.Enabled {
		options := []audit.Option{
			audit.WithFilename(auditConfig.Filename),
			audit.WithUserAgent(auditConfig.IncludeUserAgent),
			audit.WithRotation(auditConfig.Rotate, auditConfig.Keep, auditConfig.Compress),
		}
		if auditGroupID >= 0 {
			options = append(options, audit.WithFileMode(0640), audit.WithGroupID(auditGroupID))
		}
		if auditGroupName != "" {
			options = append(options, audit.WithGroupName(auditGroupName))
		}
		if remoteLogs != nil {
			options = append(options, audit.WithRemoteSink(func(timestamp time.Time, level, line string) {
				remoteLogs.Publish("audit", level, timestamp, line)
			}))
		}
		options = append(options, audit.WithMirror(func(entry audit.Entry) error {
			details := entry.Details
			if details == nil {
				details = map[string]any{}
			}
			details["audit_id"] = entry.ID
			encoded, marshalErr := json.Marshal(details)
			if marshalErr != nil {
				return marshalErr
			}
			level := entry.Severity
			if level == "warn" {
				level = "warning"
			}
			return store.Write(context.Background(), func(tx *sql.Tx) error {
				_, insertErr := tx.Exec(`INSERT INTO audit_log(timestamp,level,category,action,actor_ip,target_type,target_id,details,success) VALUES(?,?,?,?,?,?,?,?,?)`, time.Now().UTC().Unix(), level, entry.Category, entry.Event, auditNullable(entry.Actor.IP), auditTargetType(entry.Target), auditTargetID(entry.Target), string(encoded), entry.Result == "success")
				return insertErr
			})
		}, func(mirrorErr error) { log.Printf("ERROR: audit.mirror_failed: %v", mirrorErr) }))
		auditLogger, err = audit.Open(paths.LogDir(), options...)
		if err != nil {
			_ = store.Close()
			log.Fatalf("Failed to open audit log: %v", err)
		}
		server.SetAuditLogger(auditLogger)
		server.SetAuditCategories(auditConfig.Events.Configuration, auditConfig.Events.Security, auditConfig.Events.Backup, auditConfig.Events.Server)
		for _, issue := range auditLogger.IntegrityIssues() {
			details := map[string]any{"file": issue.File}
			if issue.Line > 0 {
				details["line"] = issue.Line
			}
			reason := issue.Reason
			if reason != "anchor_mismatch" && reason != "anchor_missing" {
				reason = "chain_mismatch"
			}
			server.RecordAudit(audit.Event{Event: "security.audit_chain_broken", Category: "security", Severity: "critical", Actor: audit.Actor{Type: "system"}, Result: "failure", Details: details, Reason: reason})
		}
		if cfg.Secrets.GeneratedOperatorToken {
			server.RecordAudit(audit.Event{Event: "config.secret_generated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "system"}, Result: "success", Details: map[string]any{"key": "server.token"}})
		}
		if cfg.Secrets.GeneratedEncryptionKey {
			server.RecordAudit(audit.Event{Event: "config.secret_generated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "system"}, Result: "success", Details: map[string]any{"key": "server.security.encryption_key"}})
		}
		for _, key := range cfg.Secrets.GeneratedKeys {
			server.RecordAudit(audit.Event{Event: "config.secret_generated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "system"}, Result: "success", Details: map[string]any{"key": key}})
		}
		if schedulerRunID == "" {
			server.RecordAudit(audit.Event{Event: "server.started", Category: "server", Severity: "info", Actor: audit.Actor{Type: "system"}, Result: "success", Details: map[string]any{"version": Version, "mode": serverMode}})
		}
	}
	store.SetDecryptFailureHandler(func(table, rowID string) {
		server.RecordAudit(audit.Event{
			Event: "security.decrypt_failed", Category: "security", Severity: "error",
			Actor: audit.Actor{Type: "system"}, Result: "failure",
			Details: map[string]any{"table": table, "row_id": rowID},
		})
		enqueueAdminWebhook(context.Background(), "security.decrypt_failed", "Encrypted data could not be read", "The server failed to decrypt stored data.", "critical")
	})

	// Create server
	sslDomains := configuredSSLDomains(cfg)
	sslEnabled := cfg.Server.SSL.Enabled || cfg.Server.SSL.LetsEncrypt.Enabled
	if cfg.Server.SSL.LetsEncrypt.Enabled {
		validationContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		sslDomains = publicLEDomains(validationContext, sslDomains)
		cancel()
	}
	for index, listener := range listeners {
		port := listenerPort(listener)
		if port == 443 || len(listeners) == 2 && index == 1 {
			sslEnabled = true
		}
	}
	var acmeIssuer *sslmanager.ACMEIssuer
	var certificateLifecycle *sslmanager.Lifecycle
	if sslEnabled {
		lifecycle, lifecycleErr := sslmanager.NewLifecycle(sslmanager.LifecycleConfig{ConfigDir: paths.ConfigDir(), Domains: sslDomains})
		if lifecycleErr != nil {
			log.Printf("WARN: invalid SSL certificate configuration: %v", lifecycleErr)
		}
		certificateLifecycle = lifecycle
		if cfg.Server.SSL.LetsEncrypt.Enabled {
			issuer, issuerErr := sslmanager.NewACMEIssuer(acmeConfig(cfg, paths.ConfigDir()))
			if issuerErr != nil {
				log.Printf("WARN: invalid Let's Encrypt configuration: %v", issuerErr)
			}
			acmeIssuer = issuer
		}
	}

	buildDate := "N/A"
	if epoch, err := strconv.ParseInt(BuildEpoch, 10, 64); err == nil && epoch > 0 {
		buildDate = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
	}
	server.SetBuildInfo(CommitID, buildDate)
	configCtx, stopConfigWatch := context.WithCancel(context.Background())
	notificationEmail := email.NewManager(smtpConfigFrom(cfg))
	server.SetSecurityAlertSender(securityAlertSender(cfg, notificationEmail))
	refreshEmail := func(ctx context.Context) {
		emailSettings := smtpConfigFrom(cfg)
		if emailSettings.Host == "" {
			fqdn := smtpDetectionFQDN(cfg)
			detectionContext, cancel := context.WithTimeout(ctx, 30*time.Second)
			host, port, detectionErr := email.DetectSMTP(detectionContext, emailSettings, fqdn)
			cancel()
			if detectionErr == nil {
				emailSettings.Host, emailSettings.Port = host, port
				log.Printf("SMTP autodetected at %s:%d", host, port)
				if err := cfg.RecordDetectedSMTP(host, port); err != nil {
					log.Printf("WARN: could not save detected SMTP relay: %v", err)
				}
			}
		}
		err := reconfigureEmail(ctx, notificationEmail, emailSettings)
		if notice := email.VerificationNotice(emailSettings.Host); notice != "" && emailSettings.TLS != email.TLSNone {
			log.Print(notice)
		}
		switch {
		case err == nil:
			log.Printf("email.configured=true")
		case errors.Is(err, email.ErrNotConfigured):
			log.Printf("email.configured=false")
		default:
			log.Printf("WARN: SMTP readiness check failed; email.configured=false: %v", err)
		}
	}
	if schedulerRunID == "" {
		refreshEmail(configCtx)
	} else {
		mailContext, cancelMail := context.WithTimeout(ctx, 20*time.Second)
		if err := reconfigureEmail(mailContext, notificationEmail, smtpConfigFrom(cfg)); err != nil && !errors.Is(err, email.ErrNotConfigured) {
			log.Printf("WARN: scheduler run SMTP configuration is unavailable: %v", err)
		}
		cancelMail()
	}
	if databaseCache != nil {
		databaseCache.SetDegradedHandler(func(dbErr error) {
			safeError := sanitizeDatabaseError(dbErr.Error())
			if databaseCache.ShouldReportDegraded(time.Now().UTC()) {
				log.Printf("ERROR: Database degraded: the remote database is unreachable (%s); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns.", safeError)
			}
			server.RecordAudit(schedulerAuditEvent("database.degraded", "database", "error", "failure", "", map[string]any{"error": safeError}))
			enqueueAdminWebhook(context.Background(), "database.degraded", "Database degraded", "The remote database is unreachable; requests are using the local mirror.", "critical")
			go databaseMonitor.observeDegraded(cfg, notificationEmail, dbErr)
		})
	}
	if startupDegradedError == nil && databaseCache != nil {
		if degraded, _ := databaseCache.Status(); degraded {
			startupDegradedError = errors.New("remote database connectivity failed during startup")
			startupDegradedAt = databaseCache.DegradedSince()
		}
	}
	if startupDegradedError != nil {
		safeError := sanitizeDatabaseError(startupDegradedError.Error())
		server.RecordAudit(schedulerAuditEvent("database.degraded", "database", "error", "failure", "", map[string]any{"error": safeError}))
		enqueueAdminWebhook(context.Background(), "database.degraded", "Database degraded", "The remote database is unreachable; requests are using the local mirror.", "critical")
		databaseMonitor.observeDegradedSince(cfg, notificationEmail, startupDegradedError, startupDegradedAt)
	}
	if recoveredOnStartup {
		if startupOutageSince.IsZero() {
			startupOutageSince = time.Now().UTC()
		}
		sendOperatorEmailContext(context.Background(), cfg, notificationEmail, true, "database_recovered", map[string]string{"since": startupOutageSince.Format(time.RFC3339), "duration": time.Since(startupOutageSince).Round(time.Second).String(), "replayed": fmt.Sprint(startupReplayCount), "conflicts": fmt.Sprint(startupConflictCount)})
	}
	var geoIPManager *geoip.Manager
	var stopGeoIP context.CancelFunc
	var geoIPUpdateContext context.Context
	manager, managerErr := geoip.NewManager(filepath.Join(paths.DataDir(), "security", "geoip"), geoip.Options{})
	if managerErr != nil {
		log.Printf("WARN: GeoIP initialization failed; country policy is fail-open: %v", managerErr)
	} else {
		geoIPManager = manager
		server.SetGeoIPManager(manager)
		geoIPUpdateContext, stopGeoIP = context.WithCancel(context.Background())
	}
	blocklistConfig := cfg.Server.Security.Blocklists
	var blocklistManager *blocklist.Manager
	var stopBlocklists context.CancelFunc
	var blocklistUpdateContext context.Context
	sources := make([]blocklist.Source, 0, len(blocklistConfig.ExtraSources))
	for _, source := range blocklistConfig.ExtraSources {
		sources = append(sources, blocklist.Source{ID: source.ID, Type: blocklist.Type(source.Type), URL: source.URL, Format: blocklist.Format(source.Format), Enabled: source.Enabled})
	}
	blocklistService, managerErr := blocklist.NewManager(filepath.Join(paths.DataDir(), "security", "blocklists"), sources, blocklist.Options{
		TrustedPrefixes: blocklist.ListenSubnet(cfg.Server.Address),
	})
	if managerErr != nil {
		log.Printf("WARN: blocklist initialization failed; request filtering is unavailable: %v", managerErr)
	} else {
		blocklistManager = blocklistService
		server.SetBlocklistManager(blocklistService)
		if schedulerRunID == "" && blocklistConfig.Enabled {
			blocklistUpdateContext, stopBlocklists = context.WithCancel(context.Background())
		}
	}
	warmRuntimeMetadata(context.Background(), runtimeMetadataCache, blocklistManager, geoIPManager)
	if schedulerRunID == "" && geoIPManager != nil {
		go func() {
			geoIPManager.Update(geoIPUpdateContext)
			warmRuntimeMetadata(geoIPUpdateContext, runtimeMetadataCache, blocklistManager, geoIPManager)
			server.RefreshHealthChecks(context.Background())
		}()
	}
	if blocklistUpdateContext != nil {
		go func() {
			blocklistManager.Update(blocklistUpdateContext)
			warmRuntimeMetadata(blocklistUpdateContext, runtimeMetadataCache, blocklistManager, geoIPManager)
			server.RefreshHealthChecks(context.Background())
		}()
	}
	if stagedUpdateFailure != nil {
		errorText := sanitizeDatabaseError(stagedUpdateFailure.Error())
		server.RecordAudit(audit.Event{Event: "update.failed", Category: "server", Severity: "error", Actor: audit.Actor{Type: "system"}, Result: "failure", Reason: "apply_failed", Details: map[string]any{"version": stagedUpdateFailureVersion, "error": errorText}})
		cfg.ReadLock()
		emailEnabled := cfg.Server.Notifications.Email.Events.UpdateFailed
		cfg.ReadUnlock()
		sendOperatorEmail(cfg, notificationEmail, emailEnabled, "update_failed", map[string]string{"version": stagedUpdateFailureVersion, "error": errorText})
	}
	if stagedRollback != nil {
		pending := stagedRollback.Pending
		details := map[string]any{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": stagedRollback.FailureStage, "reason": stagedRollback.Reason}
		server.RecordAudit(audit.Event{Event: "update.rollback_started", Category: "server", Severity: "warn", Actor: audit.Actor{Type: "system"}, Result: "success", Details: details})
		server.RecordAudit(audit.Event{Event: "update.rolled_back", Category: "server", Severity: "error", Actor: audit.Actor{Type: "system"}, Result: "success", Details: details})
		enqueueAdminWebhook(context.Background(), "update.failed", "Update rolled back", "The update did not reach readiness and the previous version was restored.", "critical")
		cfg.ReadLock()
		enabled := cfg.Server.Notifications.Email.Events.UpdateFailed
		cfg.ReadUnlock()
		sendOperatorEmail(cfg, notificationEmail, enabled, "update_failed", map[string]string{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": stagedRollback.FailureStage, "reason": stagedRollback.Reason, "version": pending.AttemptedVersion})
		if err := update.RestartSelf(); err != nil {
			log.Fatalf("Failed to restart after update rollback: %v", err)
		}
	}
	if schedulerRunID == "" {
		rollbackNotice, err = update.ConsumeRollbackNotice(paths.DataDir())
		if err != nil {
			log.Printf("WARN: update rollback notification marker could not be consumed: %v", err)
		}
	}
	if rollbackNotice != nil {
		pending := rollbackNotice.Pending
		enqueueAdminWebhook(context.Background(), "update.failed", "Update rolled back", "The update did not reach readiness and the previous version was restored.", "critical")
		cfg.ReadLock()
		enabled := cfg.Server.Notifications.Email.Events.UpdateFailed
		cfg.ReadUnlock()
		sendOperatorEmail(cfg, notificationEmail, enabled, "update_failed", map[string]string{
			"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion,
			"failure_stage": rollbackNotice.FailureStage, "reason": rollbackNotice.Reason, "version": pending.AttemptedVersion,
		})
	}
	if schedulerRunID == "" {
		sendInstalledUpdateNotice(cfg, notificationEmail, startedElevated, paths.DataDir())
	}
	srv := server.NewWithEmailManager(cfg, Version, store, notificationEmail)
	if stagedUpdateFailure != nil {
		enqueueAdminWebhook(context.Background(), "update.failed", "Update failed", "The application update could not be applied.", "critical")
	}
	if auditLogger != nil {
		integrityIssues := auditLogger.IntegrityIssues()
		if len(integrityIssues) > 0 {
			enqueueAdminWebhook(context.Background(), "security.audit_chain_broken", "Audit integrity check failed", "The server audit log integrity check detected a broken chain.", "critical")
			notifyAuditChainBroken(cfg, notificationEmail, integrityIssues)
		}
	}
	if registry := server.MetricsRegistry(); registry != nil {
		registry.RecordRemoteLogDropped(remoteLogDropsBeforeMetrics.Swap(0))
	}
	maintenanceCtx, stopMaintenance := context.WithCancel(context.Background())
	maintenanceOptions := server.MaintenanceOptions{
		RetryInterval:   cfg.Server.Maintenance.SelfHealing.RetryIntervalDuration,
		MaxAttempts:     cfg.Server.Maintenance.SelfHealing.MaxAttempts,
		Cleanup:         func(ctx context.Context) error { return cleanupMaintenanceStorage(ctx, cfg, backupDirectory) },
		FilesystemProbe: probeCriticalFilesystem,
	}
	maintenanceMonitor := server.NewMaintenanceMonitor(store, maintenanceOptions, func(reason string, recovered bool, elapsed time.Duration, attempts int) {
		sendMaintenanceNotice(cfg, notificationEmail, reason, recovered, elapsed, attempts)
	})
	store.SetIntegrityAnomalyHandler(func() { maintenanceMonitor.Check(context.Background()) })
	defer store.SetIntegrityAnomalyHandler(nil)
	maintenanceMonitor.Start(maintenanceCtx)
	systemMetrics := metrics.NewSystemCollector(server.MetricsRegistry(), paths.DataDir(), 30*time.Second)
	systemMetrics.Start()
	if acmeIssuer != nil {
		srv.Handler = acmeIssuer.HTTPHandler(srv.Handler)
	}
	torManager, torErr := torservice.NewManager(context.Background(), torServiceConfig(cfg), torservice.Paths{
		Config: paths.ConfigDir(), Data: paths.DataDir(), Log: paths.LogDir(),
	}, srv.Handler)
	if torErr != nil {
		log.Printf("WARN: Tor manager initialization failed: %v", torErr)
	} else {
		server.SetTorManager(torManager)
		if schedulerRunID == "" || schedulerRunID == "tor_health" {
			if startErr := torManager.Start(); startErr != nil {
				log.Printf("WARN: Tor startup failed; clearnet remains available: %v", startErr)
			}
		}
		updateTorMetrics(torManager)
	}
	i2pManager, i2pErr := i2pservice.NewManager(context.Background(), i2pServiceConfig(cfg), i2pservice.Paths{
		Config: paths.ConfigDir(), Data: paths.DataDir(), Log: paths.LogDir(),
	}, srv.Handler)
	if i2pErr != nil {
		log.Printf("WARN: I2P manager initialization failed: %v", i2pErr)
	} else {
		server.SetI2PManager(i2pManager)
		if schedulerRunID == "" || schedulerRunID == "i2p_health" {
			if startErr := i2pManager.Start(); startErr != nil {
				log.Printf("WARN: I2P startup failed; clearnet remains available: %v", startErr)
			}
		}
	}
	var tasks *scheduler.Scheduler
	previousComplianceStandards := effectiveComplianceStandards(cfg)
	configWatchDone := config.WatchConfigWithAuditCallbacks(configCtx, cfg, func() {
		if configCtx.Err() != nil {
			return
		}
		cfg.ReadLock()
		server.ConfigureURLResolver(cfg)
		cfg.ReadUnlock()
		applyDebugSettings(cfg)
		currentComplianceStandards := effectiveComplianceStandards(cfg)
		recordComplianceStandardChanges(previousComplianceStandards, currentComplianceStandards)
		previousComplianceStandards = currentComplianceStandards
		if err := accessLogs.Rotate(cfg, time.Now().UTC()); err != nil {
			log.Printf("WARN: access log configuration update failed: %v", err)
		}
		if err := applicationLogs.Rotate(cfg, time.Now().UTC()); err != nil {
			log.Printf("WARN: application log configuration update failed: %v", err)
		}
		cfg.ReadLock()
		remoteConfig := cfg.Server.Logs.Remote
		remoteSecrets := remoteLogSecretValues(cfg)
		cfg.ReadUnlock()
		if remoteLogs != nil {
			if err := remoteLogs.Reconfigure(remoteConfig, remoteSecrets); err != nil {
				log.Printf("WARN: remote log configuration update failed: %v", err)
			}
		}
		cfg.ReadLock()
		securityLogSettings := cfg.Server.Logs.Security
		auditLogSettings := cfg.Server.Logs.Audit
		cfg.ReadUnlock()
		server.SetSecurityLogConfig(securityLogSettings)
		if auditLogger != nil && auditLogSettings.Enabled {
			if err := auditLogger.ConfigureRotation(auditLogSettings.Rotate, auditLogSettings.Keep, auditLogSettings.Compress); err != nil {
				log.Printf("WARN: audit log rotation configuration update failed: %v", err)
			}
		}
		refreshEmail(configCtx)
		cfg.ReadLock()
		maintenanceOptions := server.MaintenanceOptions{
			RetryInterval:   cfg.Server.Maintenance.SelfHealing.RetryIntervalDuration,
			MaxAttempts:     cfg.Server.Maintenance.SelfHealing.MaxAttempts,
			Cleanup:         func(ctx context.Context) error { return cleanupMaintenanceStorage(ctx, cfg, backupDirectory) },
			FilesystemProbe: probeCriticalFilesystem,
		}
		cfg.ReadUnlock()
		maintenanceMonitor.Reconfigure(maintenanceOptions)
		if err := syncDNSValidationFingerprint(configCtx, store, cfg); err != nil && configCtx.Err() == nil {
			log.Printf("ERROR: unable to synchronize DNS validation state: %v", err)
		}
		if configCtx.Err() != nil {
			return
		}
		if acmeIssuer != nil {
			cfg.ReadLock()
			issuerConfig := acmeConfig(cfg, paths.ConfigDir())
			cfg.ReadUnlock()
			if err := acmeIssuer.Reconfigure(issuerConfig); err != nil {
				log.Printf("ERROR: SSL configuration reload failed: %v", err)
			}
		}
		if certificateLifecycle != nil {
			if err := certificateLifecycle.SetDomains(configuredSSLDomains(cfg)); err != nil {
				log.Printf("ERROR: SSL certificate domain reload failed: %v", err)
			}
		}
		if blocklistManager != nil {
			cfg.ReadLock()
			next := cfg.Server.Security.Blocklists
			cfg.ReadUnlock()
			sources := make([]blocklist.Source, 0, len(next.ExtraSources))
			for _, source := range next.ExtraSources {
				sources = append(sources, blocklist.Source{ID: source.ID, Type: blocklist.Type(source.Type), URL: source.URL, Format: blocklist.Format(source.Format), Enabled: source.Enabled})
			}
			blocklistManager.Reconfigure(sources)
		}
		server.RefreshCoreHealthChecks(configCtx, store)
		server.RefreshHealthChecks(configCtx)
		if i2pManager != nil {
			if configCtx.Err() != nil {
				return
			}
			if err := i2pManager.UpdateConfig(i2pServiceConfig(cfg)); err != nil {
				log.Printf("WARN: I2P configuration reload failed: %v", err)
			}
		}
		applySchedulerTaskEnablement(tasks, cfg)
	}, recordConfigurationReload, recordConfigurationReloadRejected)
	if schedulerTaskEnabled(cfg, "public_ip_refresh", true) {
		_ = server.RefreshPublicInterfaceIPs()
	}
	tasks = scheduler.NewWithStore(store)
	tasks.SetMetricsObserver(server.MetricsRegistry())
	cfg.ReadLock()
	schedulerTimezone := cfg.Server.Scheduler.Timezone
	schedulerCatchUp := cfg.Server.Scheduler.CatchUpDuration
	cfg.ReadUnlock()
	tasks.SetCatchUpWindow(schedulerCatchUp)
	if err := tasks.AddContextScheduledTask("health_probe", schedulerTaskSchedule(cfg, "health_probe", "@every 30s"), time.UTC, func(ctx context.Context) error {
		server.RefreshCoreHealthChecks(ctx, store)
		server.RefreshHealthChecks(ctx)
		if err := store.FlushOwnerActivity(ctx); err != nil {
			return err
		}
		return server.FlushHealthStats(ctx)
	}); err != nil {
		log.Printf("WARN: invalid health refresh scheduler settings; task disabled for this run: %v", err)
	}
	tasks.EnableTask("health_probe")
	schedulerLocation, locationErr := time.LoadLocation(schedulerTimezone)
	if locationErr != nil {
		defaultSchedulerTimezone := "America/New_York"
		schedulerLocation, locationErr = time.LoadLocation(defaultSchedulerTimezone)
		if locationErr != nil {
			log.Printf("WARN: invalid server.scheduler.timezone %q and default %q unavailable; using UTC", schedulerTimezone, defaultSchedulerTimezone)
			schedulerLocation = time.UTC
		} else {
			log.Printf("WARN: invalid server.scheduler.timezone %q; using default %q", schedulerTimezone, defaultSchedulerTimezone)
		}
	}
	if err := tasks.AddContextScheduledTask("notification_queue", schedulerTaskSchedule(cfg, "notification_queue", "@every 1m"), schedulerLocation, func(ctx context.Context) error {
		return server.ProcessWebhookDeliveries(ctx, 100)
	}); err != nil {
		log.Printf("WARN: invalid notification queue scheduler settings; task disabled for this run: %v", err)
	}
	tasks.EnableTask("notification_queue")
	if err := tasks.AddContextScheduledTask("public_ip_refresh", schedulerTaskSchedule(cfg, "public_ip_refresh", "@every 12h"), schedulerLocation, func(ctx context.Context) error {
		return server.RefreshPublicInterfaceIPsContext(ctx)
	}); err != nil {
		log.Printf("WARN: invalid public IP refresh scheduler settings; task disabled for this run: %v", err)
	}
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "public_ip_refresh", true)
	if err := tasks.AddContextScheduledTask("healthcheck_self", schedulerTaskSchedule(cfg, "healthcheck_self", "@every 5m"), schedulerLocation, func(ctx context.Context) error {
		return server.CheckCoreHealth(ctx, store)
	}); err != nil {
		log.Printf("WARN: invalid healthcheck scheduler settings; task disabled for this run: %v", err)
	}
	tasks.EnableTask("healthcheck_self")
	diskChecker := newDiskChecker()
	if err := tasks.AddContextScheduledTask("disk_check", schedulerTaskSchedule(cfg, "disk_check", "@every 5m"), schedulerLocation, func(ctx context.Context) error {
		return diskChecker.runContext(ctx, cfg, notificationEmail, diskCheckDirectories()...)
	}); err != nil {
		log.Printf("WARN: invalid disk check scheduler settings; task disabled for this run: %v", err)
	}
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "disk_check", true)
	if err := tasks.AddContextScheduledTask("database_check", schedulerTaskSchedule(cfg, "database_check", "@every 1m"), schedulerLocation, func(ctx context.Context) error {
		probeErr := store.Probe(ctx)
		if databaseCache != nil {
			wasDegraded, _ := databaseCache.Status()
			if probeErr != nil {
				if !wasDegraded {
					safeError := sanitizeDatabaseError(probeErr.Error())
					server.RecordAudit(schedulerAuditEvent("database.degraded", "scheduler", "error", "failure", "", map[string]any{"error": safeError}))
					enqueueAdminWebhook(ctx, "database.degraded", "Database degraded", "The remote database is unreachable; requests are using the local mirror.", "critical")
				}
				databaseMonitor.observeDegraded(cfg, notificationEmail, probeErr)
				databaseCache.SetDegraded(true)
				if databaseCache.ShouldReportDegraded(time.Now().UTC()) {
					log.Printf("ERROR: Database degraded: the remote database is unreachable (%s); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns.", sanitizeDatabaseError(probeErr.Error()))
				}
			} else if wasDegraded {
				outageSince := databaseMonitor.outageSince()
				replayed, conflicts, recoveryErr := databaseCache.Recover(ctx, store, func(table, key, localUpdatedAt, remoteUpdatedAt string) {
					log.Printf("WARN: database mirror replay conflict table=%q row_key=%q", table, key)
					server.RecordAudit(schedulerAuditEvent("database.sync_conflict", "scheduler", "warning", "conflict", "", map[string]any{
						"table": table, "row_key": key, "local_updated_at": localUpdatedAt, "remote_updated_at": remoteUpdatedAt,
					}))
				})
				if recoveryErr != nil {
					probeErr = fmt.Errorf("database mirror recovery failed: %w", recoveryErr)
				} else {
					log.Printf("INFO: Database connection recovered, mirror synced conflicts=%d", conflicts)
					server.RecordAudit(schedulerAuditEvent("database.recovered", "scheduler", "info", "success", "", map[string]any{"conflicts": conflicts}))
					enqueueAdminWebhook(ctx, "database.recovered", "Database recovered", "The remote database is available and the local mirror is synchronized.", "info")
					if outageSince.IsZero() {
						outageSince = time.Now().UTC()
					}
					sendOperatorEmailContext(ctx, cfg, notificationEmail, true, "database_recovered", map[string]string{
						"conflicts": fmt.Sprint(conflicts), "replayed": fmt.Sprint(replayed), "since": outageSince.Format(time.RFC3339), "duration": time.Since(outageSince).Round(time.Second).String(),
					})
					databaseMonitor.reset()
				}
			}
		}
		databaseMonitor.observe(cfg, notificationEmail, probeErr)
		maintenanceMonitor.Check(ctx)
		return nil
	}); err != nil {
		log.Printf("WARN: invalid database check scheduler settings; task disabled for this run: %v", err)
	}
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "database_check", true)
	updateRestart := make(chan struct{}, 1)
	if err := tasks.AddContextScheduledTask("update_check", schedulerTaskSchedule(cfg, "update_check", "0 6 * * *"), schedulerLocation, func(ctx context.Context) error {
		return scheduledUpdateCheckContext(ctx, cfg, store, notificationEmail, startedElevated, updateRestart)
	}); err != nil {
		log.Printf("WARN: invalid update check scheduler settings; task disabled for this run: %v", err)
	}
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "update_check", true)
	if err := tasks.AddContextScheduledTask("geoip_update", schedulerTaskSchedule(cfg, "geoip_update", "0 3 * * 0"), schedulerLocation, func(ctx context.Context) error {
		if geoIPManager == nil {
			return nil
		}
		statuses := geoIPManager.Update(ctx)
		server.RefreshHealthChecks(ctx)
		if err := geoIPUpdateFailure(statuses); err != nil {
			return err
		}
		warmRuntimeMetadata(ctx, runtimeMetadataCache, blocklistManager, geoIPManager)
		return nil
	}); err != nil {
		log.Printf("WARN: invalid GeoIP scheduler settings; task disabled for this run: %v", err)
	}
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "geoip_update", true)
	if err := tasks.AddContextScheduledTask("cve_update", schedulerTaskSchedule(cfg, "cve_update", "0 5 * * *"), schedulerLocation, func(ctx context.Context) error {
		if cveManager == nil {
			return errors.New("vulnerability database manager is unavailable")
		}
		if err := cveManager.Update(ctx); err != nil {
			return err
		}
		server.RefreshHealthChecks(ctx)
		return nil
	}); err != nil {
		log.Printf("WARN: invalid CVE scheduler settings; task disabled for this run: %v", err)
	}
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "cve_update", true)
	if err := tasks.AddContextScheduledTask("keyserver_retry", schedulerTaskSchedule(cfg, "keyserver_retry", "@every 15m"), schedulerLocation, func(ctx context.Context) error {
		if pgpKeyservers == nil || pgpFiles == nil {
			return nil
		}
		return openpgp.RetryDue(ctx, pgpKeyservers, pgpFiles.LoadPublicForFingerprint, time.Now, func(host, fingerprint, message string) {
			log.Printf("security.pgp_keyserver host=%s fingerprint=%s result=retry error=%q", host, fingerprint, message)
		})
	}); err != nil {
		log.Printf("WARN: invalid PGP keyserver retry scheduler settings; task disabled for this run: %v", err)
	}
	tasks.EnableTask("keyserver_retry")
	if err := tasks.AddContextScheduledTask("blocklist_update", schedulerTaskSchedule(cfg, "blocklist_update", "0 4 * * *"), schedulerLocation, func(ctx context.Context) error {
		cfg.ReadLock()
		enabled, autoUpdate := cfg.Server.Security.Blocklists.Enabled, cfg.Server.Security.Blocklists.AutoUpdate
		cfg.ReadUnlock()
		if !enabled || !autoUpdate || blocklistManager == nil {
			return nil
		}
		for _, status := range blocklistManager.Update(ctx) {
			if status.Error != "" {
				return fmt.Errorf("blocklist %s update failed: %s", status.ID, status.Error)
			}
		}
		warmRuntimeMetadata(ctx, runtimeMetadataCache, blocklistManager, geoIPManager)
		server.RefreshHealthChecks(ctx)
		return nil
	}); err != nil {
		log.Printf("WARN: invalid blocklist scheduler settings; task disabled for this run: %v", err)
	}
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "blocklist_update", blocklistConfig.Enabled && blocklistConfig.AutoUpdate)
	if err := tasks.AddContextScheduledTask("ssl_renewal", schedulerTaskSchedule(cfg, "ssl_renewal", "0 3 * * *"), schedulerLocation, func(ctx context.Context) error {
		if certificateLifecycle == nil || acmeIssuer == nil {
			return nil
		}
		return renewCertificates(ctx, certificateLifecycle, acmeIssuer, cfg, store, notificationEmail)
	}); err != nil {
		log.Printf("WARN: invalid SSL renewal scheduler settings; task disabled for this run: %v", err)
	}
	tasks.EnableTask("ssl_renewal")
	if auditLogger != nil || accessLogs != nil || applicationLogs != nil {
		if err := tasks.AddContextScheduledTask("log_rotation", schedulerTaskSchedule(cfg, "log_rotation", "0 0 * * *"), time.UTC, func(ctx context.Context) error {
			now := time.Now().UTC()
			var rotationErrors []error
			if accessLogs != nil {
				if err := accessLogs.RotateContext(ctx, cfg, now); err != nil {
					rotationErrors = append(rotationErrors, fmt.Errorf("rotate access log: %w", err))
				}
			}
			if applicationLogs != nil {
				if err := applicationLogs.RotateContext(ctx, cfg, now); err != nil {
					rotationErrors = append(rotationErrors, fmt.Errorf("rotate application logs: %w", err))
				}
			}
			if auditLogger != nil {
				if err := ctx.Err(); err != nil {
					return errors.Join(errors.Join(rotationErrors...), err)
				}
				cfg.ReadLock()
				rotate, keep, compress := cfg.Server.Logs.Audit.Rotate, cfg.Server.Logs.Audit.Keep, cfg.Server.Logs.Audit.Compress
				cfg.ReadUnlock()
				if err := auditLogger.RotateScheduledWithPolicyContext(ctx, rotate, keep, compress, now); err != nil {
					rotationErrors = append(rotationErrors, fmt.Errorf("rotate audit log: %w", err))
				}
			}
			if err := server.RotateSecurityLogContext(ctx, now); err != nil {
				rotationErrors = append(rotationErrors, fmt.Errorf("rotate security log: %w", err))
			}
			return errors.Join(rotationErrors...)
		}); err != nil {
			log.Printf("WARN: invalid audit rotation scheduler settings; task disabled for this run: %v", err)
		}
		tasks.EnableTask("log_rotation")
	}
	if err := tasks.AddContextScheduledTask("token_cleanup", schedulerTaskSchedule(cfg, "token_cleanup", "@every 15m"), schedulerLocation, func(ctx context.Context) error {
		if err := store.PurgeExpiredCaptchaChallenges(ctx, time.Now()); err != nil {
			return err
		}
		if err := store.PurgeExpiredTokenViewNonces(ctx, time.Now()); err != nil {
			return err
		}
		cfg.ReadLock()
		idlePurgeDays := cfg.Server.Tokens.IdlePurgeDays
		cfg.ReadUnlock()
		if err := store.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.Exec(`DELETE FROM rate_limits WHERE updated_at<?`, time.Now().UTC().Unix()-48*60*60)
			return err
		}); err != nil {
			return err
		}
		if idlePurgeDays <= 0 {
			return nil
		}
		_, err := store.PurgeIdleOwners(ctx, time.Now().UTC().Add(-time.Duration(idlePurgeDays)*24*time.Hour))
		return err
	}); err != nil {
		log.Printf("WARN: invalid token cleanup scheduler settings; task disabled for this run: %v", err)
	}
	tasks.EnableTask("token_cleanup")
	if err := tasks.AddContextScheduledTask("ip_block_cleanup", schedulerTaskSchedule(cfg, "ip_block_cleanup", "@every 1m"), schedulerLocation, func(ctx context.Context) error {
		cfg.ReadLock()
		allowlist := append([]config.IPListEntry(nil), cfg.Server.Security.Allowlist...)
		cfg.ReadUnlock()
		deleted, err := cleanupIPBlocks(ctx, store, allowlist, time.Now().UTC())
		if err == nil && deleted > 0 {
			log.Printf("security.ip_block_cleanup deleted=%d", deleted)
		}
		return err
	}); err != nil {
		log.Printf("WARN: invalid IP block cleanup scheduler settings; task disabled for this run: %v", err)
	}
	tasks.EnableTask("ip_block_cleanup")
	if err := tasks.AddContextScheduledTask("security_cleanup", schedulerTaskSchedule(cfg, "security_cleanup", "30 3 * * *"), schedulerLocation, func(ctx context.Context) error {
		cfg.ReadLock()
		retentionDays := cfg.Server.Security.Reports.RetentionDays
		cfg.ReadUnlock()
		if retentionDays < 1 {
			retentionDays = 365
		}
		deleted, err := store.PurgeClosedSecurityReports(ctx, time.Now().UTC().AddDate(0, 0, -retentionDays))
		if err != nil {
			return err
		}
		if deleted > 0 {
			log.Printf("security.reports_retention_cleanup deleted=%d", deleted)
		}
		if retired, err := store.DeleteExpiredPreviousEncryptionKey(ctx, time.Now().UTC()); err != nil {
			return err
		} else if retired {
			log.Printf("security.encryption_key_previous_retired")
		}
		if retired, err := store.DeleteExpiredPreviousInstallationSecret(ctx, time.Now().UTC()); err != nil {
			return err
		} else if retired {
			log.Printf("security.installation_secret_previous_retired")
		}
		if retired, err := store.DeleteExpiredPreviousHMACSecrets(ctx, time.Now().UTC()); err != nil {
			return err
		} else if retired > 0 {
			log.Printf("security.hmac_secret_previous_retired count=%d", retired)
		}
		if err := cleanupRetiredPGPKey(paths.ConfigDir(), time.Now()); err != nil {
			return err
		}
		return cleanupRetiredPGPKeyStore(ctx, store, pgpFiles, time.Now())
	}); err != nil {
		log.Printf("WARN: invalid security cleanup scheduler settings; task disabled for this run: %v", err)
	}
	// Security report retention is a critical task and cannot be disabled.
	tasks.EnableTask("security_cleanup")
	if err := tasks.AddContextScheduledTask("backup_daily", schedulerTaskSchedule(cfg, "backup_daily", "0 2 * * *"), schedulerLocation, func(ctx context.Context) error {
		cfg.ReadLock()
		options := backupOptions(cfg, false, false, "")
		cfg.ReadUnlock()
		markFailureAudited := observeBackupFailureAudit(&options)
		if cfg.BackupPasswordUnreadable() {
			backupAudit("backup.password_unreadable", map[string]any{"task_name": "backup_daily"})
			return markFailureAudited(errors.New("configured backup password cannot be decrypted"))
		}
		base, err := latestFullBackup(paths.BackupDir())
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		full, _, err := backup.CreateDailyRunContext(ctx, options, base)
		if err != nil {
			return markFailureAudited(err)
		}
		log.Printf("backup.daily_completed filename=%q size_bytes=%d", filepath.Base(full.Path), full.Size)
		return notifyBackupCompleteContext(ctx, cfg, notificationEmail, full.Path, full.Size)
	}); err != nil {
		log.Printf("WARN: invalid daily backup scheduler settings; task disabled for this run: %v", err)
	}
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "backup_daily", true)
	if err := tasks.AddContextScheduledTask("backup_hourly", schedulerTaskSchedule(cfg, "backup_hourly", "@hourly"), schedulerLocation, func(ctx context.Context) error {
		cfg.ReadLock()
		options := backupOptions(cfg, false, false, "")
		cfg.ReadUnlock()
		markFailureAudited := observeBackupFailureAudit(&options)
		if cfg.BackupPasswordUnreadable() {
			backupAudit("backup.password_unreadable", map[string]any{"task_name": "backup_hourly"})
			return markFailureAudited(errors.New("configured backup password cannot be decrypted"))
		}
		base, err := latestFullBackup(paths.BackupDir())
		if err != nil || base == "" {
			if err == nil {
				return nil
			}
			return err
		}
		options.IncrementalName = "wordList-hourly.tar.gz"
		result, err := backup.CreateIncrementalContext(ctx, options, base)
		if err != nil {
			return markFailureAudited(err)
		}
		log.Printf("backup.hourly_completed filename=%q size_bytes=%d", filepath.Base(result.Path), result.Size)
		return notifyBackupCompleteContext(ctx, cfg, notificationEmail, result.Path, result.Size)
	}); err != nil {
		log.Printf("WARN: invalid hourly backup scheduler settings; task disabled for this run: %v", err)
	}
	disableUnpersistedTaskWhenConfiguredOff(tasks, cfg, "backup_hourly", false)
	if torManager != nil && torManager.Snapshot().Enabled {
		if err := tasks.AddContextScheduledTask("tor_health", schedulerTaskSchedule(cfg, "tor_health", "@every 10m"), schedulerLocation, func(ctx context.Context) error {
			var checkErr error
			if torManager.Snapshot().Status == "healthy" {
				checkErr = torManager.CheckBandwidthContext(ctx)
			} else {
				checkErr = torManager.RestartContext(ctx)
			}
			updateTorMetrics(torManager)
			return checkErr
		}); err != nil {
			log.Printf("WARN: invalid Tor health scheduler settings; task disabled for this run: %v", err)
		}
		tasks.EnableTask("tor_health")
	}
	cfg.ReadLock()
	i2pConfigured := cfg.Server.I2P.Enabled
	cfg.ReadUnlock()
	if i2pManager != nil && i2pConfigured {
		if err := tasks.AddContextScheduledTask("i2p_health", schedulerTaskSchedule(cfg, "i2p_health", "@every 10m"), schedulerLocation, i2pManager.CheckHealthContext); err != nil {
			log.Printf("WARN: invalid I2P health scheduler settings; task disabled for this run: %v", err)
		}
		tasks.EnableTask("i2p_health")
	}
	applySchedulerTaskEnablement(tasks, cfg)
	configureSchedulerRetries(tasks, cfg)
	tasks.SetContextFailureHandler(schedulerFailureHandlerContext(cfg, notificationEmail))
	server.SetSchedulerHealthProbe(tasks.HealthCheck)
	var schedulerRunErr error
	if schedulerRunID != "" {
		schedulerRunErr = tasks.RunNow(schedulerRunID)
		recordSchedulerRunAudit(schedulerRunID, schedulerRunErr)
		stopRuntime()
	} else {
		tasks.Start()
		server.RefreshCoreHealthChecks(context.Background(), store)
		server.RefreshHealthChecks(context.Background())
	}

	serveListeners := make([]net.Listener, 0, len(listeners))
	for index, listener := range listeners {
		serveListener := listener
		if sslEnabled && (listenerPort(listener) == 443 || len(listeners) == 2 && index == 1) {
			tlsConfig, tlsErr := serverTLSConfig(cfg, sslDomains, certificateLifecycle, acmeIssuer)
			if tlsErr != nil {
				log.Printf("ERROR: unable to configure HTTPS listener: %v", tlsErr)
				_ = listener.Close()
				continue
			}
			serveListener = tls.NewListener(listener, tlsConfig)
		}
		serveListeners = append(serveListeners, serveListener)
	}
	if schedulerRunID == "" && acmeIssuer != nil && certificateLifecycle != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			if err := renewCertificates(ctx, certificateLifecycle, acmeIssuer, cfg, store, notificationEmail); err != nil {
				log.Printf("WARN: initial certificate request failed: %v", err)
			}
		}()
	}
	updateRestartRequested := false
	ready := make(chan struct{})
	markUpdateReady, stopUpdateWatchdog := startUpdateReadinessWatchdog(updateAttempt)
	defer stopUpdateWatchdog()
	type runtimeResult struct {
		restart bool
		err     error
	}
	runtimeDone := make(chan runtimeResult, 1)
	go func() {
		restart, runErr := runWithShutdown(ctx, srv, serveListeners, ready, updateRestart, func() {
			server.SetShuttingDown(true)
		})
		runtimeDone <- runtimeResult{restart: restart, err: runErr}
	}()
	var result runtimeResult
	select {
	case <-ready:
		if err := markUpdateReady(srv, paths.DataDir()); err != nil {
			log.Printf("WARN: staged update readiness check failed: %s", sanitizeDatabaseError(err.Error()))
		}
		if schedulerRunID == "" {
			printStartup(cfg, torManager, i2pManager)
			notifyServerStarted(cfg, notificationEmail)
		}
		result = <-runtimeDone
	case result = <-runtimeDone:
		select {
		case <-ready:
			if err := markUpdateReady(srv, paths.DataDir()); err != nil {
				log.Printf("WARN: staged update readiness check failed: %s", sanitizeDatabaseError(err.Error()))
			}
			if schedulerRunID == "" {
				printStartup(cfg, torManager, i2pManager)
				notifyServerStarted(cfg, notificationEmail)
			}
		default:
		}
	}
	updateRestartRequested, err = result.restart, result.err
	if err == nil {
		reason := lifecycleShutdownReason(updateRestartRequested, ctx.Err())
		if reason != "" && schedulerRunID == "" {
			notifyServerStopped(cfg, notificationEmail, reason)
		}
		if schedulerRunID == "" {
			fmt.Println("\nShutting down gracefully...")
		}
	} else if err != nil {
		log.Printf("Server error: %v", err)
	}
	if updateRestartRequested {
		log.Printf("INFO: staged update is ready; shutting down for supervised restart")
	}

	// Finish component cleanup after the HTTP server has drained.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stopMaintenance()
	stopConfigWatch()
	<-configWatchDone
	tasks.Stop()
	systemMetrics.Stop()
	if stopGeoIP != nil {
		stopGeoIP()
	}
	if stopBlocklists != nil {
		stopBlocklists()
	}
	if blocklistManager != nil {
		if err := blocklistManager.Close(); err != nil {
			log.Printf("WARN: blocklist shutdown failed: %v", err)
		}
		server.SetBlocklistManager(nil)
	}
	server.SetPGPFiles(nil)
	server.SetCVEManager(nil)
	if geoIPManager != nil {
		if err := geoIPManager.Close(); err != nil {
			log.Printf("GeoIP shutdown failed: %v", err)
		}
		server.SetGeoIPManager(nil)
	}
	if torManager != nil {
		if err := torManager.Close(); err != nil {
			log.Printf("Tor shutdown failed: %v", err)
		}
	}
	if i2pManager != nil {
		if err := i2pManager.Close(); err != nil {
			log.Printf("I2P shutdown failed: %v", err)
		}
	}
	if auditLogger != nil {
		if schedulerRunID == "" {
			server.RecordAudit(audit.Event{Event: "server.stopped", Category: "server", Severity: "info", Actor: audit.Actor{Type: "system"}, Result: "success", Details: map[string]any{"reason": "shutdown", "uptime_seconds": int64(time.Since(auditStartedAt).Seconds())}})
		}
		server.SetAuditLogger(nil)
		if err := auditLogger.Close(); err != nil {
			log.Printf("Audit log shutdown failed: %v", err)
		}
	}
	if err := server.FlushHealthStats(ctx); err != nil {
		log.Printf("Health statistics shutdown flush failed: %v", err)
	}
	if databaseCache != nil {
		if err := databaseCache.Close(); err != nil {
			log.Printf("Database cache shutdown failed: %v", err)
		}
		databaseCache = nil
	}
	if err := store.Close(); err != nil {
		log.Printf("Database shutdown failed: %v", err)
	}
	if err := privilege.RemovePIDFile(pidPath); err != nil {
		log.Printf("PID file cleanup failed: %v", err)
	}

	if schedulerRunID == "" {
		fmt.Println("Server stopped")
	}
	if schedulerRunID != "" {
		return schedulerRunErr
	}
	if updateRestartRequested && runtime.GOOS != "windows" {
		return ErrRestartRequired
	}
	return err
}

func commandNeedsServiceIdentity(updateCommand, maintenanceCommand string, args []string) bool {
	return updateCommand != "" || maintenanceCommand != ""
}

func commandIsBinaryInstall(updateCommand, maintenanceCommand string, args []string) bool {
	if updateCommand != "" {
		return updateCommand == "yes"
	}
	if maintenanceCommand != "update" {
		return false
	}
	return len(args) == 0 || args[0] == "yes"
}

func commandBinaryReplacer(identity *privilege.Identity) func(string, string) error {
	return func(currentPath, candidatePath string) error {
		replace := func() error { return update.ReplaceInstalledBinary(currentPath, candidatePath) }
		if identity == nil {
			return replace()
		}
		return privilege.WithRootIdentity(replace)
	}
}

func updateTorMetrics(manager *torservice.Manager) {
	if manager == nil {
		return
	}
	registry := server.MetricsRegistry()
	if registry == nil {
		return
	}
	state := manager.Snapshot()
	registry.SetTorStatus(state.Enabled, state.Running, state.CircuitEstablished)
}

func cleanupRetiredPGPKeyStore(ctx context.Context, store *database.Store, files *openpgp.Files, now time.Time) error {
	if store == nil || files == nil {
		return nil
	}
	value, err := store.AppSecret(ctx, "pgp.retired_at")
	if err != nil || strings.TrimSpace(value) == "" {
		return err
	}
	retiredAt, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return fmt.Errorf("read retired PGP timestamp: %w", err)
	}
	if now.UTC().Sub(retiredAt) < 30*24*time.Hour {
		return nil
	}
	if err := files.RetireOldPrivate(); err != nil {
		return err
	}
	if err := store.SetAppSecret(ctx, "pgp.retired_at", ""); err != nil {
		return err
	}
	log.Printf("security.retired_pgp_key_removed age_days=%d", int(now.UTC().Sub(retiredAt).Hours()/24))
	return nil
}

func cleanupRetiredPGPKey(configDir string, now time.Time) error {
	keyPath := filepath.Join(configDir, "security", "pgp.priv.old.asc.enc")
	if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect retired PGP key: %w", err)
	}
	retiredAtPath := keyPath + ".retired_at"
	retiredAtData, err := os.ReadFile(retiredAtPath)
	if errors.Is(err, os.ErrNotExist) {
		file, createErr := os.OpenFile(retiredAtPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if createErr != nil && !errors.Is(createErr, os.ErrExist) {
			return fmt.Errorf("record retired PGP key time: %w", createErr)
		}
		if createErr == nil {
			if _, writeErr := fmt.Fprintln(file, now.UTC().Format(time.RFC3339Nano)); writeErr != nil {
				_ = file.Close()
				return fmt.Errorf("record retired PGP key time: %w", writeErr)
			}
			if closeErr := file.Close(); closeErr != nil {
				return fmt.Errorf("record retired PGP key time: %w", closeErr)
			}
			return nil
		}
		retiredAtData, err = os.ReadFile(retiredAtPath)
	}
	if err != nil {
		return fmt.Errorf("read retired PGP key time: %w", err)
	}
	retiredAt, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(retiredAtData)))
	if err != nil {
		return fmt.Errorf("parse retired PGP key time: %w", err)
	}
	if now.Sub(retiredAt) < 30*24*time.Hour {
		return nil
	}
	if err := os.Remove(keyPath); err != nil {
		return fmt.Errorf("remove retired PGP key: %w", err)
	}
	if err := os.Remove(retiredAtPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove retired PGP key time: %w", err)
	}
	log.Printf("security.retired_pgp_key_removed age_days=%d", int(now.Sub(retiredAt).Hours()/24))
	return nil
}

func printServiceHelp(language string) {
	status := svcmgr.CurrentStatus()
	installed := i18n.Translate(language, "cli.server_service_not_installed")
	if status.Installed {
		installed = i18n.Translate(language, "cli.server_service_installed")
	}
	if status.State == "" {
		status.State = "stopped"
	}
	if status.AutoStart == "" {
		status.AutoStart = "disabled"
	}
	state := i18n.Translate(language, "cli.server_service_state_"+status.State)
	autoStart := i18n.Translate(language, "cli.server_service_state_"+status.AutoStart)
	pid := status.PID
	if pid == "" {
		pid = "—"
	}
	help := i18n.TranslateFormat(language, "cli.server_service_help", map[string]string{
		"autostart": autoStart,
		"pid":       pid,
		"service":   installed,
		"state":     state,
	})
	fmt.Println(help)
}

func printMaintenanceHelp(language string) {
	help := i18n.TranslateFormat(language, "cli.server_maintenance_help", map[string]string{
		"backup_dir":   paths.BackupDir(),
		"binary":       executableName(),
		"project_name": "wordList",
	})
	fmt.Println(help)
}

func printHelp(language string) {
	help := i18n.TranslateFormat(language, "cli.server_help", map[string]string{
		"binary":  executableName(),
		"version": Version,
	})
	fmt.Println(help)
}
func executableName() string {
	name := filepath.Base(os.Args[0])
	if strings.HasSuffix(name, ".test") {
		return "wordList"
	}
	return name
}

func printStartup(cfg *config.ServerConfig, torManager *torservice.Manager, i2pManager *i2pservice.Manager) {
	cfg.ReadLock()
	defer cfg.ReadUnlock()
	server.ConfigureURLResolver(cfg)
	baseURL, resolved := server.BuildStartupURL("")
	urls := make([]string, 0, 1)
	if !resolved {
		log.Print("WARN: unable to resolve public hostname; absolute URLs omitted")
	} else {
		urls = append(urls, baseURL)
	}
	options := cfg.CLI.Runtime
	var forceColor *bool
	if options.Set["color"] && options.Color != "auto" {
		value := options.Color == "on"
		forceColor = &value
	}
	modeLabel := mode.GetAppMode().String()
	if mode.IsDebugEnabled() {
		modeLabel += " [debugging]"
	}
	onionURL, i2pURL := startupOverlayURLs(torManager, i2pManager)
	adminToken := cfg.Secrets.Server.Token
	if !cfg.Secrets.OperatorTokenValid() {
		adminToken = ""
	}
	language := i18n.ResolveLanguage(options.Lang, "")
	serverbanner.PrintServerStartupBanner(serverbanner.ServerBannerInfo{
		AppName: "wordList", Version: Version, AppMode: modeLabel,
		StartupDatetime: commonformat.FormatTimeInZone(time.Now(), language, commonformat.ConfiguredTimeZone()), URLs: urls,
		OnionURL: onionURL, I2PURL: i2pURL, AdminToken: adminToken,
		AdminTokenGenerated: cfg.Secrets.GeneratedOperatorToken,
		ForceColor:          forceColor, Lang: language,
	})
}

func startupOverlayURLs(torManager *torservice.Manager, i2pManager *i2pservice.Manager) (string, string) {
	torEnabled := torManager != nil && torManager.Snapshot().Enabled
	i2pEnabled := i2pManager != nil && i2pManager.Snapshot().Enabled
	if !torEnabled && !i2pEnabled {
		return "", ""
	}
	timeout := time.NewTimer(overlayStartupWait)
	defer timeout.Stop()
	ticker := time.NewTicker(overlayStartupPollInterval)
	defer ticker.Stop()
	var onionURL, i2pURL string
	for {
		if torEnabled && torManager.LifecycleState() == "running" {
			if address := torManager.OnionAddress(); address != "" {
				onionURL = "http://" + address
			}
		}
		if i2pEnabled {
			snapshot := i2pManager.Snapshot()
			if snapshot.Running {
				if address := i2pManager.EepsiteAddress(); address != "" {
					i2pURL = "http://" + address
				}
			}
		}
		if (!torEnabled || onionURL != "") && (!i2pEnabled || i2pURL != "") {
			return onionURL, i2pURL
		}
		select {
		case <-timeout.C:
			return onionURL, i2pURL
		case <-ticker.C:
		}
	}
}

func serveDatabaseStartupMaintenance(cfg *config.ServerConfig, listeners []net.Listener, databasePath, pidPath, backupDirectory string, remoteLogs *remotelog.Manager, initialErr error) {
	var offlineCacheStore *database.Store
	if cfg != nil && cfg.Server.Database.EffectiveDriver() == "libsql" {
		cachePath := cfg.Server.Database.Cache.Path
		if strings.TrimSpace(cachePath) == "" {
			cachePath = filepath.Join(paths.DatabaseDir(), "cache.db")
		}
		cached, cacheErr := database.OpenOfflineCache(cachePath, 5, cfg.Server.Database.Cache.MaxAgeDuration, true)
		if cacheErr == nil {
			if keyErr := cached.SetDatabaseMirrorEncryptionKey(cfg.Secrets.EncryptionKey); keyErr != nil {
				cacheErr = keyErr
				_ = cached.Close()
			}
		}
		if cacheErr == nil {
			offlineCacheStore = cached
			log.Printf("maintenance: serving eligible reads from the synchronized local cache in read-only mode")
		} else {
			log.Printf("WARN: offline database cache is unavailable; serving health endpoints only")
		}
	}
	defer func() {
		if offlineCacheStore != nil {
			_ = offlineCacheStore.Close()
		}
	}()
	settings := cfg.Server.Maintenance
	var startupAudit *audit.Logger
	cfg.ReadLock()
	auditConfig := cfg.Server.Logs.Audit
	cfg.ReadUnlock()
	if auditConfig.Enabled {
		options := []audit.Option{audit.WithFilename(auditConfig.Filename), audit.WithUserAgent(auditConfig.IncludeUserAgent)}
		if remoteLogs != nil {
			options = append(options, audit.WithRemoteSink(func(timestamp time.Time, level, line string) {
				remoteLogs.Publish("audit", level, timestamp, line)
			}))
		}
		if opened, err := audit.Open(paths.LogDir(), options...); err != nil {
			log.Printf("WARN: startup maintenance audit log unavailable: %v", err)
		} else {
			startupAudit = opened
			server.SetAuditLogger(startupAudit)
		}
	}
	defer func() {
		server.SetAuditLogger(nil)
		if startupAudit != nil {
			if err := startupAudit.Close(); err != nil {
				log.Printf("WARN: startup maintenance audit log close failed: %v", err)
			}
		}
	}()
	interval := settings.SelfHealing.RetryIntervalDuration
	if interval <= 0 {
		interval = 30 * time.Second
	}
	stateReason, stateMessage, stateGuidance := "database_connection", "Database connection failed during startup", databaseStartupGuidance()
	var startupAnomaly *database.IntegrityAnomaly
	if errors.As(initialErr, &startupAnomaly) {
		stateReason = "database_integrity"
		stateMessage = "Database integrity check failed"
		stateGuidance = server.DatabaseIntegrityMaintenanceGuidance()
		server.RecordDatabaseAnomaly(startupAnomaly, "startup")
	}
	state := &server.MaintenanceHealthState{
		Reason: stateReason, Message: stateMessage,
		Guidance: stateGuidance,
		Since:    time.Now().UTC(), RetryAfter: interval,
		SelfHealing: server.SelfHealingHealthInfo{Enabled: true},
	}
	if filesystemErr := probeCriticalFilesystem(context.Background()); filesystemErr != nil {
		log.Printf("WARN maintenance: filesystem probe failed: %s", filesystemErr.Error())
		state.Guidance = append(state.Guidance, filesystemStartupGuidance()...)
	}
	for _, guidance := range state.Guidance {
		log.Printf("maintenance guidance: %s", guidance)
	}
	next := time.Now().UTC().Add(interval).Format(time.RFC3339)
	state.SelfHealing.NextAttempt = &next
	server.SetMaintenanceHealth(state)
	server.RecordAudit(audit.Event{Event: "server.maintenance_entered", Category: "server", Severity: "error", Actor: audit.Actor{Type: "system"}, Result: "failure", Reason: state.Reason, Details: map[string]any{"reason": state.Reason}})
	srv := server.NewWithEmailManager(cfg, Version, offlineCacheStore, nil)
	enqueueAdminWebhook(context.Background(), "server.maintenance_entered", "Server entered maintenance mode", "The server entered maintenance mode after a critical failure.", "critical")
	mailer := email.NewManager(smtpConfigFrom(cfg))
	initialReason := state.Reason
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := mailer.Reconfigure(ctx, smtpConfigFrom(cfg)); err != nil {
			log.Printf("WARN: startup maintenance SMTP configuration failed; notification could not be sent")
			return
		}
		sendMaintenanceNotice(cfg, mailer, initialReason, false, 0, 0)
	}()

	sslEnabled := cfg.Server.SSL.Enabled || cfg.Server.SSL.LetsEncrypt.Enabled
	var lifecycle *sslmanager.Lifecycle
	var issuer *sslmanager.ACMEIssuer
	if sslEnabled {
		var lifecycleErr error
		lifecycle, lifecycleErr = sslmanager.NewLifecycle(sslmanager.LifecycleConfig{ConfigDir: paths.ConfigDir(), Domains: configuredSSLDomains(cfg)})
		if lifecycleErr != nil {
			log.Printf("WARN: startup maintenance TLS lifecycle unavailable: %v", lifecycleErr)
			lifecycle = nil
		}
		if lifecycle != nil && cfg.Server.SSL.LetsEncrypt.Enabled {
			issuer, lifecycleErr = sslmanager.NewACMEIssuer(acmeConfig(cfg, paths.ConfigDir()))
			if lifecycleErr != nil {
				log.Printf("WARN: startup maintenance ACME issuer unavailable: %v", lifecycleErr)
				issuer = nil
			}
		}
	}
	if issuer != nil {
		srv.Handler = issuer.HTTPHandler(srv.Handler)
	}

	errChan := make(chan error, 1)
	served := 0
	for index, listener := range listeners {
		serveListener := listener
		secureListener := listenerPort(listener) == 443 || len(listeners) == 2 && index == 1
		if secureListener {
			tlsConfig, tlsErr := serverTLSConfig(cfg, configuredSSLDomains(cfg), lifecycle, issuer)
			if tlsErr != nil {
				log.Printf("ERROR: startup maintenance cannot serve HTTPS health endpoint: %v", tlsErr)
				_ = listener.Close()
				continue
			}
			serveListener = tls.NewListener(listener, tlsConfig)
		}
		served++
		go func(listener net.Listener) {
			if serveErr := srv.Serve(listener); serveErr != nil && serveErr != http.ErrServerClosed {
				select {
				case errChan <- serveErr:
				default:
				}
			}
		}(serveListener)
	}
	if served == 0 {
		log.Printf("ERROR: no listener can serve the startup maintenance health endpoint")
	} else {
		log.Printf("maintenance: health-only endpoint available at /api/v1/server/healthz")
	}
	configWatchCtx, stopConfigWatch := context.WithCancel(context.Background())
	previousComplianceStandards := effectiveComplianceStandards(cfg)
	configWatchDone := config.WatchConfigWithAuditCallbacks(configWatchCtx, cfg, func() {
		cfg.ReadLock()
		server.ConfigureURLResolver(cfg)
		cfg.ReadUnlock()
		applyDebugSettings(cfg)
		currentComplianceStandards := effectiveComplianceStandards(cfg)
		recordComplianceStandardChanges(previousComplianceStandards, currentComplianceStandards)
		previousComplianceStandards = currentComplianceStandards
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := mailer.Reconfigure(ctx, smtpConfigFrom(cfg)); err != nil {
			log.Printf("WARN: startup maintenance SMTP reload failed; notifications may be unavailable")
		}
	}, recordConfigurationReload, recordConfigurationReloadRejected)
	defer func() {
		stopConfigWatch()
		<-configWatchDone
	}()
	quit := make(chan os.Signal, 1)
	ignoreHangup()
	signal.Notify(quit, gracefulShutdownSignals()...)
	defer signal.Stop(quit)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	attempts := 0
	tickerChannel := ticker.C
	for {
		select {
		case <-quit:
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			_ = srv.Shutdown(ctx)
			cancel()
			if pidPath != "" {
				if removeErr := privilege.RemovePIDFile(pidPath); removeErr != nil {
					log.Printf("WARN: startup maintenance PID file cleanup failed: %v", removeErr)
				}
			}
			return
		case serveErr := <-errChan:
			log.Printf("ERROR startup maintenance HTTP server failed: %v", serveErr)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			_ = srv.Shutdown(ctx)
			cancel()
			return
		case <-tickerChannel:
			cfg.ReadLock()
			settings = cfg.Server.Maintenance
			cfg.ReadUnlock()
			if settings.SelfHealing.RetryIntervalDuration > 0 && settings.SelfHealing.RetryIntervalDuration != interval {
				interval = settings.SelfHealing.RetryIntervalDuration
				ticker.Reset(interval)
			}
			if attempts > 0 && settings.SelfHealing.MaxAttempts > 0 && attempts >= settings.SelfHealing.MaxAttempts {
				continue
			}
			attempts++
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			candidate, openErr := openConfiguredDatabase(cfg, databasePath, 25)
			filesystemErr := probeCriticalFilesystem(ctx)
			filesystemOnlyFailure := openErr == nil && filesystemErr != nil
			cancel()
			if filesystemOnlyFailure {
				_ = candidate.Close()
				openErr = filesystemErr
			}
			if openErr == nil {
				if closeErr := candidate.Close(); closeErr != nil {
					log.Printf("WARN: recovered startup database close failed before restart: %v", closeErr)
				}
				log.Printf("maintenance: startup database recovered; restarting into normal service")
				server.RecordAudit(audit.Event{Event: "server.maintenance_exited", Category: "server", Severity: "info", Actor: audit.Actor{Type: "system"}, Result: "success", Source: "scheduler", Details: map[string]any{"reason": state.Reason, "duration_seconds": int64(time.Since(state.Since).Seconds()), "attempts": attempts}})
				server.SetMaintenanceHealth(nil)
				sendMaintenanceNotice(cfg, mailer, state.Reason, true, time.Since(state.Since), attempts)
				if offlineCacheStore != nil {
					if closeErr := offlineCacheStore.Close(); closeErr != nil {
						log.Printf("WARN: offline database cache close failed before restart: %v", closeErr)
					}
					offlineCacheStore = nil
				}
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				_ = srv.Shutdown(ctx)
				cancel()
				server.SetAuditLogger(nil)
				if startupAudit != nil {
					if closeErr := startupAudit.Close(); closeErr != nil {
						log.Printf("WARN: startup maintenance audit log close failed before restart: %v", closeErr)
					}
					startupAudit = nil
				}
				if restartErr := update.RestartSelf(); restartErr != nil {
					log.Printf("ERROR: service restart after database recovery failed: %v", restartErr)
					return
				}
				return
			}
			log.Printf("ERROR maintenance: startup database retry %d failed: %s", attempts, sanitizeDatabaseError(openErr.Error()))
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
			if cleanupErr := cleanupMaintenanceStorage(cleanupCtx, cfg, backupDirectory); cleanupErr != nil {
				log.Printf("WARN maintenance: startup storage cleanup failed: %v", cleanupErr)
			}
			cleanupCancel()
			stateReason, stateMessage, stateGuidance := "database_connection", "Database connection failed during startup", databaseStartupGuidance()
			readable := false
			var retryAnomaly *database.IntegrityAnomaly
			if errors.As(openErr, &retryAnomaly) {
				stateReason, stateMessage, stateGuidance = "database_integrity", "Database integrity check failed", server.DatabaseIntegrityMaintenanceGuidance()
				if state.Reason != "database_integrity" {
					server.RecordDatabaseAnomaly(retryAnomaly, "startup")
				}
			} else if filesystemOnlyFailure {
				stateReason, stateGuidance = maintenance.FailureReason(filesystemErr), filesystemStartupGuidance()
				if stateReason == "filesystem_read" {
					stateMessage = "A required filesystem file is unreadable during startup"
				} else {
					stateMessage = "A required filesystem path is unavailable during startup"
				}
				readable = true
			}
			state = &server.MaintenanceHealthState{
				Reason: stateReason, Message: stateMessage, Guidance: stateGuidance,
				Since: state.Since, RetryAfter: interval, Readable: readable,
				SelfHealing: server.SelfHealingHealthInfo{Enabled: settings.SelfHealing.MaxAttempts == 0 || attempts < settings.SelfHealing.MaxAttempts, Attempts: attempts},
			}
			server.SetMaintenanceHealth(state)
			for _, guidance := range state.Guidance {
				log.Printf("maintenance guidance: %s", guidance)
			}
			last := time.Now().UTC().Format(time.RFC3339)
			state.SelfHealing.LastAttempt = &last
			if state.SelfHealing.Enabled {
				next := time.Now().UTC().Add(interval).Format(time.RFC3339)
				state.SelfHealing.NextAttempt = &next
			} else {
				state.SelfHealing.Exhausted = true
				server.RecordAudit(audit.Event{Event: "server.self_healing_exhausted", Category: "server", Severity: "critical", Actor: audit.Actor{Type: "system"}, Result: "failure", Source: "scheduler", Reason: state.Reason, Details: map[string]any{"reason": state.Reason, "attempts": attempts}})
				enqueueAdminWebhook(context.Background(), "server.self_healing_exhausted", "Server recovery failed", "Automatic recovery attempts were exhausted; operator intervention is required.", "critical")
				sendMaintenanceNotice(cfg, mailer, "self_healing_exhausted", false, time.Since(state.Since), attempts)
				tickerChannel = nil
				log.Printf("ERROR maintenance: startup self-healing exhausted; resolve the database issue and restart the service")
			}
		}
	}
}

func openConfiguredDatabase(cfg *config.ServerConfig, defaultPath string, readers int) (*database.Store, error) {
	if cfg == nil {
		return nil, errors.New("database configuration is unavailable")
	}
	settings := cfg.Server.Database
	driver := settings.EffectiveDriver()
	if settings.URL != "" && driver == "" {
		return nil, errors.New("server.database.url has an unsupported connection form; use the URL form")
	}
	switch driver {
	case "libsql":
		if strings.TrimSpace(settings.URL) == "" {
			return nil, errors.New("server.database.url is required for the libsql driver")
		}
		token := settings.Token
		return database.OpenLibSQLDeferred(settings.URL, token, readers)
	case "sqlite":
		path, err := configuredSQLiteDatabasePath(settings, defaultPath)
		if err != nil {
			return nil, err
		}
		return database.OpenSQLite(path, readers)
	default:
		return nil, fmt.Errorf("unsupported server.database.driver %q", driver)
	}
}

func configuredSQLiteDatabasePath(settings config.DatabaseConfig, defaultPath string) (string, error) {
	path, err := filepath.Abs(defaultPath)
	if err != nil {
		return "", fmt.Errorf("resolve default SQLite path: %w", err)
	}
	if strings.TrimSpace(settings.URL) == "" {
		return filepath.Clean(path), nil
	}
	endpoint := strings.TrimSpace(settings.URL)
	windowsPath := len(endpoint) >= 3 && ((endpoint[0] >= 'a' && endpoint[0] <= 'z') || (endpoint[0] >= 'A' && endpoint[0] <= 'Z')) && endpoint[1] == ':' && (endpoint[2] == '/' || endpoint[2] == '\\')
	if windowsPath {
		path, err := filepath.Abs(filepath.Clean(endpoint))
		if err != nil {
			return "", errors.New("server.database.url is invalid; use the URL form")
		}
		return path, nil
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", errors.New("server.database.url is invalid; use the URL form")
	}
	if parsed.Scheme != "" && parsed.Scheme != "file" {
		return "", errors.New("server.database.url has an unsupported SQLite connection form")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.Contains(endpoint, "#") {
		return "", errors.New("server.database.url has unsupported SQLite URL options")
	}
	if parsed.Scheme == "file" {
		if parsed.User != nil || parsed.Host != "" && parsed.Host != "localhost" {
			return "", errors.New("server.database.url has unsupported SQLite URL options")
		}
		path = parsed.Path
		if path == "" {
			path = parsed.Opaque
		}
	} else {
		path = endpoint
	}
	if strings.TrimSpace(path) == "" {
		return "", errors.New("SQLite database path is empty")
	}
	if runtime.GOOS == "windows" && len(path) >= 3 && path[0] == '/' && path[2] == ':' {
		path = path[1:]
	}
	path = filepath.FromSlash(path)
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(defaultPath), path)
	}
	resolved, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve SQLite database path: %w", err)
	}
	return filepath.Clean(resolved), nil
}

func databaseStartupGuidance() []string {
	return []string{
		"Run `wordList db status` and inspect the server log for database errors.",
		"Verify the configured SQLite path is readable and writable, or verify the remote database host and credentials.",
		"Check available disk space and the ownership and permissions of the database directory.",
	}
}

func filesystemStartupGuidance() []string {
	return []string{
		"Check free space with `df -h` and inspect the reported path with `stat`.",
		"Verify the service account owns the required directory and has the configured private permissions.",
		"Check whether the filesystem is mounted read-only and review system security policy logs.",
	}
}

func cleanupMaintenanceStorage(ctx context.Context, cfg *config.ServerConfig, backupDirectory string) error {
	if cfg == nil {
		return errors.New("maintenance cleanup configuration is unavailable")
	}
	cfg.ReadLock()
	cleanupSettings := cfg.Server.Maintenance.Cleanup
	backupSettings := cfg.Server.Backup.Retention
	cfg.ReadUnlock()
	return maintenance.CleanupStorage(ctx, maintenanceStoragePaths(backupDirectory), maintenance.CleanupOptions{
		DiskThreshold:    cleanupSettings.DiskThreshold,
		LogRetentionDays: cleanupSettings.LogRetentionDays,
		BackupRetention: backup.Retention{
			MaxBackups: backupSettings.MaxBackups, KeepWeekly: backupSettings.KeepWeekly,
			KeepMonthly: backupSettings.KeepMonthly, KeepYearly: backupSettings.KeepYearly,
			MaxTotalSize: backupSettings.MaxTotalSize,
		},
		Audit: func(event string, details map[string]any) {
			server.RecordAudit(schedulerAuditEvent(event, "backup", "info", "success", "", details))
		},
	})
}

func probeCriticalFilesystem(ctx context.Context) error {
	return maintenance.ProbeCriticalFilesystem(ctx, maintenanceStoragePaths(""))
}

func maintenanceStoragePaths(backupDirectory string) maintenance.StoragePaths {
	return maintenance.StoragePaths{
		Config: paths.ConfigDir(), Data: paths.DataDir(), Database: paths.DatabaseDir(),
		Logs: paths.LogDir(), Backup: backupDirectory,
		Temp: filepath.Join(os.TempDir(), "apimgr"),
	}
}

func sendMaintenanceNotice(cfg *config.ServerConfig, mailer *email.Manager, reason string, recovered bool, elapsed time.Duration, attempts int) {
	if cfg == nil {
		return
	}
	if reason == "self_healing_exhausted" {
		if err := writeMaintenanceRecoveryNotice(paths.DataDir(), time.Now().UTC().Add(-elapsed)); err != nil {
			log.Printf("WARN: maintenance recovery notice could not be persisted: %v", err)
		}
	}
	if mailer == nil || !mailer.Ready() {
		return
	}
	cfg.ReadLock()
	maintenanceSettings := cfg.Server.Maintenance.Notify
	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	recipient := strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	if reason != "self_healing_exhausted" && (recovered && !maintenanceSettings.OnExit || !recovered && !maintenanceSettings.OnEnter) {
		cfg.ReadUnlock()
		return
	}
	cfg.ReadUnlock()
	if recovered {
		sendOperatorEmail(cfg, mailer, true, "maintenance_recovered", map[string]string{
			"reason": reason,
			"since":  time.Now().UTC().Add(-elapsed).Format(time.RFC3339),
		})
		return
	}
	if recipient == "" {
		return
	}
	if appName == "" {
		appName = "wordList"
	}
	appURL := server.BuildURL(nil, "")
	parsedURL, err := url.Parse(appURL)
	if err != nil || parsedURL.Hostname() == "" {
		return
	}
	templateName := "maintenance_entered"
	if reason == "self_healing_exhausted" {
		templateName = "maintenance_exhausted"
	}
	template, err := email.LoadTemplate(filepath.Join(paths.ConfigDir(), "template", "email"), templateName)
	if err != nil {
		log.Printf("WARN: %s email template failed: %v", templateName, err)
		return
	}
	values := map[string]string{
		"app_name": appName, "app_url": appURL, "fqdn": parsedURL.Hostname(),
		"timestamp": time.Now().UTC().Format(time.RFC3339), "reason": localizedMaintenanceEmailReason(operatorEmailLanguage(cfg), reason),
		"health_url": appURL + "/api/v1/server/healthz",
		"attempts":   strconv.Itoa(attempts), "elapsed": elapsed.Round(time.Second).String(),
	}
	_ = sendOperatorEmailTemplate(cfg, mailer, templateName, template, values, 20*time.Second)
}

func localizedMaintenanceEmailReason(language, reason string) string {
	key := map[string]string{
		"database_connection":    "error.maintenance_database_failure",
		"database_integrity":     "error.maintenance_database_integrity_failure",
		"filesystem_read":        "error.maintenance_filesystem_read",
		"filesystem_missing":     "error.maintenance_filesystem_unavailable",
		"filesystem_space":       "error.maintenance_filesystem_unavailable",
		"filesystem_permissions": "error.maintenance_filesystem_unavailable",
		"filesystem_mount":       "error.maintenance_filesystem_unavailable",
		"filesystem_write":       "error.maintenance_filesystem_unavailable",
	}[reason]
	if key == "" {
		return i18n.Translate(language, "error.maintenance_database_failure")
	}
	return i18n.Translate(language, key)
}

func auditNullable(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func auditTargetType(target *audit.Target) any {
	if target == nil {
		return nil
	}
	return target.Type
}

func auditTargetID(target *audit.Target) any {
	if target == nil || target.ID == "" {
		return nil
	}
	return target.ID
}

func checkStatus(language string) error {
	cfg, err := config.LoadForReload()
	if err != nil || cfg == nil {
		message := i18n.Translate(language, "cli.server_status_config_error")
		if err != nil {
			return fmt.Errorf("%s: %w", message, err)
		}
		return errors.New(message)
	}
	port := cfg.Server.Port
	if configuredPort := os.Getenv("PORT"); configuredPort != "" {
		port = configuredPort
	}
	healthPort, err := statusHealthPort(port)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.Translate(language, "cli.server_status_config_error"), err)
	}
	addr := fmt.Sprintf("http://localhost:%s/api/%s/server/healthz", healthPort, cfg.Server.APIVersion)

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(addr)
	if err != nil {
		if runtime.GOOS == "windows" {
			fmt.Println(windowsServiceStatusText(language, svcmgr.CurrentStatus()))
		}
		return fmt.Errorf("%s: %w", i18n.Translate(language, "cli.server_status_unreachable"), err)
	}
	if resp.StatusCode != http.StatusOK {
		if err := resp.Body.Close(); err != nil {
			if runtime.GOOS == "windows" {
				fmt.Println(windowsServiceStatusText(language, svcmgr.CurrentStatus()))
			}
			return fmt.Errorf("%s: %w", i18n.Translate(language, "cli.server_status_close_error"), err)
		}
		if runtime.GOOS == "windows" {
			fmt.Println(windowsServiceStatusText(language, svcmgr.CurrentStatus()))
		}
		return errors.New(i18n.TranslateFormat(language, "cli.server_status_unhealthy", map[string]string{"status": strconv.Itoa(resp.StatusCode)}))
	}
	var health struct {
		Uptime   string `json:"uptime"`
		Features struct {
			Tor struct {
				Enabled  bool   `json:"enabled"`
				Running  bool   `json:"running"`
				Hostname string `json:"hostname"`
			} `json:"tor"`
			I2P struct {
				State    string `json:"state"`
				Provider string `json:"provider"`
			} `json:"i2p"`
		} `json:"features"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&health)
	closeErr := resp.Body.Close()
	if decodeErr != nil {
		if runtime.GOOS == "windows" {
			fmt.Println(windowsServiceStatusText(language, svcmgr.CurrentStatus()))
		}
		return fmt.Errorf("%s: %w", i18n.Translate(language, "cli.server_status_decode_error"), decodeErr)
	}
	if closeErr != nil {
		if runtime.GOOS == "windows" {
			fmt.Println(windowsServiceStatusText(language, svcmgr.CurrentStatus()))
		}
		return fmt.Errorf("%s: %w", i18n.Translate(language, "cli.server_status_close_error"), closeErr)
	}
	fmt.Println(i18n.Translate(language, "cli.server_status_running"))
	fmt.Println(i18n.TranslateFormat(language, "cli.server_status_port", map[string]string{"value": port}))
	fmt.Println(i18n.TranslateFormat(language, "cli.server_status_mode", map[string]string{"value": cfg.Server.Mode}))
	fmt.Println(i18n.TranslateFormat(language, "cli.server_status_uptime", map[string]string{"value": health.Uptime}))
	if runtime.GOOS == "windows" {
		fmt.Println(windowsServiceStatusText(language, svcmgr.CurrentStatus()))
	}
	switch {
	case !health.Features.Tor.Enabled:
		fmt.Println(i18n.TranslateFormat(language, "cli.server_status_tor", map[string]string{"value": i18n.Translate(language, "cli.server_status_state_disabled")}))
	case health.Features.Tor.Running:
		fmt.Println(i18n.TranslateFormat(language, "cli.server_status_tor", map[string]string{"value": i18n.Translate(language, "cli.server_status_state_connected")}))
		address := localTorHostname()
		if address == "" && validOverlayHostname(health.Features.Tor.Hostname, 62, ".onion") {
			address = health.Features.Tor.Hostname
		}
		if address != "" {
			fmt.Println(i18n.TranslateFormat(language, "cli.server_status_address", map[string]string{"value": address}))
		}
	default:
		fmt.Println(i18n.TranslateFormat(language, "cli.server_status_tor", map[string]string{"value": i18n.Translate(language, "cli.server_status_state_unavailable")}))
	}
	i2pState := health.Features.I2P.State
	if i2pState == "" {
		i2pState = "disabled"
	}
	switch i2pState {
	case "disabled", "no_provider", "starting", "building", "running", "error":
	default:
		i2pState = "error"
	}
	i2pStateKey := "cli.server_status_state_" + i2pState
	provider := health.Features.I2P.Provider
	if provider != "i2pd" && provider != "sam" {
		provider = ""
	}
	providerSuffix := ""
	if i2pState == "running" && provider != "" {
		providerSuffix = " (" + provider + ")"
	}
	fmt.Println(i18n.TranslateFormat(language, "cli.server_status_i2p", map[string]string{
		"state":    i18n.Translate(language, i2pStateKey),
		"provider": providerSuffix,
	}))
	if i2pState == "running" {
		if address := localI2PHostname(); address != "" {
			fmt.Println(i18n.TranslateFormat(language, "cli.server_status_address", map[string]string{"value": address}))
		}
	}
	return nil
}

func windowsServiceStatusText(language string, status svcmgr.ServiceStatus) string {
	state := strings.ToLower(strings.TrimSpace(status.State))
	if state != "running" && state != "stopped" {
		state = "unknown"
	}
	return i18n.TranslateFormat(language, "cli.server_status_windows_service", map[string]string{
		"value": i18n.Translate(language, "cli.server_service_state_"+state),
	})
}

func statusHealthPort(configured string) (string, error) {
	ports, err := privilege.ParseListenPorts(configured)
	if err != nil {
		return "", fmt.Errorf("invalid server port %q: %w", configured, err)
	}
	return ports[0], nil
}

func localI2PHostname() string {
	return localOverlayHostname("i2p", 60, ".b32.i2p")
}

func localTorHostname() string {
	return localOverlayHostname("tor", 62, ".onion")
}

func localOverlayHostname(overlay string, wantLength int, suffix string) string {
	dataDir := paths.DataDir()
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	path := filepath.Join(dataDir, overlay, "site", "hostname")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	address := strings.TrimSpace(string(data))
	if !validOverlayHostname(address, wantLength, suffix) {
		return ""
	}
	return address
}

func validOverlayHostname(address string, wantLength int, suffix string) bool {
	if len(address) != wantLength || !strings.HasSuffix(address, suffix) {
		return false
	}
	for _, char := range address[:len(address)-len(suffix)] {
		if char < 'a' || char > 'z' {
			if char < '2' || char > '7' {
				return false
			}
		}
	}
	return true
}

func handleUpdateCommand(command string, args []string, languages ...string) error {
	return handleUpdateCommandWithBinaryReplacer(command, args, nil, languages...)
}

func handleUpdateCommandWithBinaryReplacer(command string, args []string, replaceBinary func(string, string) error, languages ...string) error {
	language := "en"
	if len(languages) > 0 {
		language = languages[0]
	}
	branchCommand := command == "branch"
	if channel, err := update.NormalizeBranch(command); err == nil && command != "" {
		command, args, branchCommand = "branch", []string{channel}, true
	}
	if branchCommand {
		if len(args) != 1 {
			return errors.New(i18n.Translate(language, "cli.server_update_branch_usage"))
		}
		channel, err := update.NormalizeBranch(args[0])
		if err != nil {
			return errors.New(i18n.TranslateFormat(language, "cli.server_update_invalid_branch", map[string]string{"branch": args[0]}))
		}
		if err := config.SaveUpdateBranch(channel); err != nil {
			return err
		}
		fmt.Println(i18n.TranslateFormat(language, "cli.server_update_channel_set", map[string]string{"channel": channel}))
		return nil
	}
	if len(args) != 0 {
		return errors.New(i18n.TranslateFormat(language, "cli.server_update_unexpected_args", map[string]string{"args": strings.Join(args, " ")}))
	}
	if command == "" {
		command = "yes"
	}
	if command != "check" && command != "yes" && command != "rollback" {
		return errors.New(i18n.TranslateFormat(language, "cli.server_update_unknown_command", map[string]string{"command": command}))
	}
	if command == "rollback" {
		currentPath, err := os.Executable()
		if err != nil {
			return fmt.Errorf("%s: %w", i18n.Translate(language, "cli.server_update_executable_error"), err)
		}
		return update.Rollback(currentPath, Version, paths.ConfigDir())
	}
	cfg, err := config.LoadForReload()
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.Translate(language, "cli.server_update_config_error"), err)
	}
	buildEpoch, _ := strconv.ParseInt(BuildEpoch, 10, 64)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	release, err := update.CheckForUpdate(ctx, Version, cfg.Server.Update.Branch, buildEpoch)
	if err != nil {
		return err
	}
	if release == nil {
		fmt.Println(i18n.Translate(language, "cli.server_update_none"))
		return nil
	}
	if command == "check" {
		fmt.Println(i18n.TranslateFormat(language, "cli.server_update_available", map[string]string{"version": release.TagName}))
		return nil
	}
	var installErr error
	if replaceBinary == nil {
		installErr = update.InstallRelease(ctx, release, Version)
	} else {
		installErr = update.InstallReleaseWithReplacement(ctx, release, Version, replaceBinary)
	}
	if installErr != nil {
		return installErr
	}
	fmt.Println(i18n.TranslateFormat(language, "cli.server_update_complete", map[string]string{"version": release.TagName}))
	return nil
}

func handleServiceCommand(cmd string) error {
	return handleServiceCommandWithLanguage(cmd, "en")
}

func handleServiceCommandWithLanguage(cmd, lang string) error {
	if !privilege.IsElevated() && systemServiceAction(cmd) && svcmgr.CurrentStatus().Installed && !svcmgr.IsUserServiceInstalled() {
		return elevateServiceAction(lang)
	}
	switch cmd {
	case "--install":
		if privilege.IsElevated() {
			directories := privilege.Directories{Config: paths.ConfigDir(), Data: paths.DataDir(), Cache: paths.CacheDir(), Log: paths.LogDir(), Backup: paths.BackupDir(), PID: paths.PIDFile(), DB: paths.DatabaseDir()}
			if _, err := privilege.PrepareSystem(directories); err != nil {
				return fmt.Errorf("prepare service identity and directories: %w", err)
			}
		} else {
			if err := svcmgr.InstallUser(); err != nil {
				if errors.Is(err, svcmgr.ErrNoUserServiceAvailable) {
					fmt.Println(i18n.TranslateFormat(lang, "cli.server_service_no_user_service", map[string]string{"binary": executableName()}))
					return nil
				}
				return err
			}
			fmt.Println(i18n.Translate(lang, "cli.server_service_user_installed"))
			return nil
		}
		if err := svcmgr.Install(); err != nil {
			return err
		}
		fmt.Println(i18n.Translate(lang, "cli.server_service_installed_success"))
	case "--uninstall":
		fmt.Fprint(os.Stderr, i18n.Translate(lang, "cli.server_service_uninstall_confirm"))
		var answer string
		if _, err := fmt.Fscan(os.Stdin, &answer); err != nil {
			return fmt.Errorf("read confirmation: %w", err)
		}
		if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
			fmt.Println(i18n.Translate(lang, "cli.server_service_uninstall_cancelled"))
			return nil
		}
		dataDirectories := []string{paths.ConfigDir(), paths.DataDir(), paths.CacheDir(), paths.LogDir(), paths.BackupDir()}
		if _, _, err := validateServiceData(dataDirectories, paths.PIDFile()); err != nil {
			return err
		}
		if err := svcmgr.Uninstall(); err != nil {
			return err
		}
		if err := removeServiceData(dataDirectories, paths.PIDFile()); err != nil {
			return err
		}
		if privilege.IsElevated() {
			if err := privilege.RemoveCreatedSystemIdentity(); err != nil {
				return err
			}
		}
		fmt.Println(i18n.TranslateFormat(lang, "cli.server_service_uninstalled", map[string]string{"binary_path": svcmgr.GetBinaryPath()}))
	case "start":
		return svcmgr.Start()
	case "stop":
		return svcmgr.Stop()
	case "restart":
		return svcmgr.Restart()
	case "reload":
		return svcmgr.Reload()
	case "--disable":
		return svcmgr.Disable()
	default:
		return errors.New(i18n.TranslateFormat(lang, "cli.server_service_unknown_command", map[string]string{"command": cmd}))
	}
	return nil
}

func systemServiceAction(cmd string) bool {
	switch cmd {
	case "--uninstall", "start", "stop", "restart", "reload", "--disable":
		return true
	default:
		return false
	}
}

func elevateServiceAction(lang string) error {
	console := privilege.IsInteractive()
	desktop := privilege.HasInteractiveDesktop()
	if (!console && !desktop) || !privilege.CanEscalate() {
		return errors.New(i18n.Translate(lang, "cli.service_requires_admin"))
	}
	var reader *bufio.Reader
	if console {
		fmt.Println(i18n.TranslateFormat(lang, "cli.requires_privileges", map[string]string{"action": "Service management"}))
		fmt.Print(i18n.Translate(lang, "cli.escalate_prompt"))
		reader = bufio.NewReader(os.Stdin)
		answer, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("read escalation confirmation: %w", err)
		}
		answer = strings.TrimSpace(answer)
		if answer != "" && !affirmativeResponse(lang, answer) {
			return errors.New(i18n.Translate(lang, "cli.service_requires_admin"))
		}
	} else {
		prompt := i18n.TranslateFormat(lang, "cli.requires_privileges", map[string]string{"action": "Service management"})
		confirmed, err := privilege.ConfirmDesktopOperation(prompt + "\n\n" + i18n.Translate(lang, "cli.escalate_desktop_prompt"))
		if err != nil {
			return err
		}
		if !confirmed {
			return errors.New(i18n.Translate(lang, "cli.service_requires_admin"))
		}
	}
	args := normalizeServiceArgs(os.Args)
	if err := privilege.Elevate(args); err != nil {
		if !privilege.RunAsFallbackAvailable() {
			return err
		}
		if reader == nil {
			return err
		}
		fmt.Fprint(os.Stderr, i18n.Translate(lang, "cli.runas_fallback_prompt"))
		fallbackChoice, readErr := reader.ReadString('\n')
		if readErr != nil {
			return fmt.Errorf("read Windows runas choice: %w", readErr)
		}
		if !affirmativeResponse(lang, fallbackChoice) {
			return err
		}
		fmt.Fprint(os.Stderr, i18n.Translate(lang, "cli.runas_account_prompt"))
		account, readErr := reader.ReadString('\n')
		if readErr != nil {
			return fmt.Errorf("read Windows target account: %w", readErr)
		}
		account = strings.TrimSpace(account)
		if !privilege.ValidRunAsAccount(account) {
			return errors.New(i18n.Translate(lang, "cli.runas_account_invalid"))
		}
		return privilege.RunAs(args, account)
	}
	return nil
}

func affirmativeResponse(lang, answer string) bool {
	answer = strings.ToLower(strings.TrimSpace(answer))
	if answer == "y" || answer == "yes" {
		return true
	}
	lang = strings.ToLower(strings.SplitN(strings.TrimSpace(lang), "-", 2)[0])
	affirmative := map[string][]string{
		"es": {"s", "si", "sí"}, "fr": {"o", "oui"}, "de": {"j", "ja"},
		"it": {"s", "si", "sì"}, "ar": {"ن", "نعم"},
	}
	for _, value := range affirmative[lang] {
		if answer == value {
			return true
		}
	}
	return false
}

func handleMaintenanceMode(m string, languages ...string) error {
	language := maintenanceLanguageCode(languages...)
	mode := strings.ToLower(strings.TrimSpace(m))
	switch mode {
	case "production", "development", "debug":
	default:
		return errors.New(i18n.TranslateFormat(language, "cli.server_mode_invalid", map[string]string{"mode": m}))
	}
	if !privilege.IsElevated() {
		current, err := user.Current()
		if err != nil {
			return fmt.Errorf("identify current user: %w", err)
		}
		if current.Username != "wordList" {
			return errors.New(i18n.Translate(language, "cli.server_mode_requires_admin"))
		}
		cfg, err := config.LoadForReload()
		if err != nil {
			return fmt.Errorf("load operator credentials: %w", err)
		}
		token, err := promptSecret(i18n.Translate(language, "cli.server_mode_token_prompt"))
		if err != nil {
			return err
		}
		if !cfg.Secrets.OperatorTokenValid() || subtle.ConstantTimeCompare([]byte(token), []byte(cfg.Secrets.Server.Token)) != 1 {
			return errors.New(i18n.Translate(language, "cli.server_operator_token_invalid"))
		}
	} else {
		fmt.Fprintln(os.Stderr, i18n.Translate(language, "cli.server_mode_warning"))
	}
	if err := config.SaveServerMode(mode); err != nil {
		return err
	}
	fmt.Println(i18n.TranslateFormat(language, "cli.server_mode_set", map[string]string{"mode": mode}))
	return nil
}
