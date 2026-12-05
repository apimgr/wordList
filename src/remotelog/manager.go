// Package remotelog forwards sanitized log events to optional remote collectors.
package remotelog

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/wordList/src/config"
)

const maxAttempts = 5

var (
	secretFieldPattern = regexp.MustCompile(`(?i)(\b(?:token|password|passwd|secret|api[_ -]?key|credential|authorization|private[_ -]?key)\b["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}&]+)`)
	bearerPattern      = regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]+`)
	opaqueToken        = regexp.MustCompile(`(?i)\b(?:adm|own|mtr)_[a-z0-9_-]{16,}\b`)
)

// Event is a log record ready for asynchronous remote forwarding.
type Event struct {
	Category string
	Level    string
	Time     time.Time
	Message  string
}

// Manager owns bounded asynchronous queues and remote sink workers.
type Manager struct {
	mu             sync.RWMutex
	secretsMu      sync.RWMutex
	sinks          []*sink
	closed         bool
	dropped        atomic.Uint64
	lokiConfigured bool
	configDir      string
	service        string
	secrets        []string
	warn           func(string)
	onDrop         func(uint64)
}

// LokiDeliveryStatus is the public-safe local state of the configured Loki sink.
type LokiDeliveryStatus struct {
	Enabled         bool       `json:"enabled"`
	State           string     `json:"state"`
	QueueDepth      int        `json:"queue_depth"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureCode *string    `json:"last_failure_code"`
}

type sink struct {
	kind        string
	queue       chan Event
	stop        chan struct{}
	done        chan struct{}
	closed      sync.Once
	lastWarning atomic.Int64
	manager     *Manager
	loki        config.RemoteLokiConfig
	syslog      config.RemoteSyslogConfig
	httpClient  *http.Client
	tlsConfig   *tls.Config
	address     string
	statusMu    sync.RWMutex
	inFlight    bool
	lastSuccess time.Time
	failureCode string
}

// New creates remote workers for enabled sinks. Invalid remote settings return an
// error so callers can keep local logging active and report the failure locally.
func New(settings config.RemoteLogsConfig, configDir string, service string, secrets []string, warn func(string), onDrop func(uint64)) (*Manager, error) {
	manager := &Manager{configDir: configDir, service: service, secrets: append([]string(nil), secrets...), warn: warn, onDrop: onDrop, lokiConfigured: settings.Loki.Enabled}
	sinks, err := manager.buildSinks(settings)
	if err != nil {
		return manager, err
	}
	manager.sinks = sinks
	return manager, nil
}

// Publish queues a sanitized record without waiting for network activity.
func (manager *Manager) Publish(category, level string, timestamp time.Time, message string) {
	if manager == nil {
		return
	}
	category = strings.ToLower(strings.TrimSpace(category))
	level = strings.ToLower(strings.TrimSpace(level))
	if !allowedCategory(category) || timestamp.IsZero() {
		return
	}
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if manager.closed {
		return
	}
	event := Event{Category: category, Level: level, Time: timestamp.UTC(), Message: manager.redact(message)}
	for _, target := range manager.sinks {
		if category == "debug" && !sinkIncludesDebug(target) {
			continue
		}
		select {
		case target.queue <- event:
		default:
			manager.drop(target, "queue is full")
		}
	}
}

// DroppedEvents returns the total records dropped by all remote sink queues/workers.
func (manager *Manager) DroppedEvents() uint64 {
	if manager == nil {
		return 0
	}
	return manager.dropped.Load()
}

// LokiStatus reports bounded delivery state without exposing log contents or endpoint data.
func (manager *Manager) LokiStatus() LokiDeliveryStatus {
	status := LokiDeliveryStatus{State: "disabled"}
	if manager == nil {
		return status
	}
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	for _, target := range manager.sinks {
		if target.kind != "loki" {
			continue
		}
		status.Enabled = true
		status.QueueDepth = len(target.queue)
		target.statusMu.RLock()
		status.LastSuccessAt = nil
		if !target.lastSuccess.IsZero() {
			lastSuccess := target.lastSuccess.UTC()
			status.LastSuccessAt = &lastSuccess
		}
		status.LastFailureCode = nil
		if target.failureCode != "" {
			failureCode := target.failureCode
			status.LastFailureCode = &failureCode
		}
		switch {
		case target.inFlight:
			status.State = "sending"
		case target.failureCode != "":
			status.State = "error"
		default:
			status.State = "idle"
		}
		target.statusMu.RUnlock()
		return status
	}
	if manager.lokiConfigured {
		status.Enabled = true
		status.State = "error"
		failureCode := "configuration_invalid"
		status.LastFailureCode = &failureCode
	}
	return status
}

// Reconfigure atomically replaces workers after a validated file reload.
func (manager *Manager) Reconfigure(settings config.RemoteLogsConfig, secrets []string) error {
	if manager == nil {
		return nil
	}
	next, err := manager.buildSinks(settings)
	if err != nil {
		return err
	}
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		closeSinks(next)
		return errors.New("remote log manager is closed")
	}
	previous := manager.sinks
	manager.sinks = next
	manager.lokiConfigured = settings.Loki.Enabled
	manager.secretsMu.Lock()
	manager.secrets = append([]string(nil), secrets...)
	manager.secretsMu.Unlock()
	manager.mu.Unlock()
	closeSinks(previous)
	return nil
}

// Close stops workers and flushes queued events within a bounded deadline.
func (manager *Manager) Close() error {
	if manager == nil {
		return nil
	}
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return nil
	}
	manager.closed = true
	sinks := manager.sinks
	manager.sinks = nil
	manager.mu.Unlock()
	closeSinks(sinks)
	return nil
}

func closeSinks(sinks []*sink) {
	for _, target := range sinks {
		target.closed.Do(func() { close(target.stop) })
	}
	for _, target := range sinks {
		select {
		case <-target.done:
		case <-time.After(35 * time.Second):
			target.manager.drop(target, "shutdown flush deadline exceeded")
		}
	}
}

func sinkIncludesDebug(target *sink) bool {
	if target.kind == "loki" {
		return target.loki.IncludeDebug
	}
	return target.syslog.IncludeDebug
}

func allowedCategory(category string) bool {
	switch category {
	case "access", "server", "error", "audit", "security", "debug":
		return true
	default:
		return false
	}
}

func (manager *Manager) buildSinks(settings config.RemoteLogsConfig) ([]*sink, error) {
	var result []*sink
	if settings.Loki.Enabled {
		target, err := manager.newLokiSink(settings.Loki)
		if err != nil {
			closeSinks(result)
			return nil, fmt.Errorf("configure Loki log sink: %w", err)
		}
		result = append(result, target)
	}
	if settings.Syslog.Enabled {
		target, err := manager.newSyslogSink(settings.Syslog)
		if err != nil {
			closeSinks(result)
			return nil, fmt.Errorf("configure remote syslog sink: %w", err)
		}
		result = append(result, target)
	}
	return result, nil
}

func (manager *Manager) newLokiSink(settings config.RemoteLokiConfig) (*sink, error) {
	parsed, err := url.Parse(strings.TrimSpace(settings.PushURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !strings.HasSuffix(strings.TrimRight(parsed.Path, "/"), "/loki/api/v1/push") {
		return nil, errors.New("push_url must be an HTTP(S) Loki push URL ending in /loki/api/v1/push without URL credentials")
	}
	if settings.Auth.Type == "bearer" && strings.TrimSpace(settings.Auth.BearerToken) == "" {
		return nil, errors.New("loki bearer authentication requires server.logs.remote.loki.auth.bearer_token in secrets.yml")
	}
	if settings.Auth.Type == "basic" && (strings.TrimSpace(settings.Auth.Username) == "" || settings.Auth.Password == "") {
		return nil, errors.New("loki Basic authentication requires username and password in secrets.yml")
	}
	capacity := settings.QueueCapacity
	if capacity < 1 {
		capacity = 10000
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	target := &sink{kind: "loki", queue: make(chan Event, capacity), stop: make(chan struct{}), done: make(chan struct{}), manager: manager, loki: settings, httpClient: &http.Client{Transport: transport, Timeout: 8 * time.Second}}
	go target.runLoki()
	return target, nil
}

func (manager *Manager) newSyslogSink(settings config.RemoteSyslogConfig) (*sink, error) {
	address, err := normalizedAddress(settings.Address, settings.Transport)
	if err != nil {
		return nil, err
	}
	var tlsConfig *tls.Config
	if settings.Transport == "tls" {
		tlsConfig, err = manager.syslogTLSConfig(settings.TLS, address)
		if err != nil {
			return nil, err
		}
	}
	capacity := settings.QueueCapacity
	if capacity < 1 {
		capacity = 10000
	}
	target := &sink{kind: "syslog", queue: make(chan Event, capacity), stop: make(chan struct{}), done: make(chan struct{}), manager: manager, syslog: settings, tlsConfig: tlsConfig, address: address}
	go target.runSyslog()
	return target, nil
}

func normalizedAddress(address, transport string) (string, error) {
	address = strings.TrimSpace(address)
	if address == "" || strings.ContainsAny(address, "\r\n") {
		return "", errors.New("address is required")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		if ip := net.ParseIP(address); ip != nil {
			host = ip.String()
			port = ""
		} else if !strings.Contains(address, ":") {
			host = address
			port = ""
		} else {
			return "", errors.New("address must be a hostname or host:port")
		}
	}
	if host == "" {
		return "", errors.New("address host is required")
	}
	if port == "" {
		port = "514"
		if transport == "tls" {
			port = "6514"
		}
	} else if parsed, parseErr := strconv.Atoi(port); parseErr != nil || parsed < 1 || parsed > 65535 {
		return "", errors.New("address port must be between 1 and 65535")
	}
	return net.JoinHostPort(host, port), nil
}

func (manager *Manager) syslogTLSConfig(settings config.RemoteSyslogTLS, address string) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("syslog TLS server name could not be determined")
	}
	configValue := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: strings.Trim(host, "[]"), InsecureSkipVerify: !settings.VerifyPeer}
	if configValue.ServerName == "" {
		return nil, errors.New("syslog TLS server name could not be determined")
	}
	if settings.CAFile != "" {
		caPath, err := resolveSSLFile(manager.configDir, settings.CAFile, false)
		if err != nil {
			return nil, fmt.Errorf("resolve syslog TLS CA file: %w", err)
		}
		data, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read syslog TLS CA file: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("syslog TLS CA file contains no valid certificates")
		}
		configValue.RootCAs = roots
	}
	if settings.ClientCertFile != "" || settings.ClientKeyFile != "" {
		if settings.ClientCertFile == "" || settings.ClientKeyFile == "" {
			return nil, errors.New("syslog TLS client certificate and key must be configured together")
		}
		certPath, err := resolveSSLFile(manager.configDir, settings.ClientCertFile, false)
		if err != nil {
			return nil, fmt.Errorf("resolve syslog TLS client certificate: %w", err)
		}
		keyPath, err := resolveSSLFile(manager.configDir, settings.ClientKeyFile, true)
		if err != nil {
			return nil, fmt.Errorf("resolve syslog TLS client key: %w", err)
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load syslog TLS client identity: %w", err)
		}
		configValue.Certificates = []tls.Certificate{certificate}
	}
	return configValue, nil
}

func resolveSSLFile(configDir, filename string, private bool) (string, error) {
	if filepath.IsAbs(filename) {
		return "", errors.New("TLS files must be relative to config_dir/ssl")
	}
	clean := filepath.Clean(filename)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("TLS file path escapes config_dir/ssl")
	}
	root, err := filepath.Abs(filepath.Join(configDir, "ssl"))
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, clean)
	if relative, err := filepath.Rel(root, path); err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("TLS file path escapes config_dir/ssl")
	}
	for current := root; ; {
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("TLS file path contains a missing or symbolic-link component")
		}
		if current == path {
			if !info.Mode().IsRegular() {
				return "", errors.New("TLS file must be a regular file")
			}
			if private && info.Mode().Perm() != 0600 {
				return "", errors.New("TLS client key must have mode 0600")
			}
			return path, nil
		}
		relative, err := filepath.Rel(current, path)
		if err != nil {
			return "", err
		}
		first := strings.Split(relative, string(filepath.Separator))[0]
		current = filepath.Join(current, first)
	}
}

func (manager *Manager) redact(message string) string {
	message = bearerPattern.ReplaceAllString(message, "Bearer [REDACTED]")
	message = secretFieldPattern.ReplaceAllString(message, "$1[REDACTED]")
	message = opaqueToken.ReplaceAllString(message, "[REDACTED]")
	manager.secretsMu.RLock()
	secrets := append([]string(nil), manager.secrets...)
	manager.secretsMu.RUnlock()
	for _, secret := range secrets {
		if secret = strings.TrimSpace(secret); secret != "" {
			message = strings.ReplaceAll(message, secret, "[REDACTED]")
		}
	}
	return strings.Map(func(char rune) rune {
		if char < 0x20 && char != '\t' || char == 0x7f {
			return ' '
		}
		return char
	}, message)
}

func (target *sink) runLoki() {
	defer close(target.done)
	interval, err := time.ParseDuration(target.loki.FlushInterval)
	if err != nil || interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	batch := make([]Event, 0, target.loki.BatchSize)
	for {
		select {
		case event := <-target.queue:
			batch = append(batch, event)
			if len(batch) >= target.loki.BatchSize {
				target.flushLoki(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				target.flushLoki(batch)
				batch = batch[:0]
			}
		case <-target.stop:
			for {
				select {
				case event := <-target.queue:
					batch = append(batch, event)
					if len(batch) >= target.loki.BatchSize {
						target.flushLoki(batch)
						batch = batch[:0]
					}
				default:
					if len(batch) > 0 {
						target.flushLoki(batch)
					}
					return
				}
			}
		}
	}
}

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

func (target *sink) flushLoki(batch []Event) {
	target.statusMu.Lock()
	target.inFlight = true
	target.statusMu.Unlock()
	defer func() {
		target.statusMu.Lock()
		target.inFlight = false
		target.statusMu.Unlock()
	}()
	streams := make(map[string]*lokiStream)
	for _, event := range batch {
		labels := make(map[string]string, len(target.loki.Labels)+1)
		for key, value := range target.loki.Labels {
			if key == "service" || key == "environment" {
				labels[key] = value
			}
		}
		labels["service"] = labelsOrDefault(labels["service"], target.manager.service)
		labels["level"] = event.Level
		encodedLabels, _ := json.Marshal(labels)
		stream := streams[string(encodedLabels)]
		if stream == nil {
			stream = &lokiStream{Stream: labels}
			streams[string(encodedLabels)] = stream
		}
		stream.Values = append(stream.Values, [2]string{strconv.FormatInt(event.Time.UnixNano(), 10), event.Message})
	}
	body, err := json.Marshal(struct {
		Streams []*lokiStream `json:"streams"`
	}{Streams: streamValues(streams)})
	if err != nil {
		target.recordFailure("delivery_failed")
		target.manager.drop(target, "unable to encode Loki batch")
		return
	}
	endpoint := target.loki.PushURL
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		request, requestErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if requestErr == nil {
			request.Header.Set("Content-Type", "application/json")
			if target.loki.TenantID != "" {
				request.Header.Set("X-Scope-OrgID", target.manager.redact(target.loki.TenantID))
			}
			switch target.loki.Auth.Type {
			case "bearer":
				request.Header.Set("Authorization", "Bearer "+target.loki.Auth.BearerToken)
			case "basic":
				request.SetBasicAuth(target.loki.Auth.Username, target.loki.Auth.Password)
			}
			var response *http.Response
			response, requestErr = target.httpClient.Do(request)
			if requestErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
				_ = response.Body.Close()
				if response.StatusCode >= 200 && response.StatusCode < 300 {
					cancel()
					target.statusMu.Lock()
					target.lastSuccess = time.Now().UTC()
					target.failureCode = ""
					target.statusMu.Unlock()
					return
				}
				requestErr = fmt.Errorf("loki returned HTTP %d", response.StatusCode)
				if response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests {
					cancel()
					target.recordFailure("delivery_failed")
					target.manager.dropMany(target, uint64(len(batch)), fmt.Sprintf("Loki rejected the batch with HTTP %d", response.StatusCode))
					return
				}
			}
		}
		cancel()
		lastErr = requestErr
		if attempt+1 < maxAttempts {
			time.Sleep(backoff(attempt))
		}
	}
	target.recordFailure("delivery_failed")
	target.manager.dropMany(target, uint64(len(batch)), fmt.Sprintf("Loki delivery failed after retries: %v", lastErr))
}

func (target *sink) recordFailure(code string) {
	target.statusMu.Lock()
	target.failureCode = code
	target.statusMu.Unlock()
}

func streamValues(streams map[string]*lokiStream) []*lokiStream {
	result := make([]*lokiStream, 0, len(streams))
	for _, stream := range streams {
		result = append(result, stream)
	}
	return result
}

func labelsOrDefault(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

func (target *sink) runSyslog() {
	defer close(target.done)
	for {
		select {
		case event := <-target.queue:
			if err := target.sendSyslog(event); err != nil {
				target.manager.drop(target, fmt.Sprintf("remote syslog delivery failed: %v", err))
			}
		case <-target.stop:
			for {
				select {
				case event := <-target.queue:
					if err := target.sendSyslog(event); err != nil {
						target.manager.drop(target, fmt.Sprintf("remote syslog delivery failed: %v", err))
					}
				default:
					return
				}
			}
		}
	}
}

func (target *sink) sendSyslog(event Event) error {
	message := formatRFC5424(target.syslog, event)
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		var connection net.Conn
		var err error
		if target.syslog.Transport == "tls" {
			connection, err = (&tls.Dialer{NetDialer: dialer, Config: target.tlsConfig}).DialContext(ctx, "tcp", target.address)
		} else {
			network := target.syslog.Transport
			if network == "tcp" {
				network = "tcp"
			}
			connection, err = dialer.DialContext(ctx, network, target.address)
		}
		if err == nil {
			_ = connection.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if target.syslog.Transport == "udp" {
				_, err = connection.Write([]byte(message))
			} else {
				framed := strconv.Itoa(len(message)) + " " + message
				_, err = connection.Write([]byte(framed))
			}
			_ = connection.Close()
		}
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if attempt+1 < maxAttempts {
			time.Sleep(backoff(attempt))
		}
	}
	return lastErr
}

func formatRFC5424(settings config.RemoteSyslogConfig, event Event) string {
	facility := syslogFacility(strings.ToLower(settings.Facility))
	severity := syslogSeverity(event.Level)
	if event.Category == "security" && severity > 4 {
		severity = 4
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "-"
	}
	appName := sanitizeSyslogToken(settings.AppName, "wordList")
	msgID := sanitizeSyslogToken(event.Category, "log")
	structuredData := fmt.Sprintf("[wordlist@32473 category=\"%s\" level=\"%s\"]", escapeStructuredDataValue(event.Category), escapeStructuredDataValue(event.Level))
	message := strings.Map(func(char rune) rune {
		if char < 0x20 || char == 0x7f {
			return ' '
		}
		return char
	}, event.Message)
	return fmt.Sprintf("<%d>1 %s %s %s %d %s %s %s", facility*8+severity, event.Time.UTC().Format(time.RFC3339Nano), sanitizeSyslogToken(hostname, "-"), appName, os.Getpid(), msgID, structuredData, message)
}

func escapeStructuredDataValue(value string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "]", `\]`).Replace(sanitizeSyslogToken(value, "unknown"))
}

func sanitizeSyslogToken(value, fallback string) string {
	value = strings.Map(func(char rune) rune {
		if char <= 0x20 || char > 0x7e || char == '<' || char == '>' {
			return -1
		}
		return char
	}, value)
	if value == "" || len(value) > 48 {
		return fallback
	}
	return value
}

func syslogSeverity(level string) int {
	switch strings.ToLower(level) {
	case "emerg", "emergency":
		return 0
	case "alert":
		return 1
	case "crit", "critical":
		return 2
	case "error", "err":
		return 3
	case "warn", "warning":
		return 4
	case "notice":
		return 5
	case "debug", "trace":
		return 7
	default:
		return 6
	}
}

func syslogFacility(value string) int {
	switch value {
	case "kern":
		return 0
	case "user":
		return 1
	case "mail":
		return 2
	case "daemon":
		return 3
	case "auth":
		return 4
	case "syslog":
		return 5
	case "lpr":
		return 6
	case "news":
		return 7
	case "uucp":
		return 8
	case "cron":
		return 9
	case "authpriv":
		return 10
	case "ftp":
		return 11
	default:
		if len(value) == 6 && strings.HasPrefix(value, "local") && value[5] >= '0' && value[5] <= '7' {
			return 16 + int(value[5]-'0')
		}
		return 1
	}
}

func backoff(attempt int) time.Duration {
	delay := 100 * time.Millisecond * time.Duration(1<<attempt)
	if delay > 5*time.Second {
		return 5 * time.Second
	}
	return delay
}

func (manager *Manager) drop(target *sink, reason string) {
	manager.dropMany(target, 1, reason)
}

func (manager *Manager) dropMany(target *sink, count uint64, reason string) {
	if count == 0 {
		return
	}
	if target.kind == "loki" {
		code := "delivery_failed"
		if reason == "queue is full" {
			code = "queue_full"
		}
		target.recordFailure(code)
	}
	manager.dropped.Add(count)
	if manager.onDrop != nil {
		manager.onDrop(count)
	}
	manager.warnRateLimited(target, fmt.Sprintf("remote %s log event dropped: %s", target.kind, reason))
}

func (manager *Manager) warnRateLimited(target *sink, message string) {
	if manager.warn == nil {
		return
	}
	now := time.Now().UnixNano()
	last := target.lastWarning.Load()
	if now-last < int64(time.Minute) || !target.lastWarning.CompareAndSwap(last, now) {
		return
	}
	manager.warn(message)
}
