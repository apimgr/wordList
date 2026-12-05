package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/logrotation"

	"github.com/apimgr/wordList/src/paths"
)

type securityLogSettings struct {
	filename string
	format   string
	rotate   string
	keep     string
	compress bool
}

var (
	securityLogSettingsValue     atomic.Pointer[securityLogSettings]
	securityLogMu                sync.Mutex
	securityCredentialPattern    = regexp.MustCompile(`(?i)(\b(?:access[_ -]?token|token|password|passwd|secret|api[_ -]?key|credential|client[_ -]?secret|smtp[_ -]?password|private[_ -]?key)\b["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}&]+)`)
	securityAuthorizationPattern = regexp.MustCompile(`(?i)(\bauthorization\b["']?\s*[:=]\s*)(?:bearer\s+)?(?:"[^"]*"|'[^']*'|[^\s,;}&]+)`)
	securityBearerPattern        = regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]+`)
	securityOpaqueTokenPattern   = regexp.MustCompile(`(?i)\b(?:adm|own|mtr)_[a-z0-9_-]{16,}\b`)
)

// SetSecurityLogConfig applies validated security-log settings to the process writer.
func SetSecurityLogConfig(cfg config.LogFileConfig) {
	settings := securityLogSettings{
		filename: cfg.Filename,
		format:   cfg.Format,
		rotate:   cfg.Rotate,
		keep:     cfg.Keep,
		compress: cfg.Compress,
	}
	if settings.filename == "" {
		settings.filename = "security.log"
	}
	if settings.format == "" {
		settings.format = "fail2ban"
	}
	if settings.rotate == "" {
		settings.rotate = "weekly,50MB"
	}
	if settings.keep == "" {
		settings.keep = "none"
	}
	securityLogSettingsValue.Store(&settings)
}

func appendSecurityEvent(event string, fields map[string]string) {
	directory := paths.LogDir()
	securityLogMu.Lock()
	defer securityLogMu.Unlock()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		log.Printf("security log unavailable event=%s", event)
		return
	}
	settings := currentSecurityLogSettings()
	path := filepath.Join(directory, settings.filename)
	if existing, err := os.Lstat(path); err == nil && !existing.Mode().IsRegular() {
		log.Printf("security log unavailable event=%s", event)
		return
	} else if err != nil && !os.IsNotExist(err) {
		log.Printf("security log unavailable event=%s", event)
		return
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("security log unavailable event=%s", event)
		return
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		log.Printf("security log unavailable event=%s", event)
		return
	}
	line, formatErr := formatSecurityLogLine(settings.format, event, fields, time.Now().UTC())
	_, writeErr := file.Write(append(line, '\n'))
	closeErr := file.Close()
	if err := errors.Join(formatErr, writeErr, closeErr); err != nil {
		log.Printf("security log write failed event=%s", event)
		return
	}
	ForwardRemoteLog("security", "warn", time.Now().UTC(), string(line))
	if _, err := logrotation.Rotate(logrotation.Config{
		Directory: directory, Filename: settings.filename,
		Rotate: settings.rotate, Keep: settings.keep, Compress: settings.compress,
	}, time.Now().UTC()); err != nil {
		log.Printf("security log rotation failed event=%s", event)
	}
}

func currentSecurityLogSettings() securityLogSettings {
	if settings := securityLogSettingsValue.Load(); settings != nil {
		return *settings
	}
	return securityLogSettings{filename: "security.log", format: "fail2ban", rotate: "weekly,50MB", keep: "none"}
}

func formatSecurityLogLine(format, event string, fields map[string]string, now time.Time) ([]byte, error) {
	cleanFields := make(map[string]string, len(fields))
	keys := make([]string, 0, len(fields))
	for key, value := range fields {
		keys = append(keys, key)
		cleanFields[key] = sanitizeSecurityLogValue(redactSecurityLogValue(value), 512)
	}
	sort.Strings(keys)
	switch format {
	case "json":
		return json.Marshal(struct {
			Time   string            `json:"time"`
			Event  string            `json:"event"`
			Fields map[string]string `json:"fields,omitempty"`
		}{now.Format(time.RFC3339Nano), sanitizeSecurityLogValue(event, 128), cleanFields})
	case "syslog":
		hostname, _ := os.Hostname()
		structuredData := "-"
		if len(keys) > 0 {
			parameters := make([]string, 0, len(keys))
			for _, key := range keys {
				parameters = append(parameters, fmt.Sprintf("%s=\"%s\"", sanitizeSecurityLogValue(key, 128), escapeSyslogValue(cleanFields[key])))
			}
			structuredData = "[security@32473 " + strings.Join(parameters, " ") + "]"
		}
		return []byte(fmt.Sprintf("<134>1 %s %s wordList %d %s %s", now.Format(time.RFC3339Nano), sanitizeSecurityLogValue(hostname, 255), os.Getpid(), sanitizeSecurityLogValue(event, 128), structuredData)), nil
	case "cef":
		values := make([]string, 0, len(keys))
		for _, key := range keys {
			values = append(values, key+"="+cleanFields[key])
		}
		return []byte(fmt.Sprintf("CEF:0|WordList|wordList|1|%s|%s|5|%s", escapeCEF(event), escapeCEF(event), escapeCEF(strings.Join(values, " ")))), nil
	case "text":
		return []byte(fmt.Sprintf("%s [security] %s%s", now.Format(time.RFC3339), sanitizeSecurityLogValue(event, 128), securityFields(cleanFields, keys))), nil
	case "fail2ban", "":
		message := sanitizeSecurityLogValue(event, 128)
		if ip := cleanFields["ip"]; ip != "" {
			message += " from " + ip
		}
		return []byte(fmt.Sprintf("%s [security] %s%s", now.Format(time.RFC3339), message, securityFields(cleanFields, keys))), nil
	default:
		return nil, fmt.Errorf("unsupported security log format %q", format)
	}
}

func redactSecurityLogValue(value string) string {
	value = securityAuthorizationPattern.ReplaceAllString(value, `${1}REDACTED`)
	value = securityCredentialPattern.ReplaceAllString(value, `${1}REDACTED`)
	value = securityBearerPattern.ReplaceAllString(value, "Bearer REDACTED")
	return securityOpaqueTokenPattern.ReplaceAllString(value, "REDACTED")
}

func securityFields(fields map[string]string, keys []string) string {
	var output strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&output, " %s=%q", sanitizeSecurityLogValue(key, 128), fields[key])
	}
	return output.String()
}

func escapeCEF(value string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "=", `\=`).Replace(sanitizeSecurityLogValue(value, 1024))
}

func escapeSyslogValue(value string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(value)
}

// RotateSecurityLog applies the active UTC rotation and retention policy.
func RotateSecurityLog(now time.Time) error {
	return RotateSecurityLogContext(context.Background(), now)
}

func RotateSecurityLogContext(ctx context.Context, now time.Time) error {
	if ctx == nil {
		return errors.New("security log rotation context is required")
	}
	settings := currentSecurityLogSettings()
	securityLogMu.Lock()
	defer securityLogMu.Unlock()
	_, err := logrotation.RotateContext(ctx, logrotation.Config{
		Directory: paths.LogDir(), Filename: settings.filename,
		Rotate: settings.rotate, Keep: settings.keep, Compress: settings.compress,
	}, now.UTC())
	return err
}

// RecordSecurityEvent appends a sanitized operator or request security event
// to security.log without persisting unstructured values.
func RecordSecurityEvent(event string, fields map[string]string) {
	appendSecurityEvent(event, fields)
}
