package server

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/go-chi/chi/v5/middleware"
)

type accessLogFormatter struct {
	logger *log.Logger
	cfg    *config.ServerConfig
}

type accessLogEntry struct {
	logger          *log.Logger
	request         *http.Request
	remoteIP        string
	format          string
	custom          string
	country         string
	asn             string
	started         time.Time
	suppressSuccess bool
}

var accessLogOutput = struct {
	sync.RWMutex
	writer io.Writer
}{writer: os.Stdout}

// SetAccessLogOutput selects the process-owned writer used by new HTTP servers.
func SetAccessLogOutput(writer io.Writer) {
	if writer == nil {
		writer = os.Stdout
	}
	accessLogOutput.Lock()
	accessLogOutput.writer = writer
	accessLogOutput.Unlock()
}

func currentAccessLogOutput() io.Writer {
	accessLogOutput.RLock()
	defer accessLogOutput.RUnlock()
	if accessLogOutput.writer == nil {
		return os.Stdout
	}
	return accessLogOutput.writer
}

func newAccessLogFormatter(output io.Writer) middleware.LogFormatter {
	return newConfiguredAccessLogFormatter(output, nil)
}

func newConfiguredAccessLogFormatter(output io.Writer, cfg *config.ServerConfig) middleware.LogFormatter {
	return accessLogFormatter{logger: log.New(output, "", 0), cfg: cfg}
}

func (formatter accessLogFormatter) NewLogEntry(request *http.Request) middleware.LogEntry {
	logRequest := request.Clone(request.Context())
	logURL := *request.URL
	logURL.RawQuery = safeLogQuery(logURL.RawQuery)
	logURL.ForceQuery = false
	logRequest.URL = &logURL
	logRequest.RequestURI = logURL.RequestURI()
	format, custom := "apache", ""
	if formatter.cfg != nil {
		if configured := strings.TrimSpace(formatter.cfg.Server.Logs.Access.Format); configured != "" {
			format = configured
		}
		custom = formatter.cfg.Server.Logs.Access.Custom
	}
	remoteIP := request.RemoteAddr
	if address, ok := requestClientIP(formatter.cfg, request); ok {
		remoteIP = address.String()
	} else if host, _, err := net.SplitHostPort(request.RemoteAddr); err == nil {
		remoteIP = host
	}
	country, asn := "", ""
	if format == "custom" && formatter.cfg != nil {
		if address := net.ParseIP(remoteIP); address != nil {
			if manager := geoIPManager(); manager != nil {
				if record, err := manager.Lookup(address); err == nil {
					country = record.CountryCode
					if record.ASN > 0 {
						asn = strconv.FormatUint(uint64(record.ASN), 10)
					}
				}
			}
		}
	}
	return accessLogEntry{
		logger:          formatter.logger,
		request:         logRequest,
		remoteIP:        cleanLogValue(remoteIP),
		format:          format,
		custom:          custom,
		country:         country,
		asn:             asn,
		started:         time.Now(),
		suppressSuccess: healthCheckRequest(request),
	}
}

func (entry accessLogEntry) Write(status, size int, _ http.Header, elapsed time.Duration, _ interface{}) {
	if entry.suppressSuccess && status >= http.StatusOK && status < http.StatusMultipleChoices {
		return
	}
	line := entry.formatLine(status, size, elapsed)
	entry.logger.Print(cleanLogValue(line))
}

func (entry accessLogEntry) Panic(value interface{}, _ []byte) {
	entry.logger.Printf("request panic: %s", cleanLogValue(fmt.Sprint(value)))
}

func (entry accessLogEntry) formatLine(status, size int, elapsed time.Duration) string {
	request := entry.request
	path := cleanLogValue(request.URL.Path)
	protocol := cleanLogValue(request.Proto)
	method := cleanLogValue(request.Method)
	userAgent := cleanLogValue(request.UserAgent())
	timestamp := entry.started
	switch entry.format {
	case "nginx":
		return fmt.Sprintf("%s - - [%s] \"%s %s %s\" %d %d",
			entry.remoteIP, timestamp.Format("02/Jan/2006:15:04:05 -0700"), escapeLogQuoted(method), escapeLogQuoted(path), escapeLogQuoted(protocol), status, size)
	case "json":
		encoded, err := json.Marshal(struct {
			IP     string `json:"ip"`
			Time   string `json:"time"`
			Method string `json:"method"`
			Path   string `json:"path"`
			Status int    `json:"status"`
			Size   int    `json:"size"`
			UA     string `json:"ua"`
		}{entry.remoteIP, timestamp.UTC().Format(time.RFC3339Nano), method, path, status, size, userAgent})
		if err != nil {
			return "access log encoding failed"
		}
		return string(encoded)
	case "custom":
		return entry.formatCustom(status, size, elapsed)
	default:
		referer := safeLogReferer(request.Referer())
		return fmt.Sprintf("%s - - [%s] \"%s %s %s\" %d %d \"%s\" \"%s\"",
			entry.remoteIP, timestamp.Format("02/Jan/2006:15:04:05 -0700"), escapeLogQuoted(method), escapeLogQuoted(path), escapeLogQuoted(protocol), status, size, escapeLogQuoted(referer), escapeLogQuoted(userAgent))
	}
}

func (entry accessLogEntry) formatCustom(status, size int, elapsed time.Duration) string {
	request := entry.request
	dateTime := entry.started
	tlsVersion := ""
	if request.TLS != nil {
		tlsVersion = tlsVersionLabel(request.TLS.Version)
	}
	variables := map[string]string{
		"{time}":        dateTime.Format("15:04:05"),
		"{date}":        dateTime.Format("2006-01-02"),
		"{datetime}":    dateTime.Format(time.RFC3339),
		"{remote_ip}":   entry.remoteIP,
		"{method}":      cleanLogValue(request.Method),
		"{path}":        cleanLogValue(request.URL.Path),
		"{query}":       cleanLogValue(request.URL.RawQuery),
		"{status}":      strconv.Itoa(status),
		"{bytes}":       strconv.Itoa(size),
		"{latency}":     elapsed.String(),
		"{latency_ms}":  strconv.FormatFloat(float64(elapsed)/float64(time.Millisecond), 'f', 3, 64),
		"{user_agent}":  cleanLogValue(request.UserAgent()),
		"{referer}":     safeLogReferer(request.Referer()),
		"{request_id}":  cleanLogValue(middleware.GetReqID(request.Context())),
		"{fqdn}":        cleanLogValue(request.Host),
		"{protocol}":    cleanLogValue(request.Proto),
		"{tls_version}": tlsVersion,
		"{country}":     entry.country,
		"{asn}":         entry.asn,
	}
	keys := make([]string, 0, len(variables))
	for key := range variables {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(left, right int) bool { return len(keys[left]) > len(keys[right]) })
	result := make([]string, 0, len(keys)*2)
	for _, key := range keys {
		result = append(result, key, variables[key])
	}
	return strings.NewReplacer(result...).Replace(entry.custom)
}

func safeLogQuery(rawQuery string) string {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return ""
	}
	for key := range values {
		normalizedKey := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
		switch normalizedKey {
		case "token", "access_token", "auth", "authorization", "password", "passwd", "passphrase", "secret", "key", "api_key", "apikey", "client_secret", "credential", "private_key", "smtp_password":
			values.Set(key, "[redacted]")
		}
	}
	return values.Encode()
}

func safeLogReferer(rawReferer string) string {
	parsed, err := url.Parse(rawReferer)
	if err != nil || parsed.RawQuery == "" {
		return cleanLogValue(rawReferer)
	}
	parsed.RawQuery = safeLogQuery(parsed.RawQuery)
	parsed.ForceQuery = false
	return cleanLogValue(parsed.String())
}

func cleanLogValue(value string) string {
	return strings.Map(func(char rune) rune {
		if char < 0x20 || char == 0x7f || char > 0x7e {
			return ' '
		}
		return char
	}, value)
}

func escapeLogQuoted(value string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(cleanLogValue(value))
}

func tlsVersionLabel(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return "unknown"
	}
}

func healthCheckRequest(request *http.Request) bool {
	if request == nil || request.Method != http.MethodGet {
		return false
	}
	path := strings.TrimSuffix(request.URL.Path, "/")
	if path == "/server/healthz" || path == "/api/healthz" || path == "/healthz" {
		return true
	}
	segments := strings.Split(strings.Trim(path, "/"), "/")
	return len(segments) == 4 && segments[0] == "api" && segments[1] != "" && segments[2] == "server" && segments[3] == "healthz"
}
