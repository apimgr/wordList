package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/common/logging"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/logrotation"
	"github.com/apimgr/wordList/src/remotelog"
)

var (
	logCredentialPattern    = regexp.MustCompile(`(?i)(\b(?:access[_ -]?token|token|password|passwd|secret|api[_ -]?key|credential|client[_ -]?secret|smtp[_ -]?password|private[_ -]?key)\b["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}&]+)`)
	logAuthorizationPattern = regexp.MustCompile(`(?i)(\bauthorization\b["']?\s*[:=]\s*)(?:bearer\s+)?(?:"[^"]*"|'[^']*'|[^\s,;}&]+)`)
	logBearerPattern        = regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]+`)
	logOpaqueTokenPattern   = regexp.MustCompile(`(?i)\b(?:adm|own|mtr)_[a-z0-9_-]{16,}\b`)
)

type logFileHandle struct {
	file     *os.File
	filename string
	format   string
	rotate   string
	keep     string
	compress bool
}

// LogOutput writes sanitized application records to configured files and a console writer.
// All state-changing operations and writes share one lock so rotation never races a write.
type LogOutput struct {
	mu        sync.Mutex
	directory string
	cfg       config.ServerConfig
	console   io.Writer
	server    logFileHandle
	errFile   logFileHandle
	debug     logFileHandle
	remote    *remotelog.Manager
	closed    bool
}

func (output *LogOutput) SetRemoteLogManager(manager *remotelog.Manager) {
	if output == nil {
		return
	}
	output.mu.Lock()
	output.remote = manager
	output.mu.Unlock()
}

type jsonLogEntry struct {
	Time  string `json:"time"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

type slogOutputWriter struct {
	output *LogOutput
}

func (writer slogOutputWriter) Write(value []byte) (int, error) {
	level, message := parseSlogLogRecord(string(value))
	if err := writer.output.WriteRecord(level, message); err != nil {
		return 0, err
	}
	return len(value), nil
}

// NewLogOutput opens the configured server and error logs and the optional debug log.
func NewLogOutput(directory string, cfg *config.ServerConfig, console io.Writer) (*LogOutput, error) {
	if cfg == nil {
		return nil, errors.New("log output configuration is required")
	}
	if strings.TrimSpace(directory) == "" {
		return nil, errors.New("log output directory is required")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create log output directory: %w", err)
	}
	normalized, err := normalizeLogOutputConfig(cfg)
	if err != nil {
		return nil, err
	}
	if console == nil {
		console = os.Stdout
	}
	output := &LogOutput{directory: directory, cfg: normalized, console: console}
	if err := output.openLocked(); err != nil {
		return nil, err
	}
	return output, nil
}

// Write implements io.Writer and recognizes standard log level prefixes such as ERROR:.
func (output *LogOutput) Write(value []byte) (int, error) {
	level, message := parseLogRecord(string(value))
	if err := output.WriteRecord(level, message); err != nil {
		return 0, err
	}
	return len(value), nil
}

// WriteRecord writes one record after applying the configured level threshold and redaction.
func (output *LogOutput) WriteRecord(level, message string) error {
	if output == nil {
		return errors.New("log output is nil")
	}
	output.mu.Lock()
	defer output.mu.Unlock()
	if output.closed {
		return os.ErrClosed
	}
	level = normalizeRecordLevel(level)
	if !levelEnabled(output.cfg.Server.Logs.Level, output.cfg.Server.Mode, level) {
		return nil
	}
	message = sanitizeLogMessage(message)
	now := time.Now()
	if output.remote != nil {
		category := "server"
		if level == "DEBUG" {
			category = "debug"
		} else if levelRank(level) >= levelRank("ERROR") {
			category = "error"
		}
		output.remote.Publish(category, strings.ToLower(level), now.UTC(), message)
	}
	var writeErrors []error
	if err := writeLogLine(output.server, now, level, message); err != nil {
		writeErrors = append(writeErrors, fmt.Errorf("write server log: %w", err))
	}
	if levelRank(level) >= levelRank("ERROR") {
		if err := writeLogLine(output.errFile, now, level, message); err != nil {
			writeErrors = append(writeErrors, fmt.Errorf("write error log: %w", err))
		}
	}
	if level == "DEBUG" && output.debug.file != nil {
		if err := writeLogLine(output.debug, now, level, message); err != nil {
			writeErrors = append(writeErrors, fmt.Errorf("write debug log: %w", err))
		}
	}
	consoleLine := formatTextLogLine(now, level, message)
	logging.ConsoleMu.Lock()
	if err := writeAll(output.console, []byte(consoleLine+"\n")); err != nil {
		writeErrors = append(writeErrors, fmt.Errorf("write console log: %w", err))
	}
	logging.ConsoleMu.Unlock()
	for _, handle := range []*logFileHandle{&output.server, &output.errFile, &output.debug} {
		if handle.file == nil {
			continue
		}
		if err := output.rotateAtSizeLocked(handle, now); err != nil {
			writeErrors = append(writeErrors, fmt.Errorf("rotate %s: %w", handle.filename, err))
		}
	}
	return errors.Join(writeErrors...)
}

// Rotate applies configured time, size, compression, and retention policies to all active logs.
func (output *LogOutput) Rotate(cfg *config.ServerConfig, now time.Time) error {
	return output.RotateContext(context.Background(), cfg, now)
}

func (output *LogOutput) RotateContext(ctx context.Context, cfg *config.ServerConfig, now time.Time) error {
	if output == nil {
		return errors.New("log output is nil")
	}
	if cfg == nil {
		return errors.New("log output configuration is required")
	}
	if now.IsZero() {
		return errors.New("log rotation time is required")
	}
	if ctx == nil {
		return errors.New("log rotation context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	normalized, err := normalizeLogOutputConfig(cfg)
	if err != nil {
		return err
	}
	output.mu.Lock()
	defer output.mu.Unlock()
	if output.closed {
		return os.ErrClosed
	}
	if err := output.reopenLocked(normalized); err != nil {
		return err
	}
	var rotateErrors []error
	for _, handle := range []*logFileHandle{&output.server, &output.errFile, &output.debug} {
		if err := ctx.Err(); err != nil {
			return errors.Join(errors.Join(rotateErrors...), err)
		}
		if handle.file == nil {
			continue
		}
		if err := output.rotateContextLocked(ctx, handle, now.UTC()); err != nil {
			rotateErrors = append(rotateErrors, fmt.Errorf("rotate %s: %w", handle.filename, err))
		}
	}
	return errors.Join(rotateErrors...)
}

// Reopen closes and reopens the active files, for example after SIGUSR1.
func (output *LogOutput) Reopen() error {
	if output == nil {
		return errors.New("log output is nil")
	}
	output.mu.Lock()
	defer output.mu.Unlock()
	if output.closed {
		return os.ErrClosed
	}
	return output.reopenLocked(output.cfg)
}

// Close closes every active log file and prevents further writes.
func (output *LogOutput) Close() error {
	if output == nil {
		return nil
	}
	output.mu.Lock()
	defer output.mu.Unlock()
	if output.closed {
		return nil
	}
	output.closed = true
	return output.closeFilesLocked()
}

func normalizeLogOutputConfig(cfg *config.ServerConfig) (config.ServerConfig, error) {
	if cfg == nil {
		return config.ServerConfig{}, errors.New("log output configuration is required")
	}
	normalized := *cfg
	logs := &normalized.Server.Logs
	if logs.Defaults.Rotate == "" {
		logs.Defaults.Rotate = "weekly,50MB"
	}
	if logs.Defaults.Keep == "" {
		logs.Defaults.Keep = "none"
	}
	defaults := []struct {
		file     *config.LogFileConfig
		filename string
		format   string
	}{
		{file: &logs.Server, filename: "server.log", format: "text"},
		{file: &logs.Error, filename: "error.log", format: "text"},
		{file: &logs.Debug.LogFileConfig, filename: "debug.log", format: "text"},
	}
	for _, entry := range defaults {
		if entry.file.Filename == "" {
			entry.file.Filename = entry.filename
		}
		if entry.file.Format == "" {
			entry.file.Format = entry.format
		}
		if entry.file.Rotate == "" {
			entry.file.Rotate = logs.Defaults.Rotate
		}
		if entry.file.Keep == "" {
			entry.file.Keep = logs.Defaults.Keep
		}
		if !validLogName(entry.file.Filename) {
			return config.ServerConfig{}, fmt.Errorf("invalid log filename %q", entry.file.Filename)
		}
		if entry.file.Format != "text" && entry.file.Format != "json" {
			return config.ServerConfig{}, fmt.Errorf("invalid format %q for %s", entry.file.Format, entry.file.Filename)
		}
		if _, err := logrotation.ParsePolicy(entry.file.Rotate); err != nil {
			return config.ServerConfig{}, fmt.Errorf("invalid rotation for %s: %w", entry.file.Filename, err)
		}
		if _, err := logrotation.ParseRetention(entry.file.Keep); err != nil {
			return config.ServerConfig{}, fmt.Errorf("invalid retention for %s: %w", entry.file.Filename, err)
		}
	}
	if logs.Level != "" && logs.Level != "debug" && logs.Level != "info" && logs.Level != "warn" && logs.Level != "error" {
		return config.ServerConfig{}, fmt.Errorf("invalid log level %q", logs.Level)
	}
	return normalized, nil
}

func (output *LogOutput) openLocked() error {
	return output.reopenLocked(output.cfg)
}

func (output *LogOutput) reopenLocked(cfg config.ServerConfig) error {
	logs := cfg.Server.Logs
	serverHandle := logFileHandle{filename: logs.Server.Filename, format: logs.Server.Format, rotate: logs.Server.Rotate, keep: logs.Server.Keep, compress: logs.Server.Compress}
	errorHandle := logFileHandle{filename: logs.Error.Filename, format: logs.Error.Format, rotate: logs.Error.Rotate, keep: logs.Error.Keep, compress: logs.Error.Compress}
	var debugHandle logFileHandle
	if logs.Debug.Enabled {
		debug := logs.Debug.LogFileConfig
		debugHandle = logFileHandle{filename: debug.Filename, format: debug.Format, rotate: debug.Rotate, keep: debug.Keep, compress: debug.Compress}
	}
	var openErrors []error
	var err error
	serverHandle.file, err = openLogFile(output.directory, serverHandle.filename)
	if err != nil {
		openErrors = append(openErrors, fmt.Errorf("open %s: %w", serverHandle.filename, err))
	}
	errorHandle.file, err = openLogFile(output.directory, errorHandle.filename)
	if err != nil {
		openErrors = append(openErrors, fmt.Errorf("open %s: %w", errorHandle.filename, err))
	}
	if logs.Debug.Enabled {
		debugHandle.file, err = openLogFile(output.directory, debugHandle.filename)
		if err != nil {
			openErrors = append(openErrors, fmt.Errorf("open %s: %w", debugHandle.filename, err))
		}
	}
	if err := errors.Join(openErrors...); err != nil {
		closeLogFile(serverHandle.file)
		closeLogFile(errorHandle.file)
		closeLogFile(debugHandle.file)
		return err
	}
	closeErr := output.closeFilesLocked()
	output.server, output.errFile, output.debug = serverHandle, errorHandle, debugHandle
	output.cfg = cfg
	return closeErr
}

func (output *LogOutput) closeFilesLocked() error {
	var closeErrors []error
	for _, handle := range []*logFileHandle{&output.server, &output.errFile, &output.debug} {
		if handle.file == nil {
			continue
		}
		if err := handle.file.Close(); err != nil {
			closeErrors = append(closeErrors, fmt.Errorf("close %s: %w", handle.filename, err))
		}
		handle.file = nil
	}
	return errors.Join(closeErrors...)
}

func (output *LogOutput) rotateAtSizeLocked(handle *logFileHandle, now time.Time) error {
	policy, err := logrotation.ParsePolicy(handle.rotate)
	if err != nil || policy.SizeLimit() <= 0 {
		return nil
	}
	info, err := handle.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() < policy.SizeLimit() {
		return nil
	}
	return output.rotateLocked(handle, now.UTC())
}

func (output *LogOutput) rotateLocked(handle *logFileHandle, now time.Time) error {
	return output.rotateContextLocked(context.Background(), handle, now)
}

func (output *LogOutput) rotateContextLocked(ctx context.Context, handle *logFileHandle, now time.Time) error {
	if handle.file != nil {
		if err := handle.file.Close(); err != nil {
			handle.file = nil
			return fmt.Errorf("close active log: %w", err)
		}
		handle.file = nil
	}
	_, rotateErr := logrotation.RotateContext(ctx, logrotation.Config{
		Directory: output.directory,
		Filename:  handle.filename,
		Rotate:    handle.rotate,
		Keep:      handle.keep,
		Compress:  handle.compress,
	}, now)
	file, openErr := openLogFile(output.directory, handle.filename)
	if openErr != nil {
		return errors.Join(rotateErr, fmt.Errorf("reopen %s: %w", handle.filename, openErr))
	}
	handle.file = file
	return rotateErr
}

func writeLogLine(handle logFileHandle, now time.Time, level, message string) error {
	if handle.file == nil {
		return os.ErrClosed
	}
	var line string
	if handle.format == "json" {
		encoded, err := json.Marshal(jsonLogEntry{Time: now.UTC().Format(time.RFC3339Nano), Level: level, Msg: message})
		if err != nil {
			return err
		}
		line = string(encoded)
	} else {
		line = formatTextLogLine(now, level, message)
	}
	return writeAll(handle.file, []byte(line+"\n"))
}

func formatTextLogLine(now time.Time, level, message string) string {
	return now.Format(time.RFC3339) + " [" + level + "] " + message
}

func parseLogRecord(value string) (string, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "INFO", ""
	}
	fields := strings.Fields(value)
	if len(fields) > 0 {
		if _, err := time.Parse("2006/01/02", fields[0]); err == nil {
			fields = fields[1:]
			if len(fields) > 0 {
				if _, err := time.Parse("15:04:05", strings.TrimSuffix(fields[0], ".")); err == nil || strings.Contains(fields[0], ":") {
					fields = fields[1:]
				}
			}
		}
	}
	if len(fields) == 0 {
		return "INFO", ""
	}
	if strings.HasSuffix(fields[0], ":") {
		level := strings.TrimSuffix(strings.ToUpper(fields[0]), ":")
		if recognizedLogLevel(level) {
			return normalizeRecordLevel(level), strings.Join(fields[1:], " ")
		}
	}
	return "INFO", strings.Join(fields, " ")
}

func parseSlogLogRecord(value string) (string, string) {
	fields := make(map[string]string)
	var fieldOrder []string
	for offset := 0; offset < len(value); {
		for offset < len(value) && (value[offset] == ' ' || value[offset] == '\n' || value[offset] == '\t') {
			offset++
		}
		if offset == len(value) {
			break
		}
		keyStart := offset
		for offset < len(value) && value[offset] != '=' && value[offset] != ' ' && value[offset] != '\n' {
			offset++
		}
		if offset == len(value) || value[offset] != '=' || offset == keyStart {
			return parseLogRecord(value)
		}
		key := value[keyStart:offset]
		offset++
		var fieldValue string
		if offset < len(value) && value[offset] == '"' {
			valueStart := offset
			offset++
			for offset < len(value) {
				if value[offset] == '\\' {
					offset += 2
					continue
				}
				if value[offset] == '"' {
					offset++
					break
				}
				offset++
			}
			if offset > len(value) || offset == len(value) && value[len(value)-1] != '"' {
				return parseLogRecord(value)
			}
			decoded, err := strconv.Unquote(value[valueStart:offset])
			if err != nil {
				return parseLogRecord(value)
			}
			fieldValue = decoded
		} else {
			valueStart := offset
			for offset < len(value) && value[offset] != ' ' && value[offset] != '\n' && value[offset] != '\t' {
				offset++
			}
			fieldValue = value[valueStart:offset]
		}
		if _, exists := fields[key]; !exists {
			fieldOrder = append(fieldOrder, key)
		}
		fields[key] = fieldValue
	}
	level := normalizeRecordLevel(fields["level"])
	message, exists := fields["msg"]
	if !exists {
		return parseLogRecord(value)
	}
	innerLevel, cleanMessage := parseLogRecord(message)
	if innerLevel != "INFO" || strings.HasPrefix(strings.ToUpper(message), "INFO:") {
		level = innerLevel
		message = cleanMessage
	}
	for _, key := range fieldOrder {
		if key == "time" || key == "level" || key == "msg" {
			continue
		}
		message += " " + key + "=" + fields[key]
	}
	return level, message
}

func normalizeRecordLevel(level string) string {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "CRITICAL", "FATAL":
		level = strings.ToUpper(strings.TrimSpace(level))
		if level == "WARNING" {
			return "WARN"
		}
		if level == "FATAL" {
			return "ERROR"
		}
		return level
	default:
		return "INFO"
	}
}

func recognizedLogLevel(level string) bool {
	switch level {
	case "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "CRITICAL", "FATAL":
		return true
	default:
		return false
	}
}

func levelRank(level string) int {
	switch normalizeRecordLevel(level) {
	case "DEBUG":
		return 0
	case "INFO":
		return 1
	case "WARN":
		return 2
	default:
		return 3
	}
}

func levelEnabled(configured, mode, record string) bool {
	threshold := strings.ToUpper(configured)
	if threshold == "" {
		threshold = "INFO"
		if strings.EqualFold(mode, "development") || strings.EqualFold(mode, "debug") {
			threshold = "DEBUG"
		}
	}
	return levelRank(record) >= levelRank(threshold)
}

func sanitizeLogMessage(value string) string {
	var sanitized strings.Builder
	sanitized.Grow(len(value))
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			sanitized.WriteByte(' ')
			continue
		}
		if character > 0x7e {
			sanitized.WriteByte('?')
			continue
		}
		sanitized.WriteRune(character)
	}
	message := strings.TrimSpace(sanitized.String())
	message = logAuthorizationPattern.ReplaceAllString(message, `${1}[REDACTED]`)
	message = logCredentialPattern.ReplaceAllString(message, `${1}[REDACTED]`)
	message = logBearerPattern.ReplaceAllString(message, "Bearer [REDACTED]")
	message = logOpaqueTokenPattern.ReplaceAllString(message, "[REDACTED]")
	return message
}

func validLogName(value string) bool {
	return value != "" && filepath.Base(value) == value && value != "." && value != ".." && !strings.ContainsAny(value, "/\\\r\n\x00")
}

func openLogFile(directory, filename string) (*os.File, error) {
	path := filepath.Join(directory, filename)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		file, createErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_WRONLY, 0o600)
		if createErr != nil {
			return nil, createErr
		}
		if chmodErr := file.Chmod(0o600); chmodErr != nil {
			closeLogFile(file)
			return nil, chmodErr
		}
		return file, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("log path is not a regular non-symlink file")
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	openedInfo, statErr := file.Stat()
	currentInfo, lstatErr := os.Lstat(path)
	if statErr != nil || lstatErr != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) || !os.SameFile(openedInfo, currentInfo) {
		closeLogFile(file)
		return nil, errors.Join(statErr, lstatErr, errors.New("log path changed during open"))
	}
	if err := file.Chmod(0o600); err != nil {
		closeLogFile(file)
		return nil, err
	}
	return file, nil
}

func closeLogFile(file *os.File) {
	if file != nil {
		_ = file.Close()
	}
}

func writeAll(writer io.Writer, value []byte) error {
	for len(value) > 0 {
		written, err := writer.Write(value)
		if err != nil {
			return err
		}
		if written <= 0 {
			return io.ErrShortWrite
		}
		value = value[written:]
	}
	return nil
}
