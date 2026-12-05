package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
)

func blocklistMiddleware(cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if cfg == nil || IsAllowlisted(request.Context()) || !cfg.Server.Security.Blocklists.Enabled {
				next.ServeHTTP(writer, request)
				return
			}
			manager := blocklistManager()
			if manager == nil {
				next.ServeHTTP(writer, request)
				return
			}
			if address, ok := requestClientIP(cfg, request); ok {
				if source, matched := manager.MatchIP(address); matched {
					denyBlocklisted(writer, request, cfg, source, "ip", address.String())
					return
				}
			}
			targets, readErr := submittedRequestTargetsWithError(request)
			if readErr != nil {
				var maxBytesError *http.MaxBytesError
				if errors.As(readErr, &maxBytesError) {
					writeBlocklistInspectionError(writer, request, http.StatusRequestEntityTooLarge, "request body exceeds the configured limit")
					return
				}
				writeBlocklistInspectionError(writer, request, http.StatusBadRequest, "request body could not be inspected")
				return
			}
			for _, target := range targets {
				if source, matched := manager.MatchDomain(target); matched {
					denyBlocklisted(writer, request, cfg, source, "domain", scrubBlocklistTarget(target))
					return
				}
			}
			next.ServeHTTP(writer, request)
		})
	}
}

func writeBlocklistInspectionError(writer http.ResponseWriter, request *http.Request, status int, message string) {
	if isBlocklistAPIRequest(request) {
		writeAPIError(writer, status, message)
		return
	}
	writeTextError(writer, status, message)
}

func isBlocklistAPIRequest(request *http.Request) bool {
	if request == nil || request.URL == nil {
		return false
	}
	return strings.HasPrefix(request.URL.Path, "/api") || request.URL.Path == "/mcp"
}

func denyBlocklisted(writer http.ResponseWriter, request *http.Request, cfg *config.ServerConfig, source, kind, target string) {
	settings := cfg.Server.Security.Blocklists
	if settings.LogBlocked {
		log.Printf("security.blocklist_blocked source=%q type=%q target=%q", source, kind, target)
		recordSecurityAudit(request, "security.blocklist_blocked", map[string]any{"source": source, "type": kind, "target": target}, "request matched a configured blocklist")
	}
	if settings.Action == "drop" {
		if connection, _, err := http.NewResponseController(writer).Hijack(); err == nil {
			_ = connection.Close()
			return
		}
		writer.Header().Set("Connection", "close")
		writer.WriteHeader(http.StatusOK)
		return
	}
	message := strings.TrimSpace(settings.RejectMessage)
	if message == "" {
		message = i18n.Translate(i18n.LanguageFromRequest(request), "errors.forbidden")
		if message == "errors.forbidden" {
			message = "Forbidden"
		}
	}
	if isBlocklistAPIRequest(request) {
		if strings.TrimSpace(settings.RejectMessage) != "" {
			writeAPIErrorLiteral(writer, http.StatusForbidden, message)
			return
		}
		writeAPIError(writer, http.StatusForbidden, message)
		return
	}
	if strings.TrimSpace(settings.RejectMessage) != "" {
		writeTextErrorLiteral(writer, http.StatusForbidden, message)
		return
	}
	writeTextError(writer, http.StatusForbidden, message)
}

func submittedRequestTargetsWithError(request *http.Request) ([]string, error) {
	if request == nil {
		return nil, nil
	}
	targets := make([]string, 0, 8)
	origin := strings.TrimSpace(request.Header.Get("Origin"))
	if origin == "" {
		origin = strings.TrimSpace(request.Header.Get("Referer"))
	}
	if origin != "" {
		targets = append(targets, origin)
	}
	if request.URL != nil {
		for key, values := range request.URL.Query() {
			if isURLField(key) {
				targets = appendURLTargets(targets, key, values)
			}
		}
	}
	fields, err := requestFieldValues(request)
	if err != nil {
		return targets, err
	}
	for key, values := range fields {
		lower := strings.ToLower(key)
		if lower == "email" || strings.HasSuffix(lower, "email") {
			targets = append(targets, values...)
		}
		if isURLField(lower) {
			targets = appendURLTargets(targets, lower, values)
		}
	}
	return targets, nil
}

func appendURLTargets(targets []string, key string, values []string) []string {
	lower := strings.ToLower(key)
	if !isURLField(lower) {
		return targets
	}
	return append(targets, values...)
}

func isURLField(key string) bool {
	lower := strings.ToLower(key)
	return lower == "url" || strings.HasSuffix(lower, "url") || strings.Contains(lower, "webhook")
}

func requestFieldValues(request *http.Request) (map[string][]string, error) {
	fields := make(map[string][]string)
	if request == nil || request.Body == nil {
		return fields, nil
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.SplitN(request.Header.Get("Content-Type"), ";", 2)[0]))
	if contentType != "application/x-www-form-urlencoded" && contentType != "multipart/form-data" && contentType != "application/json" && contentType != "application/ld+json" {
		return fields, nil
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return fields, err
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	switch contentType {
	case "application/x-www-form-urlencoded":
		values, parseErr := url.ParseQuery(string(body))
		if parseErr == nil {
			for key, entries := range values {
				fields[key] = append(fields[key], entries...)
			}
		}
	case "multipart/form-data":
		_, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
		if err != nil || parameters["boundary"] == "" {
			return fields, nil
		}
		reader := multipart.NewReader(bytes.NewReader(body), parameters["boundary"])
		for {
			part, nextErr := reader.NextPart()
			if nextErr != nil {
				break
			}
			if part.FileName() == "" {
				value, readErr := io.ReadAll(part)
				if readErr == nil {
					fields[part.FormName()] = append(fields[part.FormName()], string(value))
				}
			}
			_ = part.Close()
		}
	case "application/json", "application/ld+json":
		var value any
		if json.Unmarshal(body, &value) == nil {
			collectJSONFields(fields, "", value)
		}
	}
	return fields, nil
}

func collectJSONFields(fields map[string][]string, parent string, value any) {
	switch current := value.(type) {
	case map[string]any:
		for key, item := range current {
			name := key
			if parent != "" {
				name = parent + "." + key
			}
			collectJSONFields(fields, name, item)
		}
	case []any:
		for _, item := range current {
			collectJSONFields(fields, parent, item)
		}
	case string:
		fields[parent] = append(fields[parent], current)
	}
}

func scrubBlocklistTarget(value string) string {
	value = strings.TrimSpace(value)
	if at := strings.LastIndex(value, "@"); at >= 0 && !strings.Contains(value, "://") {
		return value[at+1:]
	}
	parsed, err := url.Parse(value)
	if err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	return value
}
