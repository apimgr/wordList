package database

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// OpenLibSQL opens a remote libSQL database. It never creates a local replica.
func OpenLibSQL(endpoint, authToken string, readers int) (*Store, error) {
	store, err := OpenLibSQLDeferred(endpoint, authToken, readers)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := store.Probe(ctx); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("remote libSQL database ping failed: %w", err)
	}
	return store, nil
}

// OpenLibSQLDeferred leaves a failed initial connectivity probe for the caller to
// resolve after attaching its local SQLite mirror.
func OpenLibSQLDeferred(endpoint, authToken string, readers int) (*Store, error) {
	remoteURL, authToken, err := normalizeLibSQLURL(endpoint, authToken)
	if err != nil {
		return nil, err
	}
	store := &Store{tokenLookupEnabled: true}
	store.remote = true
	observer := func(operation, table string, duration time.Duration, queryErr error) {
		store.observeDBQuery(operation, table, duration, queryErr)
		store.updateConnectionMetrics()
		if queryErr != nil && isDatabaseConnectionFailure(queryErr) && store.cache != nil {
			probeCtx, probeCancel := context.WithTimeout(context.Background(), time.Second)
			ready, snapshotErr := store.cache.HasSnapshot(probeCtx)
			probeCancel()
			if snapshotErr == nil && ready {
				store.cache.SetDegradedError(queryErr)
			}
		}
	}
	writeDB, readDB, err := openObservedLibSQL(remoteURL, authToken, readers, observer, store.captureSQLMutation)
	if err != nil {
		return nil, fmt.Errorf("open remote libSQL database: %w", err)
	}
	store.writeDB, store.readDB = writeDB, readDB
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := writeDB.PingContext(ctx); err != nil {
		return store, nil
	}
	if err := store.EnsureSchema(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

func normalizeLibSQLURL(endpoint, authToken string) (string, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || parsed.Host == "" {
		return "", "", errors.New("libSQL endpoint must be a valid remote URL")
	}
	if parsed.Scheme != "libsql" && parsed.Scheme != "https" {
		return "", "", errors.New("libSQL endpoint must use libsql:// or https://")
	}
	if parsed.Scheme == "https" {
		parsed.Scheme = "libsql"
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return "", "", errors.New("libSQL endpoint must not include user information or a fragment")
	}
	query := parsed.Query()
	for key := range query {
		switch strings.ToLower(key) {
		case "authtoken", "auth_token", "jwt", "tls":
			return "", "", errors.New("libSQL endpoint contains a forbidden query parameter")
		}
	}
	if authToken == "" {
		return "", "", errors.New("libSQL auth token is required")
	}
	if len(query) != 0 {
		return "", "", errors.New("libSQL endpoint contains unsupported query parameters")
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), authToken, nil
}

var serverTableIdentifiers = map[string]struct{}{
	"app_secrets": {}, "health_request_stats": {}, "health_request_buckets": {},
	"rate_limits": {}, "ip_blocks": {}, "audit_log": {}, "scheduler_tasks": {}, "scheduler_history": {},
	"backups": {}, "owners": {}, "api_tokens": {}, "security_reports": {},
	"security_thanks": {}, "webhook_deliveries": {}, "captcha_challenges": {}, "token_view_nonces": {},
	"idx_rate_limits_window": {}, "idx_audit_timestamp": {}, "idx_audit_category": {},
	"idx_audit_actor_ip": {}, "idx_audit_target": {}, "idx_scheduler_history_task": {},
	"idx_scheduler_history_started": {}, "idx_backups_created": {}, "idx_api_tokens_owner": {},
	"idx_api_tokens_primary": {}, "idx_api_tokens_hash": {}, "idx_api_tokens_prefix": {},
	"idx_api_tokens_active": {}, "idx_api_tokens_public_id": {}, "idx_security_reports_status": {},
	"idx_captcha_challenges_expires": {}, "idx_webhook_deliveries_due": {},
}

// mapServerIdentifiers applies the canonical srv_ namespace to every known
// table and index identifier while leaving literals and SQL keywords intact.
func mapServerIdentifiers(query string) string {
	var out strings.Builder
	out.Grow(len(query) + 16)
	for i := 0; i < len(query); {
		if query[i] == '-' && i+1 < len(query) && query[i+1] == '-' {
			start := i
			i += 2
			for i < len(query) && query[i] != '\n' {
				i++
			}
			out.WriteString(query[start:i])
			continue
		}
		if query[i] == '/' && i+1 < len(query) && query[i+1] == '*' {
			start := i
			i += 2
			for i+1 < len(query) && (query[i] != '*' || query[i+1] != '/') {
				i++
			}
			if i+1 < len(query) {
				i += 2
			} else {
				i = len(query)
			}
			out.WriteString(query[start:i])
			continue
		}
		if query[i] == '\'' {
			end := quotedSQLTokenEnd(query, i, '\'')
			out.WriteString(query[i:end])
			i = end
			continue
		}
		if query[i] == '"' || query[i] == '`' {
			quote := query[i]
			end := quotedSQLTokenEnd(query, i, quote)
			if end > i+1 && query[end-1] == quote {
				identifier := query[i+1 : end-1]
				if mapped := serverIdentifier(identifier); mapped != identifier {
					out.WriteByte(quote)
					out.WriteString(mapped)
					out.WriteByte(quote)
				} else {
					out.WriteString(query[i:end])
				}
			} else {
				out.WriteString(query[i:end])
			}
			i = end
			continue
		}
		if query[i] == '[' {
			end := i + 1
			for end < len(query) && query[end] != ']' {
				end++
			}
			if end < len(query) {
				identifier := query[i+1 : end]
				out.WriteByte('[')
				out.WriteString(serverIdentifier(identifier))
				out.WriteByte(']')
				i = end + 1
			} else {
				out.WriteString(query[i:])
				i = len(query)
			}
			continue
		}
		if isSQLIdentifierStart(query[i]) {
			start := i
			i++
			for i < len(query) && isSQLIdentifierPart(query[i]) {
				i++
			}
			identifier := query[start:i]
			out.WriteString(serverIdentifier(identifier))
			continue
		}
		out.WriteByte(query[i])
		i++
	}
	return out.String()
}

func serverIdentifier(identifier string) string {
	if _, ok := serverTableIdentifiers[strings.ToLower(identifier)]; ok && !strings.HasPrefix(strings.ToLower(identifier), "srv_") {
		return "srv_" + identifier
	}
	return identifier
}

func quotedSQLTokenEnd(query string, start int, quote byte) int {
	for i := start + 1; i < len(query); i++ {
		if query[i] == quote {
			if i+1 < len(query) && query[i+1] == quote {
				i++
				continue
			}
			return i + 1
		}
	}
	return len(query)
}

func isSQLIdentifierStart(char byte) bool {
	return char == '_' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
}

func isSQLIdentifierPart(char byte) bool {
	return isSQLIdentifierStart(char) || char >= '0' && char <= '9'
}
