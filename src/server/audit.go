package server

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/database"
)

var activeAudit = struct {
	sync.RWMutex
	logger     *audit.Logger
	categories map[string]bool
}{}

// SetAuditLogger installs the process-owned authoritative audit writer.
func SetAuditLogger(logger *audit.Logger) {
	activeAudit.Lock()
	activeAudit.logger = logger
	activeAudit.categories = nil
	activeAudit.Unlock()
}

// SetAuditCategories applies the configured audit event category switches.
func SetAuditCategories(configuration, security, backup, server bool) {
	activeAudit.Lock()
	activeAudit.categories = map[string]bool{
		"configuration": configuration, "config": configuration,
		"security": security, "authentication": security,
		"compliance": security,
		"backup":     backup,
		"server":     server, "scheduler": server,
	}
	activeAudit.Unlock()
}

// recordTokenAudit records token lifecycle details without including a credential value.
func recordTokenAudit(r *http.Request, event, ownerID, tokenID, prefix string) {
	recordTokenAuditWithDetails(r, event, ownerID, tokenID, prefix, nil)
}

func recordTokenAuditWithDetails(r *http.Request, event, ownerID, tokenID, prefix string, extra map[string]any) {
	if r == nil {
		return
	}
	source := auditSource(r)
	actorIP := requestIPForAudit(r)
	prefixDigest := sha256.Sum256([]byte(prefix))
	details := map[string]any{"owner_id": ownerID, "token_prefix_sha256": hex.EncodeToString(prefixDigest[:4])}
	for key, value := range extra {
		details[key] = value
	}
	RecordAudit(audit.Event{
		Event: event, Category: "authentication", Severity: "info",
		Actor: audit.Actor{Type: "owner", ID: ownerID, IP: actorIP}, Result: "success", Source: source,
		Target: &audit.Target{Type: "token", ID: tokenID}, Details: details, UserAgent: r.UserAgent(),
	})
}

func recordOwnerTokenRevocation(r *http.Request, ownerID, tokenID, prefix string, tokenCount, resourceCount int64) {
	recordTokenAuditWithDetails(r, "token.revoked", ownerID, tokenID, prefix, map[string]any{
		"scope": "owner", "tokens_deleted": tokenCount, "resources_deleted": resourceCount, "source": auditSource(r),
	})
}

func recordOwnerTokenMerge(r *http.Request, source, destination database.OwnerToken, result database.OwnerMergeResult, sourcePrefix, destinationPrefix string) {
	if r == nil {
		return
	}
	sourcePrefixHash := sha256.Sum256([]byte(sourcePrefix))
	destinationPrefixHash := sha256.Sum256([]byte(destinationPrefix))
	recordTokenAuditWithDetails(r, "token.merged", destination.OwnerID, destination.ID, destination.Prefix, map[string]any{
		"source_owner_id":                 source.OwnerID,
		"destination_owner_id":            destination.OwnerID,
		"source_token_prefix_sha256":      hex.EncodeToString(sourcePrefixHash[:4]),
		"destination_token_prefix_sha256": hex.EncodeToString(destinationPrefixHash[:4]),
		"tokens_moved":                    result.TokensMoved,
		"resources_moved":                 result.ResourcesMoved,
	})
}

func recordSecurityAudit(r *http.Request, event string, details map[string]any, reason string) {
	if r == nil {
		return
	}
	source := auditSource(r)
	actorIP := requestIPForAudit(r)
	RecordAudit(audit.Event{Event: event, Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous", IP: actorIP}, Result: "failure", Source: source, Details: details, Reason: reason, UserAgent: r.UserAgent()})
	if event == "security.ip_blocked" {
		sendSecurityAlert(SecurityAlert{Event: "IP blocked", IP: actorIP, Details: reason})
	}
}

func recordTorAddressRegenerated(r *http.Request, previous, current string) {
	if r == nil {
		return
	}
	RecordAudit(audit.Event{
		Event: "config.tor_address_regenerated", Category: "configuration", Severity: "info",
		Actor: audit.Actor{Type: "operator", IP: requestIPForAudit(r)}, Result: "success", Source: "cli",
		Details: map[string]any{
			"old_address_prefix": onionAddressPrefix(previous),
			"new_address_prefix": onionAddressPrefix(current),
		},
	})
}

func onionAddressPrefix(address string) string {
	address = strings.TrimSuffix(strings.TrimSpace(address), ".onion")
	if len(address) > 8 {
		return address[:8]
	}
	return address
}

func sensitiveSecurityLogField(name string) bool {
	name = strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(name, "-", "_"), " ", "_"))
	if name == "tokens_moved" || strings.HasSuffix(name, "_token_prefix_sha256") {
		return false
	}
	for _, sensitive := range []string{"token", "password", "passwd", "secret", "credential", "authorization", "private_key", "api_key"} {
		if strings.Contains(name, sensitive) {
			return true
		}
	}
	return false
}

func requestIPForAudit(r *http.Request) string {
	if ip, ok := requestClientIP(nil, r); ok {
		return ip.String()
	}
	return ""
}

func auditSource(r *http.Request) string {
	if r == nil {
		return ""
	}
	if _, dispatchedByMCP := r.Context().Value(mcpDispatchContextKey{}).(bool); dispatchedByMCP {
		return "mcp"
	}
	if isMCPTransportPath(r.URL.Path) {
		return "mcp"
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		return "api"
	}
	return "web"
}

// RecordAudit appends an event when the process audit writer is available.
func RecordAudit(event audit.Event) {
	if strings.EqualFold(event.Category, "security") {
		appendSecurityEvent(event.Event, securityAuditLogFields(event))
	}
	activeAudit.RLock()
	logger := activeAudit.logger
	categories := activeAudit.categories
	enabled := true
	if categories != nil {
		enabled = categories[event.Category]
	}
	activeAudit.RUnlock()
	if logger == nil || !enabled {
		return
	}
	if _, err := logger.Append(event); err != nil {
		log.Printf("ERROR: audit.append_failed event=%q: %v", event.Event, err)
	}
}

func securityAuditLogFields(event audit.Event) map[string]string {
	fields := map[string]string{"source": event.Source}
	if event.Actor.IP != "" {
		fields["ip"] = event.Actor.IP
	}
	if event.Event == "security.security_id_invalid" && event.UserAgent != "" {
		fields["user_agent"] = event.UserAgent
	}
	for key, value := range event.Details {
		if strings.HasSuffix(key, "token_prefix_sha256") {
			prefix, _ := value.(string)
			if len(prefix) == 8 {
				if _, err := hex.DecodeString(prefix); err == nil {
					fields[key] = strings.ToLower(prefix)
					continue
				}
			}
			fields[key] = "[REDACTED]"
			continue
		}
		if sensitiveSecurityLogField(key) {
			fields[key] = "[REDACTED]"
			continue
		}
		switch value := value.(type) {
		case string:
			fields[key] = value
		case int:
			fields[key] = strconv.Itoa(value)
		case int64:
			fields[key] = strconv.FormatInt(value, 10)
		case uint64:
			fields[key] = strconv.FormatUint(value, 10)
		case bool:
			fields[key] = strconv.FormatBool(value)
		}
	}
	if event.Reason != "" {
		fields["reason"] = event.Reason
	}
	return fields
}
