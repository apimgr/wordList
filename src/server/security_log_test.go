package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
)

func TestAppendSecurityEventWritesPrivateSingleLineRecord(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("LOG_DIR", directory)
	appendSecurityEvent("security.report_received", map[string]string{
		"tracking_id": "sec_0123456789abcdef",
		"component":   "API\nforged=true",
	})
	path := filepath.Join(directory, "security.log")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "\n") != 1 || strings.Contains(string(data), "\nforged=true") || !strings.Contains(string(data), "security.report_received") {
		t.Fatalf("security log record was malformed: %q", data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("security log permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestFormatSecurityLogLines(t *testing.T) {
	now := time.Date(2026, time.April, 5, 12, 30, 0, 0, time.UTC)
	fields := map[string]string{"ip": "192.0.2.1", "reason": "bad\ninput café password=hunter2 token=own_12345678901234567890"}
	for _, format := range []string{"fail2ban", "syslog", "cef", "json", "text"} {
		t.Run(format, func(t *testing.T) {
			line, err := formatSecurityLogLine(format, "security.ip_blocked", fields, now)
			if err != nil {
				t.Fatal(err)
			}
			if strings.ContainsAny(string(line), "\r\n") || !strings.Contains(string(line), "badinput") || strings.Contains(string(line), "hunter2") || strings.Contains(string(line), "own_12345678901234567890") || !strings.Contains(string(line), "REDACTED") {
				t.Fatalf("security log format %s is not sanitized single-line output: %q", format, line)
			}
			for _, character := range string(line) {
				if character < 0x20 || character > 0x7e {
					t.Fatalf("security log format %s contains non-ASCII/control character %U", format, character)
				}
			}
			switch format {
			case "fail2ban":
				if !strings.Contains(string(line), "[security] security.ip_blocked from 192.0.2.1") {
					t.Errorf("fail2ban record = %q", line)
				}
			case "syslog":
				if !strings.HasPrefix(string(line), "<134>1 ") || !strings.Contains(string(line), "[security@32473 ") {
					t.Errorf("syslog record = %q", line)
				}
			case "cef":
				if !strings.HasPrefix(string(line), "CEF:0|") {
					t.Errorf("CEF record = %q", line)
				}
			case "json":
				var entry map[string]any
				if err := json.Unmarshal(line, &entry); err != nil || entry["event"] != "security.ip_blocked" {
					t.Errorf("JSON record=%q entry=%#v error=%v", line, entry, err)
				}
			}
		})
	}
}

func TestSecurityLogUsesConfiguredFilenameAndJSONFormat(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("LOG_DIR", directory)
	SetSecurityLogConfig(config.LogFileConfig{Filename: "events.jsonl", Format: "json", Rotate: "daily", Keep: "none"})
	t.Cleanup(func() { SetSecurityLogConfig(config.LogFileConfig{}) })
	appendSecurityEvent("security.report_received", map[string]string{"tracking_id": "sec_1234567890abcdef"})
	data, err := os.ReadFile(filepath.Join(directory, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	if err := json.Unmarshal(data, &entry); err != nil || entry["event"] != "security.report_received" {
		t.Fatalf("configured security record = %q entry=%#v error=%v", data, entry, err)
	}
}

func TestRecordSecurityAuditAlsoWritesSanitizedSecurityLog(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("LOG_DIR", directory)
	SetSecurityLogConfig(config.LogFileConfig{Filename: "security.jsonl", Format: "json", Rotate: "never", Keep: "none"})
	t.Cleanup(func() { SetSecurityLogConfig(config.LogFileConfig{}) })
	request := httptest.NewRequest("GET", "http://example.test/api/v1/private", nil)
	request.RemoteAddr = "192.0.2.44:1234"
	recordSecurityAudit(request, "security.suspicious_activity", map[string]any{
		"endpoint": "/api/v1/private", "token": "own_sensitive-token-value", "status": 403,
	}, "request rejected")

	data, err := os.ReadFile(filepath.Join(directory, "security.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Event  string            `json:"event"`
		Fields map[string]string `json:"fields"`
	}
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("security log is not JSON: %v: %s", err, data)
	}
	if entry.Event != "security.suspicious_activity" || entry.Fields["ip"] != "192.0.2.44" || entry.Fields["endpoint"] != "/api/v1/private" || entry.Fields["token"] != "REDACTED" || entry.Fields["reason"] != "request rejected" {
		t.Fatalf("security log fields = %#v", entry)
	}
	if strings.Contains(string(data), "own_sensitive-token-value") {
		t.Fatal("security log persisted a token value")
	}
}

func TestCSRFRejectionWritesSecurityEventWithoutToken(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("LOG_DIR", directory)
	SetSecurityLogConfig(config.LogFileConfig{Filename: "security.jsonl", Format: "json", Rotate: "never", Keep: "none"})
	t.Cleanup(func() { SetSecurityLogConfig(config.LogFileConfig{}) })
	request := httptest.NewRequest("POST", "http://example.test/server/preferences/theme", strings.NewReader("csrf_token=wrong"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "correct-secret-token"})
	if csrfValid(request) {
		t.Fatal("mismatched CSRF token was accepted")
	}
	data, err := os.ReadFile(filepath.Join(directory, "security.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "security.csrf_failure") || !strings.Contains(string(data), "token mismatch") || strings.Contains(string(data), "correct-secret-token") || strings.Contains(string(data), "wrong") {
		t.Fatalf("CSRF security log is missing event metadata or contains a token: %s", data)
	}
}

func TestInvalidSecurityIDAuditUsesTrustedProxyClientIPAndHashesIdentifier(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("LOG_DIR", directory)
	SetSecurityLogConfig(config.LogFileConfig{Filename: "security.jsonl", Format: "json", Rotate: "never", Keep: "none"})
	t.Cleanup(func() { SetSecurityLogConfig(config.LogFileConfig{}) })
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		TrustedProxies: config.TrustedProxyConfig{Additional: []string{"192.0.2.0/24"}},
	}}
	supplied := "untrusted-security-identifier"
	request := httptest.NewRequest(http.MethodGet, "http://example.test/.well-known/security.txt?id="+supplied, nil)
	request.RemoteAddr = "192.0.2.44:1234"
	request.Header.Set("X-Forwarded-For", "198.51.100.8")
	clientIPMiddleware(cfg)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		logInvalidSecurityID(r, supplied)
	})).ServeHTTP(httptest.NewRecorder(), request)

	data, err := os.ReadFile(filepath.Join(directory, "security.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Event  string            `json:"event"`
		Fields map[string]string `json:"fields"`
	}
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("security log is not JSON: %v: %s", err, data)
	}
	digest := sha256.Sum256([]byte(supplied))
	if entry.Event != "security.security_id_invalid" || entry.Fields["ip"] != "198.51.100.8" || entry.Fields["id_hash_prefix"] != hex.EncodeToString(digest[:4]) {
		t.Fatalf("invalid security ID audit fields = %#v", entry.Fields)
	}
	if strings.Contains(string(data), supplied) {
		t.Fatal("security log persisted the supplied security identifier")
	}
}

func TestAuditSourceRecognizesOnlyMCPTransportPaths(t *testing.T) {
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/mcp", want: "mcp"},
		{path: "/api/mcp", want: "mcp"},
		{path: "/api/v1/server/mcp", want: "mcp"},
		{path: "/server/help/mcp", want: "web"},
		{path: "/api/v1/server/help/mcp", want: "api"},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://example.test"+test.path, nil)
			if got := auditSource(request); got != test.want {
				t.Fatalf("auditSource(%q) = %q, want %q", test.path, got, test.want)
			}
		})
	}
}

func TestTokenAuditIncludesIssueAndOwnerRevocationDetails(t *testing.T) {
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	SetAuditLogger(logger)
	SetAuditCategories(true, true, true, true)
	t.Cleanup(func() {
		SetAuditLogger(nil)
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})

	prefix := "own_abcdefgh"
	prefixHash := sha256.Sum256([]byte(prefix))
	expectedPrefixDigest := hex.EncodeToString(prefixHash[:4])
	issueRequest := httptest.NewRequest(http.MethodPost, "http://example.test/server/preferences/token/create", nil)
	recordTokenAuditWithDetails(issueRequest, "token.created", "owner-123", "", prefix, map[string]any{"source": "issue", "operation": "issue"})
	revokeRequest := httptest.NewRequest(http.MethodDelete, "http://example.test/api/v1/server/preferences/tokens/primary", nil)
	recordOwnerTokenRevocation(revokeRequest, "owner-123", "primary-id", prefix, 3, 0)

	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit event count = %d, want 2: %s", len(lines), data)
	}
	var events []struct {
		Event   string         `json:"event"`
		Source  string         `json:"source"`
		Details map[string]any `json:"details"`
	}
	for _, line := range lines {
		var event struct {
			Event   string         `json:"event"`
			Source  string         `json:"source"`
			Details map[string]any `json:"details"`
		}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("decode audit event: %v", err)
		}
		events = append(events, event)
	}
	if events[0].Event != "token.created" || events[0].Source != "web" || events[0].Details["source"] != "issue" {
		t.Fatalf("issue audit event = %#v", events[0])
	}
	if events[0].Details["token_prefix_sha256"] != expectedPrefixDigest || events[0].Details["token_prefix"] != nil || strings.Contains(string(data), prefix) {
		t.Fatalf("token audit event did not preserve only the permitted prefix digest: %#v", events[0].Details)
	}
	revocation := events[1]
	if revocation.Event != "token.revoked" || revocation.Source != "api" || revocation.Details["source"] != "api" || revocation.Details["scope"] != "owner" || revocation.Details["tokens_deleted"] != float64(3) || revocation.Details["resources_deleted"] != float64(0) {
		t.Fatalf("owner revocation audit event = %#v", revocation)
	}
	if revocation.Details["token_prefix_sha256"] != expectedPrefixDigest || revocation.Details["token_prefix"] != nil {
		t.Fatalf("owner revocation audit prefix details = %#v", revocation.Details)
	}
}

func TestTokenMergeAuditRecordsBothOwnersWithoutPrefixes(t *testing.T) {
	directory := t.TempDir()
	logger, err := audit.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	SetAuditLogger(logger)
	SetAuditCategories(true, true, true, true)
	t.Cleanup(func() {
		SetAuditLogger(nil)
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})
	source := database.OwnerToken{OwnerID: "source-owner", ID: "source-token", Prefix: "own_source123"}
	destination := database.OwnerToken{OwnerID: "target-owner", ID: "target-token", Prefix: "own_target12"}
	request := httptest.NewRequest(http.MethodPost, "http://example.test/server/preferences/token/restore", nil)
	recordOwnerTokenMerge(request, source, destination, database.OwnerMergeResult{TokensMoved: 3, ResourcesMoved: 0}, source.Prefix, destination.Prefix)
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var event struct {
		Event  string `json:"event"`
		Source string `json:"source"`
		Target struct {
			ID string `json:"id"`
		} `json:"target"`
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &event); err != nil {
		t.Fatal(err)
	}
	sourceHash := sha256.Sum256([]byte(source.Prefix))
	destinationHash := sha256.Sum256([]byte(destination.Prefix))
	if event.Event != "token.merged" || event.Source != "web" || event.Target.ID != destination.ID || event.Details["source_owner_id"] != source.OwnerID || event.Details["destination_owner_id"] != destination.OwnerID || event.Details["source_token_prefix_sha256"] != hex.EncodeToString(sourceHash[:4]) || event.Details["destination_token_prefix_sha256"] != hex.EncodeToString(destinationHash[:4]) || event.Details["tokens_moved"] != float64(3) || event.Details["resources_moved"] != float64(0) {
		t.Fatalf("token merge audit event = %#v", event)
	}
	if strings.Contains(string(data), source.Prefix) || strings.Contains(string(data), destination.Prefix) {
		t.Fatalf("token merge audit leaked a token prefix: %s", data)
	}
}

func TestGeoIPDenialWritesCountryAndClientIPSecurityEvent(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("LOG_DIR", directory)
	SetSecurityLogConfig(config.LogFileConfig{Filename: "security.jsonl", Format: "json", Rotate: "never", Keep: "none"})
	t.Cleanup(func() { SetSecurityLogConfig(config.LogFileConfig{}) })
	request := httptest.NewRequest(http.MethodGet, "http://example.test/private", nil)
	request.RemoteAddr = "198.51.100.17:4321"
	response := httptest.NewRecorder()
	denyGeoIPRequest(response, request, "CN", "country denied by GeoIP policy")
	if response.Code != http.StatusForbidden {
		t.Fatalf("GeoIP denial status = %d, want %d", response.Code, http.StatusForbidden)
	}

	data, err := os.ReadFile(filepath.Join(directory, "security.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Event  string            `json:"event"`
		Fields map[string]string `json:"fields"`
	}
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("decode GeoIP security event: %v: %s", err, data)
	}
	if entry.Event != "security.country_blocked" || entry.Fields["ip"] != "198.51.100.17" || entry.Fields["country"] != "CN" {
		t.Fatalf("GeoIP security event = %#v", entry)
	}
}
