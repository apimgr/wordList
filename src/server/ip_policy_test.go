package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
)

func TestIPPolicyAllowlistWinsAndBlocksConfiguredCIDR(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Security.Allowlist = []config.IPListEntry{{CIDR: "192.0.2.10"}}
	cfg.Server.Security.BlockedIPs = []config.IPListEntry{{CIDR: "192.0.2.0/24"}}
	var status int
	var passedAllowlisted bool
	handler := allowlistMiddleware(cfg)(blockedIPMiddleware(cfg)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		status = http.StatusNoContent
		passedAllowlisted = IsAllowlisted(request.Context())
	})))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "192.0.2.10:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || status != http.StatusNoContent || !passedAllowlisted {
		t.Fatalf("allowlisted request was not passed through: status=%d downstream=%d", response.Code, status)
	}
	blocked := httptest.NewRequest(http.MethodGet, "/", nil)
	blocked.RemoteAddr = "192.0.2.11:1234"
	blockedResponse := httptest.NewRecorder()
	handler.ServeHTTP(blockedResponse, blocked)
	if blockedResponse.Code != http.StatusForbidden {
		t.Fatalf("blocked request status=%d, want 403", blockedResponse.Code)
	}
}

func TestConfiguredIPBlockAuditIncludesReasonAndPermanentDuration(t *testing.T) {
	logDir := t.TempDir()
	logger, err := audit.Open(logDir)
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

	cfg := &config.ServerConfig{}
	cfg.Server.Security.BlockedIPs = []config.IPListEntry{{CIDR: "192.0.2.0/24", Description: "known abusive network"}}
	handler := blockedIPMiddleware(cfg)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("blocked request reached handler") }))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "192.0.2.11:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("blocked request status = %d, want 403", response.Code)
	}

	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Event   string         `json:"event"`
		Reason  string         `json:"reason"`
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(data), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Event != "security.ip_blocked" || entry.Reason != "known abusive network" || entry.Details["duration"] != "permanent" {
		t.Fatalf("configured block audit entry = %#v", entry)
	}
}

func TestIPBlockAuditTriggersSecurityAlert(t *testing.T) {
	var alert SecurityAlert
	SetSecurityAlertSender(func(value SecurityAlert) { alert = value })
	t.Cleanup(func() { SetSecurityAlertSender(nil) })
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "192.0.2.11:1234"
	recordSecurityAudit(request, "security.ip_blocked", map[string]any{"duration": "permanent"}, "known abusive network")
	if alert.Event != "IP blocked" || alert.IP != "192.0.2.11" || alert.Details != "known abusive network" {
		t.Fatalf("IP block alert = %#v", alert)
	}
	recordSecurityAudit(request, "security.rate_limit_exceeded", map[string]any{"limit": 10}, "request rate limit exceeded")
	if alert.Event != "IP blocked" || alert.IP != "192.0.2.11" || alert.Details != "known abusive network" {
		t.Fatalf("rate-limit event triggered an IP-block alert: %#v", alert)
	}
}

func TestAboutPageIncludesVerbatimDBIPAttribution(t *testing.T) {
	handler := testServer(t)
	response := doRequest(t, handler, http.MethodGet, "/server/about")
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `href="https://db-ip.com/"`) || !strings.Contains(body, `<span class="hub-title">IP Geolocation by DB-IP</span>`) {
		t.Fatalf("About page DB-IP attribution missing: status=%d", response.Code)
	}
}

func TestGeoIPDegradationDoesNotMakeHealthUnhealthy(t *testing.T) {
	checks := checksInfo{
		Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok",
		Extras: []extraCheck{{Key: "geoip_country", Status: "degraded"}},
	}
	features := featureInfo{GeoIP: "active"}
	if status := overallHealthStatus(checks, features, &config.ServerConfig{}, false); status != "degraded" {
		t.Fatalf("GeoIP degradation changed overall health to %q", status)
	}
}

func TestIPMatchesEntriesSupportsBareAndIPv6CIDRs(t *testing.T) {
	entries := []config.IPListEntry{{CIDR: "198.51.100.4"}, {CIDR: "2001:db8::/32"}}
	for _, value := range []string{"198.51.100.4", "2001:db8::42"} {
		address := netip.MustParseAddr(value)
		if !ipMatchesEntries(address, entries) {
			t.Errorf("configured entries did not match %s", value)
		}
	}
	if ipMatchesEntries(netip.MustParseAddr("198.51.100.5"), entries) {
		t.Fatal("bare IP entry matched a different address")
	}
}
