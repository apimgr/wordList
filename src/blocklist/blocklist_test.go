package blocklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseDropsTrustedRangesAndInvalidLines(t *testing.T) {
	source := Source{ID: BuiltInID, Type: IPType, Enabled: true}
	parsed, err := parse(source, []byte("# source\n10.0.0.0/8\n100.64.0.0/10\n127.0.0.1\n8.8.8.8\nnot-an-ip\n8.8.8.8 ; duplicate note\n"))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.status.Count != 1 || parsed.status.Skipped != 5 || len(parsed.prefixes) != 1 || !parsed.prefixes[0].Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("parsed FireHOL source = %#v", parsed)
	}
}

func TestListenerSubnetIsTrustedForBlocklistEntries(t *testing.T) {
	trusted := ListenSubnet("198.51.100.42")
	if len(trusted) != 1 || trusted[0].String() != "198.51.100.0/24" {
		t.Fatalf("IPv4 listener subnet = %v", trusted)
	}
	parsed, err := parseWithTrusted(Source{ID: "custom", Type: IPType, Enabled: true}, []byte("198.51.100.17\n198.51.100.0/24\n8.8.8.8\n"), append(trustedRanges, trusted...))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.status.Count != 1 || parsed.status.Skipped != 2 || !parsed.prefixes[0].Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("listener-trusted entries = %#v", parsed)
	}
	ipv6 := ListenSubnet("2001:db8:1234::1")
	if len(ipv6) != 1 || ipv6[0].String() != "2001:db8:1234::/64" {
		t.Fatalf("IPv6 listener subnet = %v", ipv6)
	}
}

func TestParseExplicitHostsAndCIDRFormats(t *testing.T) {
	hosts, err := parse(Source{ID: "hosts", Type: IPType, Format: HostsFormat, Enabled: true}, []byte("8.8.8.0/24 dns.example # public\n10.0.0.1 intranet.example\nnot-an-ip name.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	if hosts.status.Count != 1 || hosts.status.Skipped != 2 || !hosts.prefixes[0].Contains(netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("hosts layout parse = %#v", hosts.status)
	}
	cidrs, err := parse(Source{ID: "cidrs", Type: IPType, Format: CIDRFormat, Enabled: true}, []byte("8.8.8.0/24\n1.1.1.1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cidrs.status.Count != 1 || cidrs.status.Skipped != 1 {
		t.Fatalf("CIDR layout parse = %#v", cidrs.status)
	}
}

func TestParseDomainIDNAAndRejectsEmptyAndInvalidWildcards(t *testing.T) {
	source := Source{ID: "custom", Type: DomainType, Enabled: true}
	parsed, err := parse(source, []byte("example.com\n*.bücher.example\n*.com\n_bad.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.status.Count != 2 || parsed.status.Skipped != 2 {
		t.Fatalf("parsed domain source = %#v", parsed.status)
	}
	if _, err := parse(source, []byte("; only a comment\nbad..host\n")); err == nil {
		t.Fatal("source with no valid domains was accepted")
	}
}

func TestMatchDomainNormalizesInputsAndRespectsWildcardBoundaries(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("example.com\n*.bad.example\n"))
	}))
	defer server.Close()
	manager, err := NewManager(t.TempDir(), []Source{{ID: "domains", Type: DomainType, URL: server.URL, Enabled: true}}, Options{Client: server.Client(), RetryDelay: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close blocklist manager: %v", err)
		}
	}()
	manager.Update(context.Background())
	for _, input := range []string{"https://EXAMPLE.COM:443/path", "person@example.com", "https://child.bad.example/path"} {
		if source, ok := manager.MatchDomain(input); !ok || source != "domains" {
			t.Errorf("MatchDomain(%q) = %q, %t", input, source, ok)
		}
	}
	for _, input := range []string{"bad.example", "good.example", "https://127.0.0.1/"} {
		if source, ok := manager.MatchDomain(input); ok {
			t.Errorf("MatchDomain(%q) unexpectedly matched %q", input, source)
		}
	}
}

func TestUpdateSourcesAreIndependentAndFailedRefreshKeepsPreviousData(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/bad" {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = writer.Write([]byte("8.8.4.4\n"))
	}))
	defer server.Close()
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	manager, err := NewManager(t.TempDir(), []Source{
		{ID: "good", Type: IPType, URL: server.URL + "/good", Enabled: true},
		{ID: "bad", Type: IPType, URL: server.URL + "/bad", Enabled: true},
	}, Options{Client: server.Client(), RetryDelay: time.Nanosecond, Now: func() time.Time { return now }, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close blocklist manager: %v", err)
		}
	}()
	statuses := manager.Update(context.Background())
	statusByID := make(map[string]Status, len(statuses))
	for _, status := range statuses {
		statusByID[status.ID] = status
	}
	if !statusByID["good"].Available || statusByID["good"].Degraded || !statusByID["bad"].Degraded {
		t.Fatalf("independent update statuses = %#v", statuses)
	}
	if source, ok := manager.MatchIP(netip.MustParseAddr("8.8.4.4")); !ok || source != "good" {
		t.Fatalf("good source was not loaded: %q, %t", source, ok)
	}
	statuses = manager.Update(context.Background())
	for _, status := range statuses {
		if status.ID == "good" && (!status.Available || status.Degraded) {
			t.Errorf("unrelated source was degraded: %#v", status)
		}
	}
	if source, ok := manager.MatchIP(netip.MustParseAddr("8.8.4.4")); !ok || source != "good" {
		t.Fatal("failed refresh removed the previously loaded source")
	}
}

func TestUpdateThrottleAndForcedRefresh(t *testing.T) {
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		_, _ = writer.Write([]byte("8.8.8.8\n"))
	}))
	defer server.Close()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	manager, err := NewManager(t.TempDir(), []Source{{ID: "source-one", Type: IPType, URL: server.URL, Enabled: true}}, Options{Client: server.Client(), Now: func() time.Time { return now }, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close blocklist manager: %v", err)
		}
	}()
	manager.Update(context.Background())
	firstCount := requests
	manager.Update(context.Background())
	if requests != firstCount {
		t.Fatalf("throttled update made %d requests; first update made %d", requests, firstCount)
	}
	manager.UpdateForce(context.Background(), true)
	if requests != firstCount*2 {
		t.Fatalf("forced refresh made %d requests; want %d", requests, firstCount*2)
	}
}

func TestSourceValidationRequiresHTTPSAndReservedNames(t *testing.T) {
	for _, source := range []Source{
		{ID: BuiltInID, Type: IPType, URL: "https://example.test/list", Enabled: true},
		{ID: "Bad-id", Type: IPType, URL: "https://example.test/list", Enabled: true},
		{ID: "custom", Type: DomainType, URL: "http://example.test/list", Enabled: true},
		{ID: "domain-cidr", Type: DomainType, Format: CIDRFormat, URL: "https://example.test/list", Enabled: true},
		{ID: "bad-format", Type: IPType, Format: "unknown", URL: "https://example.test/list", Enabled: true},
	} {
		if err := validateSource(source); err == nil {
			t.Errorf("invalid source accepted: %#v", source)
		}
	}
	if !strings.Contains(FreshAfter.String(), "72h") {
		t.Fatal("blocklist freshness no longer represents the fixed 72-hour window")
	}
}

func TestSourceValidationAcceptsCanonicalHyphenatedIDs(t *testing.T) {
	source := Source{ID: "my-list_2", Type: IPType, URL: "https://example.test/list", Enabled: true}
	if err := validateSource(source); err != nil {
		t.Fatalf("canonical source ID rejected: %v", err)
	}
	for _, id := range []string{"", "-starts-with-hyphen", "Uppercase", strings.Repeat("a", 65)} {
		source.ID = id
		if err := validateSource(source); err == nil {
			t.Errorf("invalid source ID %q was accepted", id)
		}
	}
}
