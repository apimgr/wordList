package geoip

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

func closeGeoIPManagerOnCleanup(t *testing.T, manager *Manager) {
	t.Helper()
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close GeoIP manager: %v", err)
		}
	})
}

func TestManagerLookupStatusAndValidationPaths(t *testing.T) {
	if _, err := NewManager("", Options{}); err == nil {
		t.Fatal("manager accepted an empty data directory")
	}
	directory := t.TempDir()
	manager, err := NewManager(directory, Options{})
	if err != nil {
		t.Fatal(err)
	}
	statuses := manager.Status()
	if len(statuses) != len(databases) {
		t.Fatalf("initial status count = %d", len(statuses))
	}
	for _, status := range statuses {
		if status.Available || !status.Degraded || !status.Stale {
			t.Errorf("missing database status = %#v", status)
		}
	}
	metadata, err := manager.DatabaseInfo()
	if err != nil || len(metadata) != 0 {
		t.Fatalf("metadata without databases = %#v, err=%v", metadata, err)
	}
	fileBytes := []byte("database metadata fixture")
	if err := os.WriteFile(filepath.Join(directory, string(ASNDatabase)), fileBytes, 0600); err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	manager.readers[ASNDatabase] = &maxminddb.Reader{Metadata: maxminddb.Metadata{DatabaseType: "asn ipv4", BuildEpoch: 123}}
	manager.mu.Unlock()
	metadata, err = manager.DatabaseInfo()
	manager.mu.Lock()
	delete(manager.readers, ASNDatabase)
	manager.mu.Unlock()
	if err != nil || len(metadata) != 1 || metadata[0].File != string(ASNDatabase) || metadata[0].DatabaseType != "asn ipv4" || metadata[0].BuildEpoch != 123 || metadata[0].Size != int64(len(fileBytes)) {
		t.Fatalf("available GeoIP metadata = %#v, err=%v", metadata, err)
	}
	if code, found, err := manager.LookupCountry(net.ParseIP("127.0.0.1")); err != nil || found || code != "" {
		t.Fatalf("loopback country lookup = %q, %t, %v", code, found, err)
	}
	if _, found, err := manager.LookupCountry(net.ParseIP("8.8.8.8")); !errors.Is(err, ErrDatabaseUnavailable) || found {
		t.Fatalf("public country lookup without DB = %t, %v", found, err)
	}
	if record, err := manager.Lookup(net.ParseIP("127.0.0.1")); err != nil || record != (Record{}) {
		t.Fatalf("loopback lookup = %+v, %v", record, err)
	}
	if record, err := manager.Lookup(net.ParseIP("8.8.8.8")); err != nil || record != (Record{}) {
		t.Fatalf("partial lookup without optional databases = %+v, %v", record, err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTrustedRedirectDownloadAndAtomicFileHelpers(t *testing.T) {
	for _, test := range []struct {
		url  string
		via  int
		want bool
	}{{url: "https://github.com/owner/repo", want: true}, {url: "https://raw.githubusercontent.com/file", want: true}, {url: "https://example.test/file"}, {url: "http://github.com/file"}, {url: "https://github.com/file", via: 8}} {
		request := httptest.NewRequest(http.MethodGet, test.url, nil)
		via := make([]*http.Request, test.via)
		err := trustedReleaseRedirect(request, via)
		if (err == nil) != test.want {
			t.Errorf("trustedReleaseRedirect(%q, %d) = %v", test.url, test.via, err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/missing":
			writer.WriteHeader(http.StatusNotFound)
		case "/empty":
			writer.WriteHeader(http.StatusOK)
		default:
			_, _ = writer.Write([]byte("database"))
		}
	}))
	defer server.Close()
	manager, err := NewManager(t.TempDir(), Options{Client: server.Client(), LatestURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if data, err := manager.download(context.Background(), server.URL+"/good"); err != nil || string(data) != "database" {
		t.Fatalf("download success = %q, %v", data, err)
	}
	for _, source := range []string{server.URL + "/missing", server.URL + "/empty", ":invalid"} {
		if _, err := manager.download(context.Background(), source); err == nil {
			t.Errorf("download(%q) succeeded", source)
		}
	}
	if err := manager.replaceFile(ASNDatabase, []byte("replacement")); err != nil {
		t.Fatal(err)
	}
	path := manager.path(ASNDatabase)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "replacement" {
		t.Fatalf("replaced file = %q, %v", data, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("replaced file permissions = %v, %v", info, err)
	}
	if err := manager.writeMarker(ASNDatabase, time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.readMarker(ASNDatabase); err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCountryBlockedDenyAllowAndUnknown(t *testing.T) {
	tests := []struct {
		name  string
		code  string
		allow []string
		deny  []string
		want  bool
	}{
		{name: "deny match", code: "cn", deny: []string{"CN"}, want: true},
		{name: "deny other country", code: "US", deny: []string{"CN"}},
		{name: "allow match wins", code: "CA", allow: []string{"CA"}, deny: []string{"CA"}},
		{name: "allow excludes other", code: "US", allow: []string{"CA"}, want: true},
		{name: "empty country fails open", allow: []string{"CA"}},
		{name: "invalid country fails open", code: "???", allow: []string{"CA"}},
		{name: "empty policy allows all", code: "CN"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := CountryBlocked(test.code, test.allow, test.deny); got != test.want {
				t.Fatalf("CountryBlocked(%q, %v, %v) = %t, want %t", test.code, test.allow, test.deny, got, test.want)
			}
		})
	}
}

func TestNormalizedPublicIPSkipsInternalAndUnmapsIPv4(t *testing.T) {
	for _, value := range []string{"10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "::1", "fc00::1", "fe80::1", "169.254.1.1"} {
		ip := net.ParseIP(value)
		if _, ok := normalizedPublicIP(ip); ok {
			t.Errorf("internal IP %s was considered public", value)
		}
	}
	address, ok := normalizedPublicIP(net.ParseIP("::ffff:8.8.8.8"))
	if !ok || address != netip.MustParseAddr("8.8.8.8") {
		t.Fatalf("mapped IPv4 normalization = %s, %t", address, ok)
	}
	if _, ok := normalizedPublicIP(nil); ok {
		t.Fatal("nil IP was considered public")
	}
}

func TestMetadataValidationRejectsWrongDatabaseAndVersion(t *testing.T) {
	valid := maxminddb.Metadata{DatabaseType: "city ipv4", NodeCount: 1, IPVersion: 4, RecordSize: 24, BuildEpoch: uint(time.Now().Unix())}
	if err := validateMetadata(CityIPv4Database, valid); err != nil {
		t.Fatalf("valid city metadata rejected: %v", err)
	}
	if err := validateMetadata(CityIPv6Database, valid); err == nil {
		t.Fatal("IPv4 metadata accepted for IPv6 city database")
	}
	valid.DatabaseType = "GeoLite2-Country"
	if err := validateMetadata(CountryDatabase, valid); err == nil {
		t.Fatal("GeoLite2 database type accepted as ip-location-db Country data")
	}
	valid.DatabaseType = "country ipvAll"
	valid.RecordSize = 20
	if err := validateMetadata(CountryDatabase, valid); err == nil {
		t.Fatal("invalid record size accepted")
	}
}

func TestCanonicalDatabaseNamesAndSourceMetadata(t *testing.T) {
	for _, test := range []struct {
		database Database
		id       string
		typeName string
	}{
		{database: ASNDatabase, id: "asn", typeName: "ASN (compat=GeoLite2-ASN)"},
		{database: CountryDatabase, id: "country", typeName: "Country (compat=GeoLite2-Country)"},
		{database: CityIPv4Database, id: "city_ipv4", typeName: "City IPv4"},
		{database: CityIPv6Database, id: "city_ipv6", typeName: "City IPv6"},
	} {
		if got := databaseID(test.database); got != test.id {
			t.Errorf("databaseID(%q) = %q, want %q", test.database, got, test.id)
		}
		ipVersion := uint(4)
		if test.database == CityIPv6Database {
			ipVersion = 6
		}
		metadata := maxminddb.Metadata{DatabaseType: test.typeName, NodeCount: 1, IPVersion: ipVersion, RecordSize: 24, BuildEpoch: uint(time.Now().Unix())}
		if err := validateMetadata(test.database, metadata); err != nil {
			t.Errorf("validateMetadata(%q) rejected source metadata: %v", test.database, err)
		}
	}
	if ASNDatabase != "origin-asn.mmdb" || CountryDatabase != "user-country.mmdb" {
		t.Fatalf("canonical database files = %q, %q", ASNDatabase, CountryDatabase)
	}
}

func TestUpdateUsesOnlyDatabaseAssetsAndKeepsInvalidDataOut(t *testing.T) {
	var latestRequests atomic.Int32
	var unexpectedRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasPrefix(request.URL.Path, "/latest/") {
			latestRequests.Add(1)
			_, _ = writer.Write([]byte("not a mmdb database"))
			return
		}
		unexpectedRequests.Add(1)
		writer.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	directory := filepath.Join(t.TempDir(), "security", "geoip")
	manager, err := NewManager(directory, Options{
		Client: server.Client(), LatestURL: server.URL + "/latest",
	})
	if err != nil {
		t.Fatal(err)
	}
	closeGeoIPManagerOnCleanup(t, manager)

	statuses := manager.Update(context.Background())
	if len(statuses) != len(databases) {
		t.Fatalf("Update statuses = %d, want %d", len(statuses), len(databases))
	}
	for _, status := range statuses {
		if status.Available || !status.Degraded || !status.Stale {
			t.Errorf("invalid MMDB data status = %#v", status)
		}
		if _, err := os.Lstat(manager.path(status.Database)); !os.IsNotExist(err) {
			t.Errorf("invalid MMDB %s was installed, stat error=%v", status.Database, err)
		}
	}
	if latestRequests.Load() != int32(len(databases)) || unexpectedRequests.Load() != 0 {
		t.Fatalf("source requests = database:%d other:%d, want one database request each and no sidecar requests", latestRequests.Load(), unexpectedRequests.Load())
	}
}

func TestFailedUpdatePreservesExistingDatabaseBytes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("new invalid database"))
	}))
	defer server.Close()
	directory := t.TempDir()
	oldData := []byte("preserve existing live file")
	if err := os.WriteFile(filepath.Join(directory, string(ASNDatabase)), oldData, 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(directory, Options{Client: server.Client(), LatestURL: server.URL + "/latest"})
	if err != nil {
		t.Fatal(err)
	}
	closeGeoIPManagerOnCleanup(t, manager)
	previousUpdate := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	if err := manager.writeMarker(ASNDatabase, previousUpdate); err != nil {
		t.Fatal(err)
	}
	statuses := manager.Update(context.Background())
	data, err := os.ReadFile(filepath.Join(directory, string(ASNDatabase)))
	if err != nil || string(data) != string(oldData) {
		t.Fatalf("existing DB changed after invalid MMDB: %q, %v", data, err)
	}
	if statuses[0].Available || !statuses[0].Degraded {
		t.Fatalf("invalid existing database status = %#v", statuses[0])
	}
	marker, err := manager.readMarker(ASNDatabase)
	if err != nil || !marker.Equal(previousUpdate) {
		t.Fatalf("failed source changed its prior marker: %s, %v", marker, err)
	}
}

func TestStaleMarkerUsesFixed21DayThreshold(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	manager, err := NewManager(directory, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	closeGeoIPManagerOnCleanup(t, manager)
	if _, err := manager.readMarker(ASNDatabase); err == nil {
		t.Fatal("missing marker unexpectedly parsed")
	}
	if err := os.WriteFile(manager.markerPath(ASNDatabase), []byte(now.Add(-StaleAfter).Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	updated, err := manager.readMarker(ASNDatabase)
	if err != nil || updated != now.Add(-StaleAfter) {
		t.Fatalf("marker = %s, %v", updated, err)
	}
	if now.Sub(updated) > StaleAfter {
		t.Fatal("marker exactly at the 21-day boundary was treated as stale")
	}
	if now.Sub(updated.Add(-time.Nanosecond)) <= StaleAfter {
		t.Fatal("marker older than 21 days was treated as fresh")
	}
}

func TestStatusDetectsAndLogsOutdatedDatabasesOnce(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	paths := &Manager{directory: directory}
	for _, database := range databases {
		if err := os.WriteFile(paths.markerPath(database), []byte(now.Format(time.RFC3339)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var logs []string
	var manager *Manager
	manager, err := NewManager(directory, Options{
		Now: func() time.Time { return now },
		Logf: func(format string, args ...any) {
			logs = append(logs, fmt.Sprintf(format, args...))
			if manager != nil {
				manager.Status()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	closeGeoIPManagerOnCleanup(t, manager)
	for _, status := range manager.Status() {
		if status.Stale {
			t.Fatalf("fresh database was stale at startup: %#v", status)
		}
	}
	if len(logs) != 0 {
		t.Fatalf("fresh databases emitted outdated warnings: %#v", logs)
	}
	now = now.Add(StaleAfter + time.Nanosecond)
	for _, status := range manager.Status() {
		if !status.Stale || !status.Degraded {
			t.Errorf("expired database status = %#v, want stale and degraded", status)
		}
	}
	if len(logs) != len(databases) {
		t.Fatalf("outdated warning count = %d, want %d: %#v", len(logs), len(databases), logs)
	}
	manager.Status()
	if len(logs) != len(databases) {
		t.Fatalf("repeated status checks duplicated warnings: %#v", logs)
	}
}

func TestGeoIPMarkersTrackDatabasesIndependently(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	manager, err := NewManager(t.TempDir(), Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	closeGeoIPManagerOnCleanup(t, manager)
	if err := manager.writeMarker(ASNDatabase, now); err != nil {
		t.Fatal(err)
	}
	if err := manager.writeMarker(CountryDatabase, now.Add(-StaleAfter-time.Hour)); err != nil {
		t.Fatal(err)
	}
	manager.loadExisting()
	statuses := manager.Status()
	if !statuses[0].UpdatedAt.Equal(now) || statuses[0].Stale {
		t.Errorf("ASN status = %#v, want current independent marker", statuses[0])
	}
	if !statuses[1].UpdatedAt.Equal(now.Add(-StaleAfter-time.Hour)) || !statuses[1].Stale {
		t.Errorf("Country status = %#v, want stale independent marker", statuses[1])
	}
	for _, database := range []Database{CityIPv4Database, CityIPv6Database} {
		if _, err := os.Stat(manager.markerPath(database)); !os.IsNotExist(err) {
			t.Errorf("unwritten %s marker stat error = %v", databaseID(database), err)
		}
	}
}

func TestDatabaseURLsUseCanonicalAssets(t *testing.T) {
	manager, err := NewManager(t.TempDir(), Options{LatestURL: "https://source.test/latest"})
	if err != nil {
		t.Fatal(err)
	}
	closeGeoIPManagerOnCleanup(t, manager)
	if manager.latestURL+string(CityIPv6Database) != "https://source.test/latest/dbip-city-ipv6.mmdb" {
		t.Fatalf("canonical GeoIP release URLs are incorrect")
	}
}
