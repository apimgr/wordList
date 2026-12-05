// Package geoip manages local ip-location-db MMDB files and lookups.
package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const (
	StaleAfter       = 21 * 24 * time.Hour
	maxDatabaseBytes = 512 << 20
	latestReleaseURL = "https://github.com/sapics/ip-location-db/releases/download/latest/"
)

var ErrDatabaseUnavailable = errors.New("GeoIP database is unavailable")

type Database string

const (
	ASNDatabase       Database = "origin-asn.mmdb"
	CountryDatabase   Database = "user-country.mmdb"
	CityIPv4Database  Database = "dbip-city-ipv4.mmdb"
	CityIPv6Database  Database = "dbip-city-ipv6.mmdb"
	lastUpdatedSuffix          = ".last_updated"
)

var databases = []Database{ASNDatabase, CountryDatabase, CityIPv4Database, CityIPv6Database}

type Options struct {
	Client    *http.Client
	LatestURL string
	Now       func() time.Time
	Logf      func(string, ...any)
}

type Manager struct {
	mu          sync.RWMutex
	updateMu    sync.Mutex
	directory   string
	client      *http.Client
	latestURL   string
	now         func() time.Time
	logf        func(string, ...any)
	readers     map[Database]*maxminddb.Reader
	statuses    map[Database]Status
	staleLogged map[Database]bool
}

type Status struct {
	Database  Database  `json:"database"`
	Available bool      `json:"available"`
	Stale     bool      `json:"stale"`
	Degraded  bool      `json:"degraded"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
	Error     string    `json:"-"`
}

type DatabaseInfo struct {
	File         string `json:"file"`
	DatabaseType string `json:"database_type"`
	BuildEpoch   uint   `json:"build_epoch"`
	Size         int64  `json:"size"`
}

type Record struct {
	CountryCode    string  `json:"country_code,omitempty"`
	ASN            uint    `json:"asn,omitempty"`
	ASOrganization string  `json:"as_organization,omitempty"`
	City           string  `json:"city,omitempty"`
	State1         string  `json:"state1,omitempty"`
	State2         string  `json:"state2,omitempty"`
	Postcode       string  `json:"postcode,omitempty"`
	Latitude       float64 `json:"latitude,omitempty"`
	Longitude      float64 `json:"longitude,omitempty"`
	Timezone       string  `json:"timezone,omitempty"`
}

type countryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

type asnRecord struct {
	Number       uint   `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

type cityRecord struct {
	City        string  `maxminddb:"city"`
	CountryCode string  `maxminddb:"country_code"`
	State1      string  `maxminddb:"state1"`
	State2      string  `maxminddb:"state2"`
	Postcode    string  `maxminddb:"postcode"`
	Latitude    float64 `maxminddb:"latitude"`
	Longitude   float64 `maxminddb:"longitude"`
	Timezone    string  `maxminddb:"timezone"`
}

// NewManager opens whatever valid databases already exist and stays usable if
// files are absent, unreadable, or stale. Those states are exposed as degraded.
func NewManager(directory string, options Options) (*Manager, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, errors.New("GeoIP data directory is required")
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return nil, fmt.Errorf("resolve GeoIP data directory: %w", err)
	}
	if err := os.MkdirAll(absolute, 0700); err != nil {
		return nil, fmt.Errorf("create GeoIP data directory: %w", err)
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		if err != nil {
			return nil, fmt.Errorf("inspect GeoIP data directory: %w", err)
		}
		return nil, errors.New("GeoIP data path must be a real directory")
	}
	if err := os.Chmod(absolute, 0700); err != nil {
		return nil, fmt.Errorf("secure GeoIP data directory: %w", err)
	}
	if options.Client == nil {
		options.Client = &http.Client{Timeout: 2 * time.Minute, CheckRedirect: trustedReleaseRedirect}
	}
	if options.LatestURL == "" {
		options.LatestURL = latestReleaseURL
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Logf == nil {
		options.Logf = log.Printf
	}
	manager := &Manager{
		directory: absolute, client: options.Client, latestURL: strings.TrimRight(options.LatestURL, "/") + "/",
		now: options.Now, logf: options.Logf, readers: make(map[Database]*maxminddb.Reader), statuses: make(map[Database]Status), staleLogged: make(map[Database]bool),
	}
	manager.loadExisting()
	return manager, nil
}

func trustedReleaseRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 8 || request.URL.Scheme != "https" {
		return errors.New("GeoIP download redirected to an untrusted URL")
	}
	host := strings.ToLower(request.URL.Hostname())
	if host != "github.com" && host != "githubusercontent.com" && !strings.HasSuffix(host, ".githubusercontent.com") {
		return errors.New("GeoIP download redirected to an untrusted URL")
	}
	return nil
}

func (manager *Manager) loadExisting() {
	for _, database := range databases {
		updatedAt, markerErr := manager.readMarker(database)
		stale := markerErr != nil || manager.now().UTC().Sub(updatedAt) > StaleAfter
		reader, err := manager.openDatabase(database)
		status := Status{Database: database, Stale: stale, Degraded: stale, UpdatedAt: updatedAt}
		if err != nil {
			status.Degraded = true
			status.Error = err.Error()
		} else {
			status.Available = true
			manager.readers[database] = reader
		}
		manager.statuses[database] = status
		manager.logOutdatedLocked(database, status)
	}
}

func (manager *Manager) path(database Database) string {
	return filepath.Join(manager.directory, string(database))
}

func databaseID(database Database) string {
	switch database {
	case ASNDatabase:
		return "asn"
	case CountryDatabase:
		return "country"
	case CityIPv4Database:
		return "city_ipv4"
	case CityIPv6Database:
		return "city_ipv6"
	default:
		return ""
	}
}

func (manager *Manager) markerPath(database Database) string {
	return filepath.Join(manager.directory, databaseID(database)+lastUpdatedSuffix)
}

func (manager *Manager) readMarker(database Database) (time.Time, error) {
	if databaseID(database) == "" {
		return time.Time{}, fmt.Errorf("unknown GeoIP database %q", database)
	}
	data, err := os.ReadFile(manager.markerPath(database))
	if err != nil {
		return time.Time{}, err
	}
	updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid GeoIP update marker")
	}
	return updatedAt.UTC(), nil
}

func (manager *Manager) openDatabase(database Database) (*maxminddb.Reader, error) {
	path := manager.path(database)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("GeoIP database must be a regular non-symlink file")
	}
	reader, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open GeoIP database: %w", err)
	}
	if err := validateMetadata(database, reader.Metadata); err != nil {
		_ = reader.Close()
		return nil, err
	}
	return reader, nil
}

func validateMetadata(database Database, metadata maxminddb.Metadata) error {
	minimumBuildEpoch := uint(946684800)
	maximumBuildEpoch := uint(time.Now().Add(24 * time.Hour).Unix())
	if metadata.DatabaseType == "" || metadata.NodeCount == 0 || metadata.NodeCount >= 1<<30 || metadata.BuildEpoch < minimumBuildEpoch || metadata.BuildEpoch > maximumBuildEpoch || metadata.IPVersion != 4 && metadata.IPVersion != 6 || metadata.RecordSize != 24 && metadata.RecordSize != 28 && metadata.RecordSize != 32 {
		return errors.New("GeoIP database metadata is incomplete or invalid")
	}
	typeName := strings.ToLower(metadata.DatabaseType)
	switch database {
	case ASNDatabase:
		if typeName != "asn (compat=geolite2-asn)" {
			return errors.New("GeoIP ASN database has the wrong database type")
		}
	case CountryDatabase:
		if typeName != "country (compat=geolite2-country)" {
			return errors.New("GeoIP Country database has the wrong database type")
		}
	case CityIPv4Database:
		if typeName != "city ipv4" || metadata.IPVersion != 4 {
			return errors.New("GeoIP IPv4 City database has the wrong type or IP version")
		}
	case CityIPv6Database:
		if typeName != "city ipv6" || metadata.IPVersion != 6 {
			return errors.New("GeoIP IPv6 City database has the wrong type or IP version")
		}
	default:
		return fmt.Errorf("unknown GeoIP database %q", database)
	}
	return nil
}

// Update downloads each canonical database independently. A source failure
// only degrades that database; it never makes application startup fail.
func (manager *Manager) Update(ctx context.Context) []Status {
	manager.updateMu.Lock()
	defer manager.updateMu.Unlock()

	for _, database := range databases {
		status := manager.updateOne(ctx, database)
		if status.Available && !status.Degraded {
			updatedAt := manager.now().UTC()
			if err := manager.writeMarker(database, updatedAt); err != nil {
				manager.logf("WARN: GeoIP %s update marker write failed: %v", databaseID(database), err)
				status = manager.markerStatus(Status{Database: database, Available: true, Degraded: true, Error: "update marker write failed"})
			} else {
				status.UpdatedAt, status.Stale = updatedAt, false
			}
		}
		manager.mu.Lock()
		manager.statuses[database] = status
		manager.mu.Unlock()
	}
	return manager.Status()
}

func (manager *Manager) updateOne(ctx context.Context, database Database) Status {
	dataURL := manager.latestURL + url.PathEscape(string(database))
	data, err := manager.download(ctx, dataURL)
	if err != nil {
		return manager.failedStatus(database, err)
	}
	if err := validateMMDBBytes(database, data); err != nil {
		return manager.failedStatus(database, err)
	}
	if err := manager.replaceFile(database, data); err != nil {
		return manager.failedStatus(database, err)
	}
	if err := manager.reloadDatabase(database); err != nil {
		return manager.failedStatus(database, err)
	}
	return Status{Database: database, Available: true}
}

func (manager *Manager) failedStatus(database Database, cause error) Status {
	status := manager.markerStatus(Status{Database: database, Degraded: true, Error: cause.Error()})
	if _, err := os.Stat(manager.path(database)); err == nil {
		if reader, openErr := manager.openDatabase(database); openErr == nil {
			_ = reader.Close()
			status.Available = true
		}
	}
	manager.logf("WARN: GeoIP database %s update failed: %v", database, cause)
	return status
}

func (manager *Manager) markerStatus(status Status) Status {
	updatedAt, err := manager.readMarker(status.Database)
	if err != nil {
		status.Stale = true
		status.Degraded = true
		return status
	}
	status.UpdatedAt = updatedAt
	status.Stale = manager.now().UTC().Sub(updatedAt) > StaleAfter
	status.Degraded = status.Degraded || status.Stale
	return status
}

func validateMMDBBytes(database Database, data []byte) (returnErr error) {
	reader, err := maxminddb.FromBytes(data)
	if err != nil {
		return fmt.Errorf("validate GeoIP database: %w", err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close GeoIP database reader: %w", err))
		}
	}()
	if err := validateMetadata(database, reader.Metadata); err != nil {
		return err
	}
	knownAddress := net.ParseIP("8.8.8.8")
	if reader.Metadata.IPVersion == 6 {
		knownAddress = net.ParseIP("2001:4860:4860::8888")
	}
	var record map[string]any
	if err := reader.Lookup(knownAddress, &record); err != nil {
		return fmt.Errorf("validate GeoIP public address lookup: %w", err)
	}
	return nil
}

func (manager *Manager) download(ctx context.Context, source string) (data []byte, returnErr error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, fmt.Errorf("create GeoIP request: %w", err)
	}
	response, err := manager.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("download GeoIP source: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close GeoIP response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return nil, fmt.Errorf("GeoIP source returned HTTP %d", response.StatusCode)
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, maxDatabaseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read GeoIP source: %w", err)
	}
	if len(data) == 0 || len(data) > maxDatabaseBytes {
		return nil, errors.New("GeoIP source size is invalid")
	}
	return data, nil
}

func (manager *Manager) replaceFile(database Database, data []byte) error {
	path := manager.path(database)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("existing GeoIP database path is not a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect GeoIP database path: %w", err)
	}
	temporary, err := os.CreateTemp(manager.directory, ".geoip-database-*.tmp")
	if err != nil {
		return fmt.Errorf("create GeoIP temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure GeoIP temporary file: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write GeoIP database: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync GeoIP database: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close GeoIP database: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace GeoIP database: %w", err)
	}
	if err := syncDirectory(manager.directory); err != nil {
		return err
	}
	return nil
}

func (manager *Manager) reloadDatabase(database Database) error {
	reader, err := manager.openDatabase(database)
	if err != nil {
		return err
	}
	manager.mu.Lock()
	old := manager.readers[database]
	manager.readers[database] = reader
	manager.mu.Unlock()
	if old != nil {
		if err := old.Close(); err != nil {
			return fmt.Errorf("close previous GeoIP database: %w", err)
		}
	}
	return nil
}

func (manager *Manager) writeMarker(database Database, updatedAt time.Time) error {
	if databaseID(database) == "" {
		return fmt.Errorf("unknown GeoIP database %q", database)
	}
	temporary, err := os.CreateTemp(manager.directory, ".geoip-marker-*.tmp")
	if err != nil {
		return fmt.Errorf("create GeoIP marker: %w", err)
	}
	path := temporary.Name()
	defer func() { _ = os.Remove(path) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := fmt.Fprintln(temporary, updatedAt.UTC().Format(time.RFC3339)); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(path, manager.markerPath(database)); err != nil {
		return fmt.Errorf("replace GeoIP update marker: %w", err)
	}
	return syncDirectory(manager.directory)
}

func syncDirectory(directory string) error {
	file, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open GeoIP data directory: %w", err)
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if syncErr != nil {
		syncErr = fmt.Errorf("sync GeoIP data directory: %w", syncErr)
	}
	if closeErr != nil {
		closeErr = fmt.Errorf("close GeoIP data directory: %w", closeErr)
	}
	return errors.Join(syncErr, closeErr)
}

// LookupCountry returns a country code only when the IP is public and the
// Country database contains a record. Missing data and lookup errors are
// reported so callers can fail open for GeoIP and continue normal auth checks.
func (manager *Manager) LookupCountry(ip net.IP) (string, bool, error) {
	address, ok := normalizedPublicIP(ip)
	if !ok {
		return "", false, nil
	}
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	reader := manager.readers[CountryDatabase]
	if reader == nil {
		return "", false, ErrDatabaseUnavailable
	}
	var raw countryRecord
	if err := reader.Lookup(net.IP(address.AsSlice()), &raw); err != nil {
		return "", false, fmt.Errorf("lookup GeoIP country: %w", err)
	}
	code := strings.ToUpper(strings.TrimSpace(raw.Country.ISOCode))
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return "", false, nil
	}
	return code, true, nil
}

// Lookup returns all available records for a public IP. A missing optional
// database yields a partial result; country policy must use LookupCountry.
func (manager *Manager) Lookup(ip net.IP) (Record, error) {
	address, ok := normalizedPublicIP(ip)
	if !ok {
		return Record{}, nil
	}
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	result := Record{}
	if reader := manager.readers[CountryDatabase]; reader != nil {
		var raw countryRecord
		if err := reader.Lookup(net.IP(address.AsSlice()), &raw); err != nil {
			return result, fmt.Errorf("lookup GeoIP country: %w", err)
		}
		result.CountryCode = strings.ToUpper(strings.TrimSpace(raw.Country.ISOCode))
	}
	if reader := manager.readers[ASNDatabase]; reader != nil {
		var raw asnRecord
		if err := reader.Lookup(net.IP(address.AsSlice()), &raw); err != nil {
			return result, fmt.Errorf("lookup GeoIP ASN: %w", err)
		}
		result.ASN, result.ASOrganization = raw.Number, raw.Organization
	}
	cityDB := CityIPv4Database
	if address.Is6() {
		cityDB = CityIPv6Database
	}
	if reader := manager.readers[cityDB]; reader != nil {
		var raw cityRecord
		if err := reader.Lookup(net.IP(address.AsSlice()), &raw); err != nil {
			return result, fmt.Errorf("lookup GeoIP city: %w", err)
		}
		result.City = raw.City
		if result.CountryCode == "" {
			result.CountryCode = strings.ToUpper(strings.TrimSpace(raw.CountryCode))
		}
		result.State1, result.State2, result.Postcode = raw.State1, raw.State2, raw.Postcode
		result.Latitude, result.Longitude, result.Timezone = raw.Latitude, raw.Longitude, raw.Timezone
	}
	return result, nil
}

func normalizedPublicIP(ip net.IP) (netip.Addr, bool) {
	if ip == nil {
		return netip.Addr{}, false
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	address = address.Unmap()
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() {
		return netip.Addr{}, false
	}
	return address, true
}

// CountryBlocked applies deny-only country policy. An allow list takes
// precedence over deny; an unknown country fails open and never grants access.
func CountryBlocked(country string, allowCountries, denyCountries []string) bool {
	country = strings.ToUpper(strings.TrimSpace(country))
	if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
		return false
	}
	if len(allowCountries) > 0 {
		return !countryIn(country, allowCountries)
	}
	return countryIn(country, denyCountries)
}

func countryIn(country string, countries []string) bool {
	for _, candidate := range countries {
		if strings.ToUpper(strings.TrimSpace(candidate)) == country {
			return true
		}
	}
	return false
}

// Status reports current database availability and the common marker age.
func (manager *Manager) Status() []Status {
	manager.mu.Lock()
	now := manager.now().UTC()
	result := make([]Status, 0, len(databases))
	var outdated []Status
	for _, database := range databases {
		status := manager.statuses[database]
		status.Stale = status.UpdatedAt.IsZero() || now.Sub(status.UpdatedAt) > StaleAfter
		status.Degraded = status.Error != "" || !status.Available || status.Stale
		manager.statuses[database] = status
		if manager.markOutdatedLocked(database, status) {
			outdated = append(outdated, status)
		}
		result = append(result, status)
	}
	manager.mu.Unlock()
	for _, status := range outdated {
		manager.logf("WARN: GeoIP database outdated database=%s updated_at=%q", databaseID(status.Database), status.UpdatedAt.Format(time.RFC3339))
	}
	return result
}

func (manager *Manager) DatabaseInfo() ([]DatabaseInfo, error) {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	result := make([]DatabaseInfo, 0, len(databases))
	for _, database := range databases {
		reader := manager.readers[database]
		if reader == nil {
			continue
		}
		info, err := os.Stat(manager.path(database))
		if err != nil {
			return nil, fmt.Errorf("stat GeoIP database %s: %w", database, err)
		}
		metadata := reader.Metadata
		result = append(result, DatabaseInfo{
			File:         string(database),
			DatabaseType: metadata.DatabaseType,
			BuildEpoch:   metadata.BuildEpoch,
			Size:         info.Size(),
		})
	}
	return result, nil
}

func (manager *Manager) logOutdatedLocked(database Database, status Status) {
	if manager.markOutdatedLocked(database, status) {
		manager.logf("WARN: GeoIP database outdated database=%s updated_at=%q", databaseID(database), status.UpdatedAt.Format(time.RFC3339))
	}
}

func (manager *Manager) markOutdatedLocked(database Database, status Status) bool {
	if !status.Stale {
		delete(manager.staleLogged, database)
		return false
	}
	if manager.staleLogged[database] {
		return false
	}
	manager.staleLogged[database] = true
	return true
}

// Close closes all loaded MMDB readers.
func (manager *Manager) Close() error {
	manager.updateMu.Lock()
	defer manager.updateMu.Unlock()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	var closeErr error
	for database, reader := range manager.readers {
		closeErr = errors.Join(closeErr, reader.Close())
		delete(manager.readers, database)
	}
	return closeErr
}
