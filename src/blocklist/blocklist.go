// Package blocklist loads and updates independent IP and domain blocklists.
package blocklist

import (
	"bufio"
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
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	FreshAfter        = 72 * time.Hour
	UpdateInterval    = time.Hour
	BuiltInID         = "firehol_level1"
	BuiltInURL        = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
	maxSourceBytes    = 32 << 20
	lastUpdatedSuffix = ".last_updated"
)

var (
	ErrInvalidSource = errors.New("invalid blocklist source")
	idPattern        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	trustedRanges    = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}
)

type Type string
type Format string

const (
	IPType     Type = "ip"
	DomainType Type = "domain"
)

const (
	AutoFormat  Format = "auto"
	PlainFormat Format = "plain"
	CIDRFormat  Format = "cidr"
	HostsFormat Format = "hosts"
)

type Source struct {
	ID      string `yaml:"id" json:"id"`
	Type    Type   `yaml:"type" json:"type"`
	Format  Format `yaml:"format" json:"format"`
	URL     string `yaml:"url" json:"url"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

type Options struct {
	Client          *http.Client
	Now             func() time.Time
	RetryDelay      time.Duration
	Logf            func(string, ...any)
	TrustedPrefixes []netip.Prefix
}

type Status struct {
	ID        string    `json:"id"`
	Type      Type      `json:"type"`
	Enabled   bool      `json:"enabled"`
	Available bool      `json:"available"`
	Stale     bool      `json:"stale"`
	Degraded  bool      `json:"degraded"`
	Count     int       `json:"count"`
	Skipped   int       `json:"skipped"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
	Error     string    `json:"-"`
}

type parsedList struct {
	prefixes []netip.Prefix
	domains  []string
	status   Status
}

type Manager struct {
	mu          sync.RWMutex
	updateMu    sync.Mutex
	directory   string
	client      *http.Client
	now         func() time.Time
	retry       time.Duration
	logf        func(string, ...any)
	trusted     []netip.Prefix
	sources     map[string]Source
	data        map[string]parsedList
	lastAttempt map[string]time.Time
}

// NewManager opens any valid saved lists and stays available if sources are
// absent or invalid. The built-in FireHOL source is always enabled.
func NewManager(directory string, extra []Source, options Options) (*Manager, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, errors.New("blocklist directory is required")
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return nil, fmt.Errorf("resolve blocklist directory: %w", err)
	}
	if err := os.MkdirAll(absolute, 0700); err != nil {
		return nil, fmt.Errorf("create blocklist directory: %w", err)
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		if err != nil {
			return nil, fmt.Errorf("inspect blocklist directory: %w", err)
		}
		return nil, errors.New("blocklist path must be a real directory")
	}
	if err := os.Chmod(absolute, 0700); err != nil {
		return nil, fmt.Errorf("secure blocklist directory: %w", err)
	}
	if options.Client == nil {
		options.Client = &http.Client{Timeout: 45 * time.Second, CheckRedirect: httpsRedirect}
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.RetryDelay < 0 {
		return nil, errors.New("blocklist retry delay cannot be negative")
	}
	if options.RetryDelay == 0 {
		options.RetryDelay = time.Second
	}
	if options.Logf == nil {
		options.Logf = log.Printf
	}
	manager := &Manager{
		directory: absolute, client: options.Client, now: options.Now, retry: options.RetryDelay, logf: options.Logf,
		trusted: append(append([]netip.Prefix(nil), trustedRanges...), options.TrustedPrefixes...),
		sources: map[string]Source{BuiltInID: {ID: BuiltInID, Type: IPType, Format: PlainFormat, URL: BuiltInURL, Enabled: true}},
		data:    make(map[string]parsedList), lastAttempt: make(map[string]time.Time),
	}
	for index, source := range extra {
		if err := validateSource(source); err != nil {
			manager.logf("WARN: blocklist source %d is invalid and was skipped: %v", index, err)
			continue
		}
		if _, exists := manager.sources[source.ID]; exists {
			manager.logf("WARN: duplicate blocklist source %q was skipped", source.ID)
			continue
		}
		manager.sources[source.ID] = source
	}
	manager.loadSaved()
	return manager, nil
}

func validateSource(source Source) error {
	if source.ID == BuiltInID || !idPattern.MatchString(source.ID) {
		return fmt.Errorf("%w: id must match [a-z0-9][a-z0-9_-]{0,63} and not be %s", ErrInvalidSource, BuiltInID)
	}
	if source.Type != IPType && source.Type != DomainType {
		return fmt.Errorf("%w: type must be ip or domain", ErrInvalidSource)
	}
	if source.Format == "" {
		source.Format = AutoFormat
	}
	if source.Format != AutoFormat && source.Format != PlainFormat && source.Format != CIDRFormat && source.Format != HostsFormat {
		return fmt.Errorf("%w: format must be auto, plain, cidr, or hosts", ErrInvalidSource)
	}
	if (source.Format == CIDRFormat || source.Format == HostsFormat) && source.Type != IPType {
		return fmt.Errorf("%w: %s format requires type ip", ErrInvalidSource, source.Format)
	}
	parsed, err := url.ParseRequestURI(source.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("%w: source URL must be an HTTPS URL without userinfo or fragment", ErrInvalidSource)
	}
	return nil
}

func httpsRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 5 || request.URL.Scheme != "https" {
		return errors.New("blocklist redirect is not HTTPS or exceeded the redirect limit")
	}
	return nil
}

func (manager *Manager) path(id string) string { return filepath.Join(manager.directory, id+".txt") }
func (manager *Manager) markerPath(id string) string {
	return filepath.Join(manager.directory, id+lastUpdatedSuffix)
}

func (manager *Manager) loadSaved() {
	for _, source := range manager.Sources() {
		status := Status{ID: source.ID, Type: source.Type, Enabled: source.Enabled}
		if !source.Enabled {
			manager.data[source.ID] = parsedList{status: status}
			continue
		}
		updatedAt, markerErr := manager.readMarker(source.ID)
		status.UpdatedAt = updatedAt
		status.Stale = markerErr != nil || manager.now().UTC().Sub(updatedAt) > FreshAfter
		path := manager.path(source.ID)
		info, err := os.Lstat(path)
		if err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
			err = errors.New("saved blocklist must be a regular non-symlink file")
		}
		var data []byte
		if err == nil {
			data, err = os.ReadFile(path)
		}
		if err == nil {
			var parsed parsedList
			parsed, err = parseWithTrusted(source, data, manager.trusted)
			if err == nil {
				status.Available = true
				status.Count, status.Skipped = parsed.status.Count, parsed.status.Skipped
				status.Degraded = status.Stale
				parsed.status = status
				manager.data[source.ID] = parsed
				continue
			}
		}
		status.Degraded = true
		if errors.Is(err, os.ErrNotExist) {
			status.Error = "blocklist has not been downloaded"
		} else if err != nil {
			status.Error = err.Error()
		}
		manager.data[source.ID] = parsedList{status: status}
	}
}

// Sources returns a stable, defensive copy of built-in and configured sources.
func (manager *Manager) Sources() []Source {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	return manager.sourcesLocked()
}

// Reconfigure replaces operator-authored sources after a configuration reload.
// It reloads only already-saved files and leaves fetching to the scheduler.
func (manager *Manager) Reconfigure(extra []Source) {
	manager.updateMu.Lock()
	defer manager.updateMu.Unlock()
	sources := map[string]Source{BuiltInID: {ID: BuiltInID, Type: IPType, Format: PlainFormat, URL: BuiltInURL, Enabled: true}}
	for index, source := range extra {
		if err := validateSource(source); err != nil {
			manager.logf("WARN: blocklist source %d is invalid and was skipped: %v", index, err)
			continue
		}
		if _, exists := sources[source.ID]; exists {
			manager.logf("WARN: duplicate blocklist source %q was skipped", source.ID)
			continue
		}
		sources[source.ID] = source
	}
	manager.mu.Lock()
	manager.sources = sources
	manager.data = make(map[string]parsedList, len(sources))
	manager.lastAttempt = make(map[string]time.Time)
	manager.mu.Unlock()
	manager.loadSaved()
}

func (manager *Manager) sourcesLocked() []Source {
	result := make([]Source, 0, len(manager.sources))
	for _, source := range manager.sources {
		result = append(result, source)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

// Update refreshes each enabled source independently; one failure cannot
// prevent another source from updating or make server startup fail.
func (manager *Manager) Update(ctx context.Context) []Status {
	return manager.UpdateForce(ctx, false)
}

// UpdateForce refreshes each enabled source independently. Force bypasses the
// per-source one-hour attempt interval but never bypasses validation.
func (manager *Manager) UpdateForce(ctx context.Context, force bool) []Status {
	manager.updateMu.Lock()
	defer manager.updateMu.Unlock()
	for _, source := range manager.Sources() {
		if !source.Enabled {
			continue
		}
		now := manager.now().UTC()
		manager.mu.Lock()
		last := manager.lastAttempt[source.ID]
		if last.IsZero() {
			last = manager.data[source.ID].status.UpdatedAt
		}
		if !force && !last.IsZero() && now.Sub(last) < UpdateInterval {
			manager.mu.Unlock()
			continue
		}
		manager.lastAttempt[source.ID] = now
		manager.mu.Unlock()
		status := manager.updateSource(ctx, source)
		manager.mu.Lock()
		current := manager.data[source.ID]
		current.status = status
		manager.data[source.ID] = current
		manager.mu.Unlock()
	}
	return manager.Status()
}

func (manager *Manager) updateSource(ctx context.Context, source Source) Status {
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(manager.retry):
			case <-ctx.Done():
				return manager.failed(source.ID, ctx.Err())
			}
		}
		data, err := manager.download(ctx, source.URL)
		if err != nil {
			if attempt == 0 && retryableDownload(err) {
				continue
			}
			return manager.failed(source.ID, err)
		}
		parsed, err := parseWithTrusted(source, data, manager.trusted)
		if err != nil {
			return manager.failed(source.ID, err)
		}
		if err := manager.replace(source.ID, data); err != nil {
			return manager.failed(source.ID, err)
		}
		updated := manager.now().UTC()
		var status Status
		if err := manager.writeMarker(source.ID, updated); err != nil {
			manager.logf("WARN: blocklist %s updated but freshness marker could not be saved: %v", source.ID, err)
			status = Status{ID: source.ID, Type: source.Type, Enabled: true, Available: true, Degraded: true, Count: parsed.status.Count, Skipped: parsed.status.Skipped, Error: "freshness marker write failed"}
		} else {
			status = Status{ID: source.ID, Type: source.Type, Enabled: true, Available: true, Count: parsed.status.Count, Skipped: parsed.status.Skipped, UpdatedAt: updated}
		}
		parsed.status = status
		manager.mu.Lock()
		manager.data[source.ID] = parsed
		manager.mu.Unlock()
		return status
	}
	return manager.failed(source.ID, errors.New("blocklist source retry exhausted"))
}

type downloadError struct{ err error }

func (err downloadError) Error() string { return err.err.Error() }
func (err downloadError) Unwrap() error { return err.err }
func retryableDownload(err error) bool  { var target downloadError; return errors.As(err, &target) }

func (manager *Manager) download(ctx context.Context, source string) (data []byte, returnErr error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, fmt.Errorf("create blocklist request: %w", err)
	}
	response, err := manager.client.Do(request)
	if err != nil {
		return nil, downloadError{err: fmt.Errorf("download blocklist source: %w", err)}
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close blocklist response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return nil, fmt.Errorf("blocklist source returned HTTP %d", response.StatusCode)
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, maxSourceBytes+1))
	if err != nil {
		return nil, downloadError{err: fmt.Errorf("read blocklist source: %w", err)}
	}
	if len(data) == 0 || len(data) > maxSourceBytes {
		return nil, fmt.Errorf("blocklist source size is invalid")
	}
	return data, nil
}

func (manager *Manager) failed(id string, cause error) Status {
	manager.mu.RLock()
	current := manager.data[id]
	manager.mu.RUnlock()
	current.status.Degraded = true
	current.status.Error = cause.Error()
	if updatedAt, err := manager.readMarker(id); err == nil {
		current.status.UpdatedAt = updatedAt
		current.status.Stale = manager.now().UTC().Sub(updatedAt) > FreshAfter
	}
	manager.logf("WARN: blocklist %s update failed; keeping the last valid copy when available", id)
	return current.status
}

func parse(source Source, data []byte) (parsedList, error) {
	return parseWithTrusted(source, data, trustedRanges)
}

func parseWithTrusted(source Source, data []byte, trusted []netip.Prefix) (parsedList, error) {
	if source.Format == "" {
		source.Format = AutoFormat
	}
	parsed := parsedList{status: Status{ID: source.ID, Type: source.Type, Enabled: source.Enabled}}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	seenIP := make(map[netip.Prefix]bool)
	seenDomain := make(map[string]bool)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		layout := source.Format
		if layout == AutoFormat {
			if source.Type == IPType && len(fields) > 1 {
				layout = HostsFormat
			} else {
				layout = PlainFormat
			}
		}
		if layout == HostsFormat {
			if source.Type != IPType || len(fields) < 2 {
				parsed.status.Skipped++
				continue
			}
			line = fields[0]
		} else {
			line = fields[0]
		}
		if line == "" {
			continue
		}
		switch source.Type {
		case IPType:
			if layout == CIDRFormat && !strings.Contains(line, "/") {
				parsed.status.Skipped++
				continue
			}
			prefix, err := parsePrefix(line)
			if err != nil || overlapsTrusted(prefix, trusted) || seenIP[prefix] {
				parsed.status.Skipped++
				continue
			}
			seenIP[prefix] = true
			parsed.prefixes = append(parsed.prefixes, prefix)
		case DomainType:
			domain, err := normalizeDomain(line, true)
			if err != nil || seenDomain[domain] {
				parsed.status.Skipped++
				continue
			}
			seenDomain[domain] = true
			parsed.domains = append(parsed.domains, domain)
		default:
			return parsed, fmt.Errorf("unsupported blocklist type %q", source.Type)
		}
	}
	if err := scanner.Err(); err != nil {
		return parsed, fmt.Errorf("read blocklist lines: %w", err)
	}
	parsed.status.Count = len(parsed.prefixes) + len(parsed.domains)
	if parsed.status.Count == 0 {
		return parsed, errors.New("blocklist source contains no valid entries")
	}
	return parsed, nil
}

func parsePrefix(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4In6() {
			address := prefix.Addr().Unmap()
			bits := prefix.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, errors.New("invalid mapped IPv4 prefix")
			}
			return netip.PrefixFrom(address, bits).Masked(), nil
		}
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(address.Unmap(), address.Unmap().BitLen()), nil
}

func overlapsTrusted(prefix netip.Prefix, trustedRanges []netip.Prefix) bool {
	for _, trusted := range trustedRanges {
		if prefix.Addr().Is4() != trusted.Addr().Is4() {
			continue
		}
		if prefix.Contains(trusted.Addr()) || trusted.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// ListenSubnet returns the trusted proxy subnet for a configured IP listener.
func ListenSubnet(address string) []netip.Prefix {
	address = strings.TrimSpace(strings.Trim(address, "[]"))
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return nil
	}
	ip = ip.Unmap()
	bits := 64
	if ip.Is4() {
		bits = 24
	}
	return []netip.Prefix{netip.PrefixFrom(ip, bits).Masked()}
}

// MatchIP reports whether an address matches any loaded enabled IP source.
func (manager *Manager) MatchIP(ip netip.Addr) (string, bool) {
	if !ip.IsValid() {
		return "", false
	}
	ip = ip.Unmap()
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	for _, source := range manager.sourcesLocked() {
		if !source.Enabled || source.Type != IPType {
			continue
		}
		for _, prefix := range manager.data[source.ID].prefixes {
			if prefix.Contains(ip) {
				return source.ID, true
			}
		}
	}
	return "", false
}

// MatchDomain normalizes a host, URL or email address and matches only exact
// host entries and wildcard subdomains at DNS label boundaries.
func (manager *Manager) MatchDomain(value string) (string, bool) {
	host, err := normalizeDomain(value, false)
	if err != nil {
		return "", false
	}
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	for _, source := range manager.sourcesLocked() {
		if !source.Enabled || source.Type != DomainType {
			continue
		}
		for _, blocked := range manager.data[source.ID].domains {
			if blocked == host || strings.HasPrefix(blocked, "*.") && strings.HasSuffix(host, blocked[1:]) && host != strings.TrimPrefix(blocked, "*.") {
				return source.ID, true
			}
		}
	}
	return "", false
}

func normalizeDomain(value string, allowWildcard bool) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("empty domain")
	}
	if strings.Contains(value, "@") && !strings.Contains(value, "://") {
		at := strings.LastIndex(value, "@")
		value = value[at+1:]
	}
	wildcard := strings.HasPrefix(value, "*.")
	if wildcard {
		if !allowWildcard {
			return "", errors.New("wildcard is not a request host")
		}
		value = strings.TrimPrefix(value, "*.")
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Host == "" {
			return "", errors.New("invalid URL host")
		}
		value = parsed.Host
	} else if parsed, err := url.Parse("//" + value); err == nil && parsed.Host != "" {
		value = parsed.Host
	}
	if strings.Contains(value, "@") {
		parsed, err := url.Parse("//" + value)
		if err == nil && parsed.Host != "" {
			value = parsed.Host
		}
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = strings.Trim(value, "[]")
	}
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if _, err := netip.ParseAddr(value); err == nil {
		return "", errors.New("IP literals are not domain blocklist targets")
	}
	value, err := idna.Lookup.ToASCII(value)
	if err != nil || len(value) == 0 || len(value) > 253 {
		return "", errors.New("invalid IDNA hostname")
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid hostname label")
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return "", errors.New("invalid hostname character")
			}
		}
	}
	if wildcard {
		if _, err := publicsuffix.EffectiveTLDPlusOne(value); err != nil {
			return "", errors.New("wildcard cannot target a public suffix")
		}
		return "*." + value, nil
	}
	return value, nil
}

func (manager *Manager) replace(id string, data []byte) (returnErr error) {
	path := manager.path(id)
	if info, err := os.Lstat(path); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return errors.New("existing blocklist path is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect blocklist path: %w", err)
	}
	file, err := os.CreateTemp(manager.directory, ".blocklist-*.tmp")
	if err != nil {
		return fmt.Errorf("create blocklist temporary file: %w", err)
	}
	temporary := file.Name()
	defer func() {
		if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove blocklist temporary file: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("atomically replace blocklist: %w", err)
	}
	return syncDirectory(manager.directory)
}

func (manager *Manager) writeMarker(id string, updated time.Time) (returnErr error) {
	file, err := os.CreateTemp(manager.directory, ".blocklist-marker-*.tmp")
	if err != nil {
		return err
	}
	path := file.Name()
	defer func() {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary blocklist marker: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := fmt.Fprintln(file, updated.UTC().Format(time.RFC3339)); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(path, manager.markerPath(id)); err != nil {
		return fmt.Errorf("replace blocklist freshness marker: %w", err)
	}
	return syncDirectory(manager.directory)
}

func (manager *Manager) readMarker(id string) (time.Time, error) {
	info, err := os.Lstat(manager.markerPath(id))
	if err != nil {
		return time.Time{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return time.Time{}, errors.New("blocklist marker must be a regular non-symlink file")
	}
	data, err := os.ReadFile(manager.markerPath(id))
	if err != nil {
		return time.Time{}, err
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return time.Time{}, errors.New("invalid blocklist freshness marker")
	}
	return updated.UTC(), nil
}

// Close clears the in-memory entries after request processing has stopped.
func (manager *Manager) Close() error {
	manager.updateMu.Lock()
	defer manager.updateMu.Unlock()
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.data = make(map[string]parsedList)
	return nil
}

// Status returns stable status snapshots and evaluates freshness on every call.
func (manager *Manager) Status() []Status {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	result := make([]Status, 0, len(manager.sources))
	for _, source := range manager.sourcesLocked() {
		status := manager.data[source.ID].status
		if !source.Enabled {
			result = append(result, status)
			continue
		}
		if updated, err := manager.readMarker(source.ID); err == nil {
			status.UpdatedAt = updated
			status.Stale = manager.now().UTC().Sub(updated) > FreshAfter
			status.Degraded = status.Degraded || status.Stale
		} else {
			status.Stale = true
			status.Degraded = true
		}
		manager.data[source.ID] = parsedList{prefixes: manager.data[source.ID].prefixes, domains: manager.data[source.ID].domains, status: status}
		result = append(result, status)
	}
	return result
}
