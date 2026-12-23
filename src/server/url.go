package server

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apimgr/wordList/src/config"
	"golang.org/x/net/publicsuffix"
)

var alwaysTrustedProxyRanges = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
}

var publicInterfaceIPs = struct {
	sync.RWMutex
	ipv4 string
	ipv6 string
}{}

type urlResolverSettings struct {
	server        config.ServerSectionConfig
	startupProto  string
	startupHost   string
	startupPort   string
	startupPrefix string
}

var urlResolver atomic.Pointer[urlResolverSettings]

type trustedProxyDNSRecord struct {
	addresses map[netip.Addr]struct{}
	expires   time.Time
}

type urlOriginOverride struct {
	proto   string
	host    string
	port    string
	baseURL string
}

type urlOriginOverrideKey struct{}

var trustedProxyDNSCache = struct {
	sync.Mutex
	records map[string]trustedProxyDNSRecord
}{records: make(map[string]trustedProxyDNSRecord)}

var learnedDomains = struct {
	sync.Mutex
	samples  map[string]map[string][]time.Time
	base     string
	wildcard string
	proto    string
	lastHost string
	window   time.Duration
	minimum  int
}{samples: make(map[string]map[string][]time.Time)}

var lookupTrustedProxyDNS = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

var (
	containerRuntimeOnce sync.Once
	containerRuntime     bool
)

func publicBaseURL(r *http.Request) string {
	return BuildURL(r, "")
}

// GetURLVars resolves the request origin from configured settings and validated request context.
func GetURLVars(r *http.Request) (proto, fqdn, port string) {
	return getURLVars(urlResolver.Load(), r)
}

func getURLVars(settings *urlResolverSettings, r *http.Request) (proto, fqdn, port string) {
	cfg := &config.ServerConfig{}
	if settings != nil {
		cfg.Server = settings.server
	}
	proto, fqdn, port = resolvedURLParts(cfg, r)
	if proto == "http" && port == "80" || proto == "https" && port == "443" {
		port = ""
	}
	return proto, fqdn, port
}

// BuildURL constructs an absolute URL from the configured resolver and request context.
func BuildURL(r *http.Request, path string) string {
	settings := urlResolver.Load()
	proto, host, port := getURLVars(settings, r)
	if host == "" {
		return ""
	}
	cfg := &config.ServerConfig{}
	if settings != nil {
		cfg.Server = settings.server
	}
	if prefix := baseURLPrefix(cfg, r); prefix != "" {
		path = strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(path, "/")
		if path == prefix+"/" {
			path = prefix
		}
	}
	if port != "" && (proto == "https" && port != "443" || proto == "http" && port != "80") {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return proto + "://" + host + path
}

// ConfigureURLResolver atomically publishes the effective URL settings.
func ConfigureURLResolver(cfg *config.ServerConfig) {
	if cfg == nil {
		cfg = &config.ServerConfig{}
	}
	serverSettings := cfg.Server
	serverSettings.TrustedProxies.Additional = append([]string(nil), cfg.Server.TrustedProxies.Additional...)
	domains := configuredDomains()
	proto := "http"
	host := firstFQDNDomain(domains)
	if host != "" && (cfg.Server.SSL.Enabled || cfg.Server.SSL.LetsEncrypt.Enabled) {
		proto = "https"
	}
	urlResolver.Store(&urlResolverSettings{
		server:        serverSettings,
		startupProto:  proto,
		startupHost:   host,
		startupPort:   validPort(cfg.Server.Port),
		startupPrefix: normalizeBasePath(cfg.Server.BaseURL),
	})
}

// BuildStartupURL constructs an absolute URL from configured settings only.
// It returns false when no safe origin can be resolved.
func BuildStartupURL(path string) (string, bool) {
	settings := urlResolver.Load()
	if settings == nil || settings.startupHost == "" {
		return "", false
	}
	host := settings.startupHost
	if strings.EqualFold(host, "localhost") {
		return "", false
	}
	if address, err := netip.ParseAddr(host); err == nil && (address.IsLoopback() || address.IsUnspecified()) {
		return "", false
	}
	if settings.startupPrefix != "" {
		path = strings.TrimRight(settings.startupPrefix, "/") + "/" + strings.TrimLeft(path, "/")
		if path == settings.startupPrefix+"/" {
			path = settings.startupPrefix
		}
	}
	if settings.startupPort != "" && (settings.startupProto == "https" && settings.startupPort != "443" || settings.startupProto == "http" && settings.startupPort != "80") {
		host = net.JoinHostPort(host, settings.startupPort)
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return settings.startupProto + "://" + host + path, true
}

func resolvedURLParts(cfg *config.ServerConfig, r *http.Request) (string, string, string) {
	if cfg == nil {
		cfg = &config.ServerConfig{}
	}
	if r != nil {
		if override, ok := r.Context().Value(urlOriginOverrideKey{}).(urlOriginOverride); ok {
			return override.proto, override.host, override.port
		}
	}
	configureDomainLearning(cfg.Server.URLDetection)
	if IsTorRequest(r) {
		manager := torManager()
		if manager != nil {
			return "http", manager.OnionAddress(), "80"
		}
	}
	if IsI2PRequest(r) {
		manager := i2pManager()
		if manager != nil {
			state := manager.Snapshot()
			port := strconv.Itoa(state.VirtualPort)
			if port == "0" || port == "80" {
				port = "80"
			}
			return "http", manager.EepsiteAddress(), port
		}
	}
	trusted := isTrustedProxy(cfg, r)
	domainList := configuredDomains()
	requestHost, requestPort := "", ""
	if r != nil {
		requestHost, requestPort = parseURLHost(r.Host)
	}

	proto := "http"
	if r != nil && r.TLS != nil {
		proto = "https"
	}
	if trusted && r != nil {
		for _, candidate := range []string{strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))), forwardedSSLProto(r.Header.Get("X-Forwarded-Ssl")), strings.ToLower(strings.TrimSpace(r.Header.Get("X-Url-Scheme")))} {
			if candidate == "http" || candidate == "https" {
				proto = candidate
				break
			}
		}
	}
	if trusted && cfg.Server.URLDetection.Learning && cfg.Server.URLDetection.LiveReload {
		observeLearnedProto(proto, cfg.Server.URLDetection.LogChanges)
	}

	host, forwardedHostPort := "", ""
	if trusted && r != nil {
		for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if candidate, candidatePort := parseURLHost(r.Header.Get(header)); validURLHost(candidate) {
				if host != "" && candidate != host {
					log.Printf("conflicting trusted reverse proxy host headers; using priority order")
				}
				if host != "" {
					continue
				}
				host, forwardedHostPort = candidate, candidatePort
			}
		}
		if host != "" && cfg.Server.URLDetection.Learning && cfg.Server.URLDetection.LiveReload {
			observeLearnedDomain(host, domainList, cfg.Server.URLDetection)
		}
	}
	if host == "" && validURLHost(requestHost) && hostAllowed(requestHost, domainList) {
		host = requestHost
	}
	if host == "" && len(domainList) > 0 {
		host = firstFQDNDomain(domainList)
	}
	if host == "" {
		for _, candidate := range []string{hostname(), os.Getenv("HOSTNAME")} {
			if validSystemHostname(candidate) {
				host = candidate
				break
			}
		}
	}
	if host == "" {
		host = firstPublicInterfaceIP()
	}
	port := ""
	if trusted && r != nil {
		port = validPort(r.Header.Get("X-Forwarded-Port"))
	}
	if port == "" {
		port = requestPort
	}
	if port == "" {
		port = forwardedHostPort
	}
	if port == "" {
		port = validPort(cfg.Server.Port)
	}
	if port == "" {
		if proto == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return proto, host, port
}

func forwardedBasePath(r *http.Request, trusted bool) string {
	if r == nil || !trusted {
		return ""
	}
	for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
		value := strings.TrimSpace(r.Header.Get(header))
		if value == "" {
			continue
		}
		if strings.ContainsAny(value, "\\?#%\r\n") || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
			continue
		}
		valid := true
		for _, segment := range strings.Split(value, "/") {
			if segment == "." || segment == ".." {
				valid = false
				break
			}
		}
		if valid {
			return normalizeBasePath(value)
		}
	}
	return ""
}

func baseURLPrefix(cfg *config.ServerConfig, r *http.Request) string {
	if prefix := forwardedBasePath(r, isTrustedProxy(cfg, r)); prefix != "" {
		return prefix
	}
	if r != nil {
		if override, ok := r.Context().Value(urlOriginOverrideKey{}).(urlOriginOverride); ok && override.baseURL != "" {
			return normalizeBasePath(override.baseURL)
		}
	}
	if cfg == nil {
		return ""
	}
	return normalizeBasePath(cfg.Server.BaseURL)
}

func normalizeBasePath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" {
		return ""
	}
	if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "\\?#%\r\n") || strings.HasPrefix(value, "//") {
		return ""
	}
	trimmed := strings.Trim(value, "/")
	for _, segment := range strings.Split(trimmed, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return ""
		}
	}
	return "/" + trimmed
}

func relativePath(prefix, value string) string {
	if strings.HasPrefix(value, "//") {
		return ""
	}
	if strings.HasPrefix(value, "/static/") && !strings.Contains(value, "?") {
		value += "?v=" + buildAssetStamp()
	}
	if !strings.HasPrefix(value, "/") {
		return value
	}
	return normalizeBasePath(prefix) + value
}

func assetURL(prefix, value string) string {
	if strings.HasPrefix(value, "//") {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/static/") {
		return relativePath(prefix, value)
	}
	query := parsed.Query()
	query.Set("v", buildAssetStamp())
	parsed.RawQuery = query.Encode()
	return relativePath(prefix, parsed.String())
}

func buildAssetStamp() string {
	stamp := serverVersion
	if stamp == "" {
		stamp = "devel"
	}
	if buildCommit != "" && buildCommit != "N/A" {
		commit := buildCommit
		if len(commit) > 7 {
			commit = commit[:7]
		}
		stamp += "-" + commit
	}
	return stamp
}

func isTrustedProxy(cfg *config.ServerConfig, r *http.Request) bool {
	if r == nil || cfg == nil {
		return false
	}
	addr, ok := remoteAddr(r.RemoteAddr)
	if !ok {
		return false
	}
	for _, prefix := range alwaysTrustedProxyRanges {
		if prefix.Contains(addr) {
			return true
		}
	}
	if isContainerRuntime() {
		if listenAddr, err := netip.ParseAddr(strings.Trim(cfg.Server.Address, "[]")); err == nil && listenAddr.Is4() && !listenAddr.IsUnspecified() {
			if netip.PrefixFrom(listenAddr, 24).Masked().Contains(addr) {
				return true
			}
		}
	}
	for _, value := range cfg.Server.TrustedProxies.Additional {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(value)); err == nil {
			if prefix.Contains(addr) {
				return true
			}
			continue
		}
		if exact, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
			if exact.Unmap() == addr {
				return true
			}
			continue
		}
		if trustedProxyDNSMatch(value, addr) {
			return true
		}
	}
	return false
}

func trustedProxyDNSMatch(value string, addr netip.Addr) bool {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if host == "" {
		return false
	}
	trustedProxyDNSCache.Lock()
	record, ok := trustedProxyDNSCache.records[host]
	trustedProxyDNSCache.Unlock()
	if !ok || time.Now().After(record.expires) {
		refreshTrustedProxyDNS(host)
		trustedProxyDNSCache.Lock()
		record = trustedProxyDNSCache.records[host]
		trustedProxyDNSCache.Unlock()
	}
	_, ok = record.addresses[addr]
	return ok
}

func refreshTrustedProxyDNS(host string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	resolved, err := lookupTrustedProxyDNS(ctx, host)
	cancel()
	addresses := make(map[netip.Addr]struct{}, len(resolved))
	if err == nil {
		for _, resolvedAddr := range resolved {
			addresses[resolvedAddr.Unmap()] = struct{}{}
		}
	}
	record := trustedProxyDNSRecord{addresses: addresses, expires: time.Now().Add(5 * time.Minute)}
	trustedProxyDNSCache.Lock()
	trustedProxyDNSCache.records[host] = record
	trustedProxyDNSCache.Unlock()
}

func trustedProxyDNSHosts(cfg *config.ServerConfig) []string {
	var hosts []string
	seen := make(map[string]struct{})
	for _, value := range cfg.Server.TrustedProxies.Additional {
		value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
		if value == "" {
			continue
		}
		if _, err := netip.ParsePrefix(value); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(value); err == nil {
			continue
		}
		if _, ok := seen[value]; !ok {
			hosts = append(hosts, value)
			seen[value] = struct{}{}
		}
	}
	return hosts
}

func startTrustedProxyDNSRefresh(cfg *config.ServerConfig, server *http.Server) {
	cfg.ReadLock()
	hosts := trustedProxyDNSHosts(cfg)
	cfg.ReadUnlock()
	for _, host := range hosts {
		refreshTrustedProxyDNS(host)
	}
	stop := make(chan struct{})
	var stopOnce sync.Once
	server.RegisterOnShutdown(func() { stopOnce.Do(func() { close(stop) }) })
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				cfg.ReadLock()
				hosts := trustedProxyDNSHosts(cfg)
				cfg.ReadUnlock()
				for _, host := range hosts {
					refreshTrustedProxyDNS(host)
				}
			case <-stop:
				return
			}
		}
	}()
}

func isContainerRuntime() bool {
	containerRuntimeOnce.Do(detectContainerRuntime)
	return containerRuntime
}

func detectContainerRuntime() {
	if os.Getenv("container") != "" || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		containerRuntime = true
		return
	}
	for _, path := range []string{"/.dockerenv", "/run/.containerenv", "/dev/lxc"} {
		if _, err := os.Stat(path); err == nil {
			containerRuntime = true
			return
		}
	}
	if content, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		value := strings.ToLower(string(content))
		if strings.Contains(value, "docker") || strings.Contains(value, "kubepods") || strings.Contains(value, "lxc") {
			containerRuntime = true
		}
	}
}

func remoteAddr(value string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(value)
	if err != nil {
		host = strings.Trim(value, "[]")
	}
	if i := strings.LastIndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func parseURLHost(value string) (string, string) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\r\n\t /\\@?#") {
		return "", ""
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
			host = strings.Trim(value, "[]")
		} else {
			host = value
		}
		port = ""
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if port != "" && validPort(port) == "" {
		return "", ""
	}
	return host, port
}

func validURLHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "\r\n\t /\\@?#") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsValid()
	}
	if strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".b32.i2p") {
		return true
	}
	if host == "localhost" {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !isLowerAlphaNumeric(char) && char != '-' {
				return false
			}
		}
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

func validSystemHostname(value string) bool {
	host, _ := parseURLHost(value)
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsValid()
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !isLowerAlphaNumeric(char) && char != '-' {
				return false
			}
		}
	}
	return true
}

func isLowerAlphaNumeric(char rune) bool {
	return char >= 'a' && char <= 'z' || char >= '0' && char <= '9'
}

func hostAllowed(host string, domains []string) bool {
	if len(domains) == 0 {
		return true
	}
	for _, domain := range domains {
		if host == domain {
			return true
		}
	}
	if wildcard := GetWildcardDomain(); wildcard != "" {
		base := strings.TrimPrefix(wildcard, "*.")
		return host == base || strings.HasSuffix(host, "."+base)
	}
	return false
}

func configuredDomains() []string {
	var domains []string
	for _, value := range strings.Split(os.Getenv("DOMAIN"), ",") {
		host, _ := parseURLHost(value)
		if validURLHost(host) {
			domains = append(domains, host)
		}
	}
	return domains
}

func fqdnDomains(domains []string) []string {
	result := make([]string, 0, len(domains))
	for _, domain := range domains {
		if !strings.EqualFold(domain, "localhost") {
			result = append(result, domain)
		}
	}
	return result
}

func firstFQDNDomain(domains []string) string {
	for _, domain := range domains {
		if !strings.EqualFold(domain, "localhost") {
			return domain
		}
	}
	return ""
}

func observeLearnedDomain(host string, configured []string, options config.URLDetectionConfig) {
	if len(configured) > 1 {
		learnedDomains.Lock()
		learnedDomains.samples = make(map[string]map[string][]time.Time)
		learnedDomains.base = ""
		learnedDomains.wildcard = ""
		learnedDomains.lastHost = ""
		learnedDomains.window = 0
		learnedDomains.minimum = 0
		learnedDomains.Unlock()
		return
	}
	learnedDomains.Lock()
	previousHost := learnedDomains.lastHost
	learnedDomains.lastHost = host
	learnedDomains.Unlock()
	if previousHost != "" && net.ParseIP(previousHost) != nil && net.ParseIP(host) == nil && options.LogChanges {
		log.Printf("trusted reverse proxy host upgraded from an IP address to a domain")
	}
	base, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || base == "" {
		return
	}
	if len(configured) == 1 {
		configuredBase, baseErr := publicsuffix.EffectiveTLDPlusOne(configured[0])
		if baseErr != nil || configuredBase != base || host == configured[0] || !strings.HasSuffix(host, "."+configured[0]) {
			return
		}
		base = configured[0]
	}
	window, err := time.ParseDuration(options.SampleWindow)
	if err != nil || window <= 0 {
		window = 5 * time.Minute
	}
	minimum := options.MinSamples
	if minimum < 1 {
		minimum = 3
	}
	now := time.Now()
	learnedDomains.Lock()
	learnedDomains.window = window
	learnedDomains.minimum = minimum
	if learnedDomains.base != base {
		previous := learnedDomains.base
		learnedDomains.base = base
		learnedDomains.wildcard = ""
		learnedDomains.samples = make(map[string]map[string][]time.Time)
		if previous != "" && options.LogChanges {
			log.Printf("learned public domain changed from %q to %q", previous, base)
		}
	}
	if learnedDomains.samples[base] == nil {
		learnedDomains.samples[base] = make(map[string][]time.Time)
	}
	cutoff := now.Add(-window)
	for observedHost, samples := range learnedDomains.samples[base] {
		kept := samples[:0]
		for _, sample := range samples {
			if !sample.Before(cutoff) {
				kept = append(kept, sample)
			}
		}
		if len(kept) == 0 {
			delete(learnedDomains.samples[base], observedHost)
		} else {
			learnedDomains.samples[base][observedHost] = kept
		}
	}
	if _, exists := learnedDomains.samples[base][host]; !exists && len(learnedDomains.samples[base]) >= 256 {
		oldestHost := ""
		var oldest time.Time
		for observedHost, samples := range learnedDomains.samples[base] {
			if len(samples) > 0 && (oldest.IsZero() || samples[len(samples)-1].Before(oldest)) {
				oldestHost, oldest = observedHost, samples[len(samples)-1]
			}
		}
		delete(learnedDomains.samples[base], oldestHost)
	}
	learnedDomains.samples[base][host] = append(learnedDomains.samples[base][host], now)
	count, subdomains := 0, 0
	seenApex, seenWWW := false, false
	for observedHost, observed := range learnedDomains.samples[base] {
		count += len(observed)
		if observedHost == base {
			seenApex = true
		} else {
			subdomains++
			if observedHost == "www."+base {
				seenWWW = true
			}
		}
	}
	if count >= minimum && (subdomains >= 2 || seenApex && seenWWW) {
		changed := learnedDomains.wildcard != "*."+base
		learnedDomains.wildcard = "*." + base
		if changed && options.LogChanges {
			log.Printf("learned public domain pattern %q from trusted reverse proxy requests", learnedDomains.wildcard)
		}
	}
	learnedDomains.Unlock()
}

func observeLearnedProto(proto string, logChanges bool) {
	learnedDomains.Lock()
	previous := learnedDomains.proto
	learnedDomains.proto = proto
	learnedDomains.Unlock()
	if previous != "" && previous != proto && logChanges {
		log.Printf("trusted reverse proxy scheme changed from %q to %q", previous, proto)
	}
}

func clearLearnedDomains() {
	learnedDomains.Lock()
	learnedDomains.samples = make(map[string]map[string][]time.Time)
	learnedDomains.base = ""
	learnedDomains.wildcard = ""
	learnedDomains.proto = ""
	learnedDomains.lastHost = ""
	learnedDomains.window = 0
	learnedDomains.minimum = 0
	learnedDomains.Unlock()
}

func configureDomainLearning(options config.URLDetectionConfig) {
	if !options.Learning || !options.LiveReload {
		clearLearnedDomains()
		return
	}
	domains := configuredDomains()
	if len(domains) > 1 {
		clearLearnedDomains()
		return
	}
	window, err := time.ParseDuration(strings.TrimSpace(options.SampleWindow))
	if err != nil || window <= 0 {
		window = 5 * time.Minute
	}
	minimum := options.MinSamples
	if minimum < 1 {
		minimum = 3
	}
	learnedDomains.Lock()
	if len(domains) == 1 && learnedDomains.base != "" && learnedDomains.base != domains[0] {
		learnedDomains.samples = make(map[string]map[string][]time.Time)
		learnedDomains.base = ""
		learnedDomains.wildcard = ""
		learnedDomains.lastHost = ""
	}
	learnedDomains.window = window
	learnedDomains.minimum = minimum
	pruneLearnedDomainsLocked(time.Now())
	learnedDomains.Unlock()
}

// GetBaseDomain returns the configured primary domain or the learned base domain.
func GetBaseDomain() string {
	if domains := fqdnDomains(configuredDomains()); len(domains) > 0 {
		return domains[0]
	}
	learnedDomains.Lock()
	defer learnedDomains.Unlock()
	pruneLearnedDomainsLocked(time.Now())
	return learnedDomains.base
}

// GetWildcardDomain returns a wildcard inferred from configured or learned domains.
func GetWildcardDomain() string {
	if domains := fqdnDomains(configuredDomains()); len(domains) > 1 {
		base, err := publicsuffix.EffectiveTLDPlusOne(domains[0])
		if err == nil {
			for _, domain := range domains[1:] {
				other, otherErr := publicsuffix.EffectiveTLDPlusOne(domain)
				if otherErr != nil || other != base {
					return ""
				}
			}
			return "*." + base
		}
	}
	learnedDomains.Lock()
	defer learnedDomains.Unlock()
	pruneLearnedDomainsLocked(time.Now())
	return learnedDomains.wildcard
}

func learnedDomainHosts() []string {
	learnedDomains.Lock()
	defer learnedDomains.Unlock()
	pruneLearnedDomainsLocked(time.Now())
	hosts := make([]string, 0)
	for _, domains := range learnedDomains.samples {
		for host, samples := range domains {
			if len(samples) > 0 {
				hosts = append(hosts, host)
			}
		}
	}
	sort.Strings(hosts)
	return hosts
}

func pruneLearnedDomainsLocked(now time.Time) {
	if learnedDomains.window <= 0 {
		learnedDomains.window = 5 * time.Minute
	}
	if learnedDomains.minimum < 1 {
		learnedDomains.minimum = 3
	}
	cutoff := now.Add(-learnedDomains.window)
	for base, domains := range learnedDomains.samples {
		for host, samples := range domains {
			kept := samples[:0]
			for _, sample := range samples {
				if !sample.Before(cutoff) {
					kept = append(kept, sample)
				}
			}
			if len(kept) == 0 {
				delete(domains, host)
			} else {
				domains[host] = kept
			}
		}
		if len(domains) == 0 {
			delete(learnedDomains.samples, base)
		}
	}
	domains := learnedDomains.samples[learnedDomains.base]
	if len(domains) == 0 {
		learnedDomains.wildcard = ""
		return
	}
	count, subdomains := 0, 0
	seenApex, seenWWW := false, false
	for host, samples := range domains {
		count += len(samples)
		if host == learnedDomains.base {
			seenApex = true
		} else {
			subdomains++
			if host == "www."+learnedDomains.base {
				seenWWW = true
			}
		}
	}
	if count < learnedDomains.minimum || subdomains < 2 && (!seenApex || !seenWWW) {
		learnedDomains.wildcard = ""
		return
	}
	learnedDomains.wildcard = "*." + learnedDomains.base
}

func validPort(value string) string {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < 1 || n > 65535 {
		return ""
	}
	return strconv.Itoa(n)
}

func forwardedSSLProto(value string) string {
	if strings.EqualFold(strings.TrimSpace(value), "on") {
		return "https"
	}
	return ""
}

func hostname() string {
	name, _ := os.Hostname()
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func firstPublicInterfaceIP() string {
	publicInterfaceIPs.RLock()
	ipv6, ipv4 := publicInterfaceIPs.ipv6, publicInterfaceIPs.ipv4
	publicInterfaceIPs.RUnlock()
	if ipv6 != "" {
		return ipv6
	}
	return ipv4
}

// RefreshPublicInterfaceIPs refreshes the cached global IPv6 and IPv4 interface addresses.
func RefreshPublicInterfaceIPs() error {
	return RefreshPublicInterfaceIPsContext(context.Background())
}

func RefreshPublicInterfaceIPsContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("public IP refresh context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	addresses := make([]net.Addr, 0)
	for _, iface := range interfaces {
		if err := ctx.Err(); err != nil {
			return err
		}
		ifaceAddresses, addressErr := iface.Addrs()
		if addressErr == nil {
			addresses = append(addresses, ifaceAddresses...)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ipv6, ipv4 := selectPublicInterfaceIPs(addresses)
	publicInterfaceIPs.Lock()
	publicInterfaceIPs.ipv4 = ipv4
	publicInterfaceIPs.ipv6 = ipv6
	publicInterfaceIPs.Unlock()
	return nil
}

func selectPublicInterfaceIPs(addresses []net.Addr) (string, string) {
	var ipv6, ipv4 string
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr().Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		if ip.Is6() && ipv6 == "" {
			ipv6 = ip.String()
		} else if ip.Is4() && ipv4 == "" {
			ipv4 = ip.String()
		}
	}
	return ipv6, ipv4
}
