package server

import (
	"net/http"
	"strings"
	"sync"

	"github.com/apimgr/wordList/src/blocklist"
	"github.com/apimgr/wordList/src/cve"
	"github.com/apimgr/wordList/src/geoip"
	"github.com/apimgr/wordList/src/i2p"
	"github.com/apimgr/wordList/src/metrics"
	openpgp "github.com/apimgr/wordList/src/pgp"
	"github.com/apimgr/wordList/src/tor"
)

var overlayState = struct {
	sync.RWMutex
	tor       *tor.Manager
	i2p       *i2p.Manager
	geoip     *geoip.Manager
	blocklist *blocklist.Manager
	cve       *cve.Manager
	metrics   *metrics.Registry
	pgpFiles  *openpgp.Files
}{}

// SetTorManager installs the process-owned Tor service for request and health resolution.
func SetTorManager(manager *tor.Manager) {
	overlayState.Lock()
	overlayState.tor = manager
	overlayState.Unlock()
}

// SetCVEManager installs the process-owned vulnerability data manager.
func SetCVEManager(manager *cve.Manager) {
	overlayState.Lock()
	overlayState.cve = manager
	overlayState.Unlock()
}

func cveManager() *cve.Manager {
	overlayState.RLock()
	defer overlayState.RUnlock()
	return overlayState.cve
}

// SetBlocklistManager installs the process-owned blocklist manager.
func SetBlocklistManager(manager *blocklist.Manager) {
	overlayState.Lock()
	overlayState.blocklist = manager
	overlayState.Unlock()
}

func blocklistManager() *blocklist.Manager {
	overlayState.RLock()
	defer overlayState.RUnlock()
	return overlayState.blocklist
}

// SetMetricsRegistry installs the process-owned Prometheus registry.
func SetMetricsRegistry(registry *metrics.Registry) {
	overlayState.Lock()
	overlayState.metrics = registry
	overlayState.Unlock()
}

func metricsRegistry() *metrics.Registry {
	overlayState.RLock()
	defer overlayState.RUnlock()
	return overlayState.metrics
}

// MetricsRegistry returns the process-owned metrics registry for subsystem instrumentation.
func MetricsRegistry() *metrics.Registry {
	return metricsRegistry()
}

// SetPGPFiles installs the owner-only PGP key store used for security reports and publication.
func SetPGPFiles(files *openpgp.Files) {
	overlayState.Lock()
	overlayState.pgpFiles = files
	overlayState.Unlock()
}

func activePGPFiles() *openpgp.Files {
	overlayState.RLock()
	defer overlayState.RUnlock()
	return overlayState.pgpFiles
}

// SetGeoIPManager installs the process-owned local database manager.
func SetGeoIPManager(manager *geoip.Manager) {
	overlayState.Lock()
	overlayState.geoip = manager
	overlayState.Unlock()
}

func geoIPManager() *geoip.Manager {
	overlayState.RLock()
	defer overlayState.RUnlock()
	return overlayState.geoip
}

// SetI2PManager installs the process-owned I2P service for request and health resolution.
func SetI2PManager(manager *i2p.Manager) {
	overlayState.Lock()
	overlayState.i2p = manager
	overlayState.Unlock()
}

func torManager() *tor.Manager {
	overlayState.RLock()
	defer overlayState.RUnlock()
	return overlayState.tor
}

func i2pManager() *i2p.Manager {
	overlayState.RLock()
	defer overlayState.RUnlock()
	return overlayState.i2p
}

// IsTorRequest reports whether the request host is the active hidden service.
func IsTorRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
	if parsed, _ := parseURLHost(host); parsed != "" {
		host = parsed
	}
	if strings.HasSuffix(host, ".onion") {
		return true
	}
	manager := torManager()
	if manager == nil {
		return false
	}
	onion := strings.ToLower(strings.TrimSuffix(manager.OnionAddress(), "."))
	return onion != "" && host == onion
}

func activeTorSnapshot() tor.Snapshot {
	if manager := torManager(); manager != nil {
		return manager.Snapshot()
	}
	return tor.Snapshot{Status: "disabled"}
}

// IsI2PRequest identifies requests addressed to the active eepsite hostname.
func IsI2PRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
	if parsed, _ := parseURLHost(host); parsed != "" {
		host = parsed
	}
	if strings.HasSuffix(host, ".i2p") {
		return true
	}
	manager := i2pManager()
	if manager == nil {
		return false
	}
	return host != "" && host == strings.ToLower(strings.TrimSuffix(manager.EepsiteAddress(), "."))
}

func activeI2PSnapshot() i2p.Snapshot {
	if manager := i2pManager(); manager != nil {
		return manager.Snapshot()
	}
	return i2p.Snapshot{Status: "disabled"}
}
