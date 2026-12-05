package cve

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	MaxAge       = 72 * time.Hour
	nvdDirectory = "cve"
	trivyDir     = "trivy"
)

// Config describes the security-data sources and their on-disk location.
type Config struct {
	DataDir      string
	NVDSource    string
	NVDAPIKey    string
	TrivyEnabled bool
	TrivySource  string
	HTTPClient   *http.Client
	Now          func() time.Time
	Logger       func(string, ...any)
}

// Manager refreshes NVD and Trivy data sets under data/security.
type Manager struct {
	config Config
	client *http.Client
	nvd    *NVDClient
	trivy  *TrivyClient
}

// Health describes freshness for a single data set.
type Health struct {
	Name        string    `json:"name"`
	Status      string    `json:"status"`
	LastUpdated time.Time `json:"last_updated,omitempty"`
	Message     string    `json:"message,omitempty"`
}

// NewManager creates a CVE manager without performing network requests.
func NewManager(config Config) (*Manager, error) {
	if strings.TrimSpace(config.DataDir) == "" {
		return nil, errors.New("CVE data directory is required")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.NVDSource == "" {
		config.NVDSource = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	if config.TrivySource == "" {
		config.TrivySource = "ghcr.io/aquasecurity/trivy-db:2"
	}
	if config.HTTPClient == nil {
		config.HTTPClient = &http.Client{Timeout: 2 * time.Minute}
	}
	dataDir, err := filepath.Abs(config.DataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve CVE data directory: %w", err)
	}
	manager := &Manager{config: config, client: config.HTTPClient}
	manager.nvd = &NVDClient{endpoint: config.NVDSource, apiKey: config.NVDAPIKey, client: manager.client, now: config.Now}
	manager.trivy = &TrivyClient{source: config.TrivySource, client: manager.client, now: config.Now}
	manager.config.DataDir = dataDir
	return manager, nil
}

// Update refreshes both enabled data sets. A source error is logged and
// returned to task observability; callers must not fail server startup on it.
func (manager *Manager) Update(ctx context.Context) error {
	if manager == nil {
		return errors.New("CVE manager is unavailable")
	}
	var failures []error
	if err := manager.UpdateNVD(ctx); err != nil {
		manager.warn("NVD update deferred: %v", err)
		failures = append(failures, err)
	}
	if manager.config.TrivyEnabled {
		if err := manager.UpdateTrivy(ctx); err != nil {
			manager.warn("Trivy database update deferred: %v", err)
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// UpdateNVD updates the full feed once and applies changes incrementally later.
func (manager *Manager) UpdateNVD(ctx context.Context) error {
	if manager == nil {
		return errors.New("CVE manager is unavailable")
	}
	return manager.nvd.Update(ctx, filepath.Join(manager.config.DataDir, "security", nvdDirectory), manager.warn)
}

// UpdateTrivy skips OCI pulls while the installed metadata NextUpdate is in the future.
func (manager *Manager) UpdateTrivy(ctx context.Context) error {
	if manager == nil || !manager.config.TrivyEnabled {
		return errors.New("trivy database is disabled")
	}
	return manager.trivy.Update(ctx, filepath.Join(manager.config.DataDir, "security", trivyDir), manager.warn)
}

// Health returns NVD and the optionally enabled Trivy freshness checks.
func (manager *Manager) Health() []Health {
	if manager == nil {
		return []Health{{Name: "cve_nvd", Status: "error", Message: "CVE manager unavailable"}}
	}
	nvdDir := filepath.Join(manager.config.DataDir, "security", nvdDirectory)
	nvd := freshnessCheck("cve_nvd", filepath.Join(nvdDir, ".last_updated"), manager.config.Now())
	if nvd.Status != "error" {
		if _, exists, err := loadNVDRecords(filepath.Join(nvdDir, "nvd.json")); err != nil || !exists {
			nvd.Status, nvd.Message = "error", "NVD database is missing or invalid"
		}
	}
	checks := []Health{nvd}
	if manager.config.TrivyEnabled {
		trivyDirPath := filepath.Join(manager.config.DataDir, "security", trivyDir)
		trivy := freshnessCheck("trivy_db", filepath.Join(trivyDirPath, ".last_updated"), manager.config.Now())
		if trivy.Status != "error" {
			database, err := os.Stat(filepath.Join(trivyDirPath, "trivy.db"))
			_, metadataErr := readTrivyMetadata(filepath.Join(trivyDirPath, "metadata.json"))
			if err != nil || !database.Mode().IsRegular() || database.Size() == 0 || metadataErr != nil {
				trivy.Status, trivy.Message = "error", "Trivy database is missing or invalid"
			}
		}
		checks = append(checks, trivy)
	}
	return checks
}

func freshnessCheck(name, path string, now time.Time) Health {
	check := Health{Name: name, Status: "error", Message: "data has never loaded"}
	data, err := os.ReadFile(path)
	if err != nil {
		return check
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		check.Message = "last successful update time is invalid"
		return check
	}
	check.LastUpdated = updated.UTC()
	check.Status = "ok"
	check.Message = "data is current"
	if now.Sub(updated) > MaxAge {
		check.Status = "degraded"
		check.Message = "last successful update is older than 72 hours"
	}
	return check
}

func (manager *Manager) warn(format string, args ...any) {
	if manager != nil && manager.config.Logger != nil {
		manager.config.Logger(format, args...)
	}
}
