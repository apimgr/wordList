package cve

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManagerConfigurationAndDisabledTrivy(t *testing.T) {
	manager, err := NewManager(Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if manager.config.NVDSource != "https://services.nvd.nist.gov/rest/json/cves/2.0" || manager.config.TrivySource != "ghcr.io/aquasecurity/trivy-db:2" {
		t.Fatalf("default sources = %+v", manager.config)
	}
	if manager.client.Timeout != 2*time.Minute {
		t.Fatalf("default HTTP timeout = %s", manager.client.Timeout)
	}
	if _, err := NewManager(Config{}); err == nil {
		t.Fatal("manager without a data directory was accepted")
	}
	if err := manager.UpdateTrivy(context.Background()); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled Trivy update error = %v", err)
	}
	if err := (*Manager)(nil).Update(context.Background()); err == nil {
		t.Fatal("nil manager update was accepted")
	}
	if err := (*Manager)(nil).UpdateNVD(context.Background()); err == nil {
		t.Fatal("nil manager NVD update was accepted")
	}
	if err := (*Manager)(nil).UpdateTrivy(context.Background()); err == nil {
		t.Fatal("nil manager Trivy update was accepted")
	}
	if checks := (*Manager)(nil).Health(); len(checks) != 1 || checks[0].Status != "error" {
		t.Fatalf("nil manager health = %+v", checks)
	}
}

func TestManagerHealthAndNonFatalUpdateErrors(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	dataDir := t.TempDir()
	var warnings []string
	manager, err := NewManager(Config{
		DataDir: dataDir, NVDSource: "http://127.0.0.1:1", TrivyEnabled: true,
		TrivySource: "invalid-reference", HTTPClient: &http.Client{Timeout: time.Second},
		Now: func() time.Time { return now }, Logger: func(format string, args ...any) { warnings = append(warnings, format) },
	})
	if err != nil {
		t.Fatal(err)
	}
	checks := manager.Health()
	if len(checks) != 2 || checks[0].Name != "cve_nvd" || checks[1].Name != "trivy_db" {
		t.Fatalf("initial health checks = %+v", checks)
	}
	if err := manager.Update(context.Background()); err == nil {
		t.Fatal("unavailable sources produced no update error")
	}
	if len(warnings) != 2 {
		t.Fatalf("update warning count = %d, want 2", len(warnings))
	}
	if err := manager.Update(context.Background()); err == nil {
		t.Fatal("repeated source failure produced no update error")
	}
	if len(warnings) != 4 {
		t.Fatalf("repeated update warning count = %d, want 4", len(warnings))
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "security", nvdDirectory), 0700); err != nil {
		t.Fatal(err)
	}
	nvdDir := filepath.Join(dataDir, "security", nvdDirectory)
	if err := os.WriteFile(filepath.Join(nvdDir, "nvd.json"), []byte(`[{"id":"CVE-2020-1234"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nvdDir, ".last_updated"), []byte(now.Format(time.RFC3339)), 0600); err != nil {
		t.Fatal(err)
	}
	checks = manager.Health()
	if checks[0].Status != "ok" || checks[0].LastUpdated.IsZero() {
		t.Fatalf("valid NVD health = %+v", checks[0])
	}
	if err := os.WriteFile(filepath.Join(nvdDir, "nvd.json"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := manager.Health()[0]; got.Status != "error" || got.Message != "NVD database is missing or invalid" {
		t.Fatalf("invalid NVD health = %+v", got)
	}
	manager.config.Logger = nil
	manager.warn("ignored")
}
