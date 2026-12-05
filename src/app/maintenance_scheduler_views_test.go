package app

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/paths"
	"gopkg.in/yaml.v3"
)

func TestSchedulerTime(t *testing.T) {
	if got := schedulerTime(time.Time{}); got != "-" {
		t.Fatalf("schedulerTime(zero) = %q, want -", got)
	}
	value := time.Date(2026, 12, 1, 12, 30, 0, 0, time.FixedZone("test", -5*60*60))
	if got, want := schedulerTime(value), "2026-12-01T17:30:00Z"; got != want {
		t.Fatalf("schedulerTime(value) = %q, want %q", got, want)
	}
}

func TestSchedulerTaskLabel(t *testing.T) {
	for id, want := range map[string]string{"backup_daily": "Backup Daily", "geoip-update": "Geoip Update", "healthcheck_self": "Healthcheck Self"} {
		if got := schedulerTaskLabel(id); got != want {
			t.Errorf("schedulerTaskLabel(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestSchedulerTaskKnownAndEmptyStatus(t *testing.T) {
	if !schedulerTaskKnown(false, true) || !schedulerTaskKnown(true, false) || schedulerTaskKnown(false, false) {
		t.Fatal("scheduler task lookup did not distinguish configured and persisted tasks")
	}
	if got := schedulerStatusText(&config.ServerConfig{}, ""); got != "Pending" {
		t.Fatalf("empty scheduler status = %q, want Pending", got)
	}
}

func TestPrintSchedulerListIncludesRunTiming(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "scheduler.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	started := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	finished := started.Add(1500 * time.Millisecond)
	next := finished.Add(time.Hour)
	if err := store.SaveSchedulerTaskSchedule("backup_daily", "0 2 * * *", true, next); err != nil {
		t.Fatal(err)
	}
	acquired, err := store.AcquireSchedulerTaskLock("backup_daily", "node-a", started, time.Hour)
	if err != nil || !acquired {
		t.Fatalf("acquire task lock = %t, %v", acquired, err)
	}
	if err := store.StartSchedulerTask("backup_daily", "node-a", started); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishSchedulerTask("backup_daily", "node-a", started, finished, nil, "success", 0, next, 1, 0); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{}
	cfg.Server.Scheduler.Tasks = map[string]config.SchedulerTaskConfig{"backup_daily": {Enabled: true, Schedule: "0 2 * * *"}}
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	callErr := printSchedulerList(cfg, store)
	_ = writer.Close()
	os.Stdout = original
	output, readErr := io.ReadAll(reader)
	_ = reader.Close()
	if callErr != nil {
		t.Fatal(callErr)
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, want := range []string{"Task", "Status", "Schedule", "Last run", "Next run", "Backup Daily", "Success", "2026-12-01T12:00:01Z (1.5s)", "2026-12-01T13:00:01Z"} {
		if !strings.Contains(string(output), want) {
			t.Errorf("scheduler list output missing %q: %s", want, output)
		}
	}
}

func TestValidateSchedulerViewArgs(t *testing.T) {
	for _, test := range []struct {
		action string
		args   []string
		valid  bool
	}{{"list", nil, true}, {"show", []string{"backup"}, true}, {"history", []string{"backup"}, true}, {"enable", []string{"backup"}, true}, {"disable", []string{"backup"}, true}, {"run", []string{"backup"}, false}, {"list", []string{"backup"}, false}, {"show", nil, false}, {"show", []string{"a", "b"}, false}} {
		err := validateSchedulerViewArgs(&config.ServerConfig{}, test.action, test.args)
		if test.valid && err != nil {
			t.Errorf("%s %v rejected: %v", test.action, test.args, err)
		}
		if !test.valid {
			var exitErr maintenanceExitError
			if !errors.As(err, &exitErr) || exitErr.code != 2 {
				t.Errorf("%s %v error = %v, want exit 2", test.action, test.args, err)
			}
		}
	}
}

func TestAuthorizeSchedulerMaintenanceWith(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Secrets.Server.Token = "adm_0123456789abcdefghijklmnopqrstuv"
	if err := authorizeSchedulerMaintenanceWith(cfg, true, func(string) (string, error) { t.Fatal("root auth prompted"); return "", nil }); err != nil {
		t.Fatalf("root auth: %v", err)
	}
	if err := authorizeSchedulerMaintenanceWith(cfg, false, func(string) (string, error) { return "wrong-token", nil }); err == nil {
		t.Fatal("wrong token accepted")
	}
	if err := authorizeSchedulerMaintenanceWith(cfg, false, func(string) (string, error) { return "adm_0123456789abcdefghijklmnopqrstuv", nil }); err != nil {
		t.Fatalf("valid server token rejected: %v", err)
	}
	if err := authorizeSchedulerMaintenanceWith(nil, false, func(string) (string, error) { t.Fatal("prompted without configured token"); return "", nil }); err == nil {
		t.Fatal("missing token accepted")
	}
}

func TestSchedulerEnablementPersistence(t *testing.T) {
	dir := t.TempDir()
	previousConfig, previousData := paths.ConfigDir(), paths.DataDir()
	paths.Init(dir, dir)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	if err := config.SaveSchedulerTaskEnabled("backup_daily", true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	server := doc["server"].(map[string]any)
	tasks := server["scheduler"].(map[string]any)["tasks"].(map[string]any)
	if tasks["backup_daily"].(map[string]any)["enabled"] != true {
		t.Fatalf("enablement not persisted: %s", data)
	}
}

func TestPrintSchedulerHistoryWithoutEntries(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "scheduler.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	callErr := printSchedulerHistory(&config.ServerConfig{}, store, "empty")
	_ = writer.Close()
	os.Stdout = original
	output, readErr := io.ReadAll(reader)
	if readErr != nil {
		t.Fatal(readErr)
	}
	_ = reader.Close()
	if callErr != nil {
		t.Fatal(callErr)
	}
	if !strings.Contains(string(output), "No scheduler history") {
		t.Fatalf("unexpected output: %q", string(output))
	}
}

func TestSchedulerAuditCategoryGate(t *testing.T) {
	dir := t.TempDir()
	previousConfig, previousData, previousLog := paths.ConfigDir(), paths.DataDir(), paths.LogDir()
	paths.InitAll(paths.Overrides{Config: t.TempDir(), Data: t.TempDir(), Log: dir})
	t.Cleanup(func() { paths.InitAll(paths.Overrides{Config: previousConfig, Data: previousData, Log: previousLog}) })
	cfg := &config.ServerConfig{}
	cfg.Server.Logs.Audit.Enabled = true
	cfg.Server.Logs.Audit.Rotate = "daily"
	cfg.Server.Logs.Audit.Keep = "none"
	if err := recordSchedulerToggleAudit(cfg, "backup_daily", false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.log")); !os.IsNotExist(err) {
		t.Fatalf("audit written with server category disabled: %v", err)
	}
	cfg.Server.Logs.Audit.Events.Server = true
	if err := recordSchedulerToggleAudit(cfg, "backup_daily", false, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &event); err != nil {
		t.Fatal(err)
	}
	if event["event"] != "scheduler.task_enabled" || event["category"] != "scheduler" || event["source"] != "cli" {
		t.Fatalf("unexpected audit event: %#v", event)
	}
	details, ok := event["details"].(map[string]any)
	if !ok || details["task"] != "backup_daily" || details["old_enabled"] != false || details["new_enabled"] != true {
		t.Fatalf("unexpected audit details: %#v", event["details"])
	}
}

func TestSchedulerEnabledKey(t *testing.T) {
	if got := schedulerEnabledKey(true); got != "cli.scheduler_yes" {
		t.Fatalf("enabled key = %q", got)
	}
	if got := schedulerEnabledKey(false); got != "cli.scheduler_no" {
		t.Fatalf("disabled key = %q", got)
	}
}

func TestSchedulerStatusLocalization(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.I18N.DefaultLanguage = "es"
	if got := schedulerStatusText(cfg, "failed"); got != "Fallido" {
		t.Fatalf("localized failed status = %q", got)
	}
	if got := schedulerStatusText(cfg, "provider-specific"); got != "provider-specific" {
		t.Fatalf("unknown status = %q", got)
	}
}
