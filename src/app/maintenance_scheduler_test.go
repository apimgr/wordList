package app

import (
	"errors"
	"strings"
	"testing"
)

func TestSchedulerManualRunAuditIdentifiesCLIAndSanitizesFailure(t *testing.T) {
	event := schedulerManualRunAuditEvent("database_check", errors.New("connection password=private-value failed"))
	if event.Source != "cli" || event.Actor.Type != "operator" || event.Result != "failure" {
		t.Fatalf("manual scheduler audit source/actor/result = %#v", event)
	}
	errorText, ok := event.Details["error"].(string)
	if !ok || strings.Contains(errorText, "private-value") {
		t.Fatalf("manual scheduler audit exposed credential: %q", errorText)
	}
	if event.Details["source"] != nil {
		t.Fatalf("source was duplicated in details: %#v", event.Details)
	}
}

func TestSchedulerMaintenanceRunDispatch(t *testing.T) {
	tests := []struct {
		name        string
		maintenance string
		args        []string
		wantID      string
	}{
		{name: "valid scheduler task reaches shared runtime registry", maintenance: "scheduler", args: []string{"run", "backup_daily"}, wantID: "backup_daily"},
		{name: "run without task remains maintenance usage", maintenance: "scheduler", args: []string{"run"}},
		{name: "extra arguments remain maintenance usage", maintenance: "scheduler", args: []string{"run", "backup_daily", "extra"}},
		{name: "empty task remains maintenance usage", maintenance: "scheduler", args: []string{"run", ""}},
		{name: "other maintenance action does not enter runtime", maintenance: "scheduler", args: []string{"list", "backup_daily"}},
		{name: "other maintenance command does not enter runtime", maintenance: "backup", args: []string{"run", "backup_daily"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := schedulerMaintenanceRunID(test.maintenance, test.args); got != test.wantID {
				t.Fatalf("schedulerMaintenanceRunID(%q, %#v) = %q; want %q", test.maintenance, test.args, got, test.wantID)
			}
		})
	}
}
