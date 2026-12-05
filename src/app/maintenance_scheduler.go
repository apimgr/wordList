package app

import (
	"strings"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/server"
)

func schedulerMaintenanceRunID(maintenance string, args []string) string {
	if maintenance != "scheduler" || len(args) != 2 || args[0] != "run" || strings.TrimSpace(args[1]) == "" {
		return ""
	}
	return args[1]
}

func handleSchedulerMaintenance(args []string, languages ...string) error {
	language := i18n.ResolveLanguage("", "")
	if len(languages) > 0 {
		language = languages[0]
	}
	if len(args) == 0 {
		return maintenanceExitError{code: 64, message: i18n.Translate(language, "cli.scheduler_usage")}
	}
	action := strings.TrimSpace(args[0])
	if action == "run" {
		return maintenanceExitError{code: 64, message: i18n.Translate(language, "cli.scheduler_run_usage")}
	}
	return handleSchedulerMaintenanceView(action, args[1:], language)
}

func recordSchedulerRunAudit(taskID string, taskErr error) {
	server.RecordAudit(schedulerManualRunAuditEvent(taskID, taskErr))
}

func schedulerManualRunAuditEvent(taskID string, taskErr error) audit.Event {
	result := "success"
	severity := "info"
	details := map[string]any{"task": taskID}
	if taskErr != nil {
		result = "failure"
		severity = "error"
		details["error"] = sanitizeDatabaseError(taskErr.Error())
	}
	return audit.Event{
		Event: "scheduler.task_manual_run", Category: "scheduler", Severity: severity,
		Actor:  audit.Actor{Type: "operator", ID: currentOperatorName(), IP: "local"},
		Result: result, Source: "cli", Details: details,
	}
}
