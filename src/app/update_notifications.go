package app

import (
	"context"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/server"
)

func notifyStagedUpdateFailure(cfg *config.ServerConfig, mailer *email.Manager, previousVersion, version, failureStage string, failure error) {
	errorText := sanitizeDatabaseError(failure.Error())
	server.RecordAudit(audit.Event{Event: "update.failed", Category: "server", Severity: "error", Actor: audit.Actor{Type: "system"}, Result: "failure", Reason: "apply_failed", Details: map[string]any{"version": version, "error": errorText}})
	cfg.ReadLock()
	emailEnabled := cfg.Server.Notifications.Email.Events.UpdateFailed
	cfg.ReadUnlock()
	sendOperatorEmail(cfg, mailer, emailEnabled, "update_failed", map[string]string{
		"previous_version": previousVersion, "new_version": version, "failure_stage": failureStage, "error": errorText,
	})
	enqueueAdminWebhook(context.Background(), "update.failed", "Update failed", "The application update could not be applied.", "critical")
}
