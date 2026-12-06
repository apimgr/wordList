package app

import (
	"context"
	"fmt"
	"log"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/server"
	svcmgr "github.com/apimgr/wordList/src/svcmgr"
	"github.com/apimgr/wordList/src/update"
)

const lastNotifiedUpdateKey = "update.last_notified_version"

func scheduledUpdateCheck(cfg *config.ServerConfig, store *database.Store, mailer *email.Manager, startedElevated bool, restart chan<- struct{}) func() error {
	return scheduledUpdateCheckUsing(cfg, store, mailer, startedElevated, restart, update.NewestEligibleRelease)
}

type scheduledReleaseLookup func(context.Context, string, string, int64, int, time.Time) (*update.Release, error)

func scheduledUpdateCheckUsing(cfg *config.ServerConfig, store *database.Store, mailer *email.Manager, startedElevated bool, restart chan<- struct{}, findRelease scheduledReleaseLookup) func() error {
	return func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return scheduledUpdateCheckContextUsing(ctx, cfg, store, mailer, startedElevated, restart, findRelease)
	}
}

func scheduledUpdateCheckContext(ctx context.Context, cfg *config.ServerConfig, store *database.Store, mailer *email.Manager, startedElevated bool, restart chan<- struct{}) error {
	return scheduledUpdateCheckContextUsing(ctx, cfg, store, mailer, startedElevated, restart, update.NewestEligibleRelease)
}

func scheduledUpdateCheckContextUsing(ctx context.Context, cfg *config.ServerConfig, store *database.Store, mailer *email.Manager, startedElevated bool, restart chan<- struct{}, findRelease scheduledReleaseLookup) error {
	if ctx == nil {
		return fmt.Errorf("update check context is required")
	}
	cfg.ReadLock()
	branch, deferDays, autoInstall := cfg.Server.Update.Branch, cfg.Server.Update.DeferDays, cfg.Server.Update.AutoInstall
	cfg.ReadUnlock()
	buildEpoch, _ := strconv.ParseInt(BuildEpoch, 10, 64)
	release, err := findRelease(ctx, Version, branch, buildEpoch, deferDays, time.Now().UTC())
	if err != nil || release == nil {
		return err
	}
	last, err := store.AppSecret(ctx, lastNotifiedUpdateKey)
	if err != nil {
		return err
	}
	manualCommand := "wordList --update yes"
	if runtime.GOOS == "windows" {
		manualCommand += " from an elevated prompt"
	} else if !startedElevated && strings.HasPrefix(paths.ConfigDir(), "/etc/") {
		manualCommand = "sudo " + manualCommand
	}
	if last != release.TagName {
		if err := store.SetAppSecret(ctx, lastNotifiedUpdateKey, release.TagName); err != nil {
			return err
		}
		log.Printf("WARN: update available current_version=%s new_version=%s channel=%s; run %s", Version, release.TagName, branch, manualCommand)
		cfg.ReadLock()
		emailEnabled := cfg.Server.Notifications.Email.Events.UpdateAvailable
		cfg.ReadUnlock()
		sendOperatorEmailContext(ctx, cfg, mailer, emailEnabled, "update_available", map[string]string{
			"current_version": Version, "new_version": release.TagName, "version": release.TagName, "channel": branch, "manual_command": manualCommand,
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		server.RecordAudit(schedulerAuditEvent("update.available", "server", "warn", "success", "", map[string]any{"current_version": Version, "new_version": release.TagName, "channel": branch}))
		enqueueAdminWebhook(ctx, "update.available", "Update available", "A newer application version is available.", "info")
	}

	if !autoInstall {
		return nil
	}
	if !startedElevated || runtime.GOOS == "windows" {
		if last == release.TagName {
			return nil
		}
		server.RecordAudit(schedulerAuditEvent("update.install_skipped", "server", "info", "success", "not_elevated", map[string]any{"version": release.TagName}))
		log.Printf("INFO: update.install_skipped version=%s reason=not_elevated; run %s", release.TagName, manualCommand)
		return nil
	}
	staged, err := store.AppSecret(ctx, "update.last_staged_version")
	if err != nil {
		return err
	}
	if staged == release.TagName {
		return nil
	}
	if err := update.StageUpdate(ctx, release, paths.DataDir()); err != nil {
		server.RecordAudit(schedulerAuditEvent("update.failed", "server", "error", "failure", "stage_failed", map[string]any{"version": release.TagName}))
		enqueueAdminWebhook(ctx, "update.failed", "Update failed", "The application update could not be staged.", "critical")
		cfg.ReadLock()
		emailEnabled := cfg.Server.Notifications.Email.Events.UpdateFailed
		cfg.ReadUnlock()
		sendOperatorEmailContext(ctx, cfg, mailer, emailEnabled, "update_failed", map[string]string{
			"previous_version": Version, "new_version": release.TagName, "failure_stage": "stage_failed",
			"error": sanitizeDatabaseError(err.Error()),
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("stage update %s: %w", release.TagName, err)
	}
	if err := store.SetAppSecret(ctx, "update.last_staged_version", release.TagName); err != nil {
		return err
	}
	server.RecordAudit(schedulerAuditEvent("update.staged", "server", "info", "success", "", map[string]any{"version": release.TagName}))
	enqueueAdminWebhook(ctx, "update.staged", "Update staged", "An application update was staged and is ready to install.", "info")
	log.Printf("INFO: update.staged version=%s restart_required=true", release.TagName)
	cfg.ReadLock()
	emailEnabled := cfg.Server.Notifications.Email.Events.UpdateStaged
	cfg.ReadUnlock()
	sendOperatorEmailContext(ctx, cfg, mailer, emailEnabled, "update_staged", map[string]string{"version": release.TagName, "staged_version": release.TagName})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if svcmgr.RestartsOnFailure(svcmgr.DetectServiceManager()) {
		select {
		case restart <- struct{}{}:
		default:
		}
	}
	return nil
}
