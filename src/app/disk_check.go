package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/backup"
	commonformat "github.com/apimgr/wordList/src/common/format"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/server"
)

type diskVolumeState struct {
	lastNotification time.Time
}

type diskChecker struct {
	mu       sync.Mutex
	volumes  map[string]diskVolumeState
	now      func() time.Time
	identity func(string) (string, error)
	stats    func(string) (int64, int64, error)
}

func newDiskChecker() *diskChecker {
	return &diskChecker{
		volumes: make(map[string]diskVolumeState), now: time.Now,
		identity: backup.FilesystemID, stats: backup.VolumeStats,
	}
}

func (checker *diskChecker) run(cfg *config.ServerConfig, mailer *email.Manager, directories ...string) error {
	return checker.runContext(context.Background(), cfg, mailer, directories...)
}

func (checker *diskChecker) runContext(ctx context.Context, cfg *config.ServerConfig, mailer *email.Manager, directories ...string) error {
	if ctx == nil {
		return errors.New("disk check context is required")
	}
	cfg.ReadLock()
	settings := cfg.Server.Notifications.DiskLow
	cfg.ReadUnlock()
	if !settings.Enabled {
		return nil
	}
	repeat, err := time.ParseDuration(settings.Repeat)
	if err != nil || repeat <= 0 {
		repeat = 24 * time.Hour
	}
	seen := make(map[string]bool)
	for _, directory := range directories {
		if err := ctx.Err(); err != nil {
			return err
		}
		identity, err := checker.identity(directory)
		if err != nil {
			return err
		}
		if seen[identity] {
			continue
		}
		seen[identity] = true
		total, free, err := checker.stats(directory)
		if err != nil {
			return fmt.Errorf("read disk capacity for %s: %w", directory, err)
		}
		if total <= 0 || free < 0 {
			return fmt.Errorf("invalid disk capacity for %s", directory)
		}
		used := 100 * float64(total-free) / float64(total)
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := checker.notifyIfNeeded(ctx, cfg, mailer, identity, directory, used, free, settings.ThresholdPercent, repeat); err != nil {
			return err
		}
	}
	return nil
}

func (checker *diskChecker) notifyIfNeeded(ctx context.Context, cfg *config.ServerConfig, mailer *email.Manager, identity, directory string, used float64, free int64, threshold float64, repeat time.Duration) error {
	checker.mu.Lock()
	defer checker.mu.Unlock()
	now := checker.now().UTC()
	state, alerted := checker.volumes[identity]
	if used <= threshold-5 {
		if alerted {
			delete(checker.volumes, identity)
			log.Printf("INFO: Disk space recovered path=%q used_percent=%.1f threshold_percent=%.1f", directory, used, threshold)
			server.RecordAudit(schedulerAuditEvent("disk.space_recovered", "scheduler", "info", "success", "", map[string]any{"path": directory, "used_percent": used, "threshold_percent": threshold}))
			enqueueAdminWebhook(ctx, "disk.space_recovered", "Disk space recovered", "Disk usage returned below the configured threshold.", "info")
		}
		return nil
	}
	if used <= threshold {
		return nil
	}
	if alerted && now.Sub(state.lastNotification) < repeat {
		return nil
	}
	checker.volumes[identity] = diskVolumeState{lastNotification: now}
	log.Printf("WARN: Disk space low path=%q used_percent=%.1f free_bytes=%d threshold_percent=%.1f", directory, used, free, threshold)
	server.RecordAudit(schedulerAuditEvent("disk.space_low", "scheduler", "warn", "failure", "", map[string]any{"path": directory, "used_percent": used, "free_bytes": free, "threshold_percent": threshold}))
	enqueueAdminWebhook(ctx, "disk.space_low", "Disk space low", "A monitored filesystem exceeded its configured disk usage threshold.", "warning")
	if mailer == nil || !mailer.Ready() {
		return nil
	}
	cfg.ReadLock()
	settings := cfg.Server.Notifications
	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	to := strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	language := cfg.Server.I18N.DefaultLanguage
	appURL := server.BuildURL(nil, "")
	cfg.ReadUnlock()
	if appName == "" {
		appName = "wordList"
	}
	parsedURL, err := url.Parse(appURL)
	if err != nil || parsedURL.Hostname() == "" || to == "" {
		return nil
	}
	fqdn := parsedURL.Hostname()
	fromName := strings.TrimSpace(settings.Email.From.Name)
	fromAddress := strings.TrimSpace(settings.Email.From.Email)
	if fromName == "" {
		fromName = appName
	}
	if fromAddress == "" {
		fromAddress = "no-reply@" + fqdn
	}
	template, err := email.LoadTemplate(filepath.Join(paths.ConfigDir(), "template", "email"), "disk_low")
	if err != nil {
		log.Printf("WARN: disk_low email template failed: %v", err)
		return nil
	}
	template = localizeOperatorEmailTemplate("disk_low", operatorEmailLanguage(cfg), template)
	subject, body := template.Render(map[string]string{
		"app_name": appName, "app_url": appURL, "fqdn": fqdn,
		"timestamp": now.Format(time.RFC3339), "path": directory,
		"used_percent": strconv.FormatFloat(math.Round(used*10)/10, 'f', 1, 64),
		"free":         commonformat.Size(free, language), "threshold_percent": strconv.FormatFloat(threshold, 'f', -1, 64),
	})
	if err := mailer.Send(ctx, email.Message{
		FromName: fromName, FromEmail: fromAddress, ReplyTo: settings.Email.ReplyTo,
		To: to, Subject: subject, Text: body, MessageDomain: fqdn,
	}); err != nil {
		log.Printf("WARN: disk_low email delivery failed: %v", err)
		return ctx.Err()
	}
	return nil
}

func diskCheckDirectories() []string {
	return []string{paths.DataDir(), paths.LogDir(), paths.BackupDir()}
}
