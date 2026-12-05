package app

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/mode"
	"github.com/apimgr/wordList/src/paths"
)

const lifecycleShutdownSendTimeout = 5 * time.Second

func notifyServerStarted(cfg *config.ServerConfig, mailer *email.Manager) {
	log.Printf("INFO: server.started version=%q mode=%q", Version, mode.GetAppMode().String())
	if cfg == nil {
		return
	}
	enqueueAdminWebhook(context.Background(), "server.started", "Server started", "The server started successfully.", "info")
	notifyMaintenanceRecoveredFromPreviousRun(cfg, mailer, paths.DataDir())
	cfg.ReadLock()
	enabled := cfg.Server.Notifications.Email.Events.Startup
	cfg.ReadUnlock()
	if enabled {
		go sendLifecycleEmail(cfg, mailer, "startup", "", 20*time.Second)
	}
}

func notifyServerStopped(cfg *config.ServerConfig, mailer *email.Manager, reason string) {
	log.Printf("INFO: server.stopped reason=%q", reason)
	if cfg == nil || (reason != "signal" && reason != "update restart") {
		return
	}
	enqueueAdminWebhook(context.Background(), "server.stopped", "Server stopped", "The server stopped.", "info")
	cfg.ReadLock()
	enabled := cfg.Server.Notifications.Email.Events.Shutdown
	cfg.ReadUnlock()
	if enabled {
		done := make(chan struct{})
		go func() {
			sendLifecycleEmail(cfg, mailer, "shutdown", reason, lifecycleShutdownSendTimeout)
			close(done)
		}()
		timer := time.NewTimer(lifecycleShutdownSendTimeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			log.Printf("WARN: shutdown email delivery exceeded the 5-second limit")
		}
	}
}

func lifecycleShutdownReason(updateRestart bool, ctxErr error) string {
	if updateRestart {
		return "update restart"
	}
	if ctxErr != nil {
		return "signal"
	}
	return ""
}

func sendLifecycleEmail(cfg *config.ServerConfig, mailer *email.Manager, event, reason string, timeout time.Duration) {
	if cfg == nil || mailer == nil || !mailer.Ready() {
		return
	}
	cfg.ReadLock()
	language := strings.ToLower(strings.TrimSpace(cfg.Server.I18N.DefaultLanguage))
	available := false
	for _, code := range cfg.Server.I18N.AvailableLanguages {
		if strings.EqualFold(strings.TrimSpace(code), language) {
			available = true
			break
		}
	}
	cfg.ReadUnlock()
	if !available || !i18n.IsSupported(language) {
		language = "en"
	}

	values := map[string]string{
		"hostname":  lifecycleHostname(),
		"version":   Version,
		"mode":      mode.GetAppMode().String(),
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	if reason != "" {
		values["reason"] = reason
	}
	template := localizedLifecycleTemplate(language, event)
	customPath := filepath.Join(paths.ConfigDir(), "template", "email", event+".txt")
	if info, err := os.Lstat(customPath); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		if contents, readErr := os.ReadFile(customPath); readErr == nil {
			if custom, parseErr := email.ParseTemplate(string(contents)); parseErr == nil {
				template = custom
			} else {
				log.Printf("WARN: %s email template failed: %v", event, parseErr)
			}
		} else {
			log.Printf("WARN: %s email template failed: %v", event, readErr)
		}
	} else if err == nil {
		log.Printf("WARN: %s email template must be a regular non-symlink file", event)
	}
	sendOperatorEmailTemplate(cfg, mailer, event, template, values, timeout)
}

func localizedLifecycleTemplate(language, event string) email.Template {
	nameKey, bodyKey := "startup_subject", "startup_body"
	if event == "shutdown" {
		nameKey, bodyKey = "shutdown_subject", "shutdown_body"
	}
	return email.Template{
		Subject: i18n.Translate(language, "email."+nameKey),
		Body:    i18n.Translate(language, "email."+bodyKey),
	}
}

func lifecycleHostname() string {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		return "unknown"
	}
	return hostname
}
