package app

import (
	"crypto/subtle"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/privilege"
)

func authorizeSchedulerMaintenance(cfg *config.ServerConfig) error {
	return authorizeSchedulerMaintenanceWith(cfg, privilege.IsElevated(), promptSecret)
}

func authorizeSchedulerMaintenanceWith(cfg *config.ServerConfig, elevated bool, prompt func(string) (string, error)) error {
	if elevated {
		return nil
	}
	if cfg == nil || !cfg.Secrets.OperatorTokenValid() {
		return maintenanceExitError{code: 77, message: schedulerText(cfg, "cli.scheduler_auth_failed")}
	}
	provided, err := prompt(schedulerText(cfg, "cli.scheduler_token_prompt"))
	if err != nil {
		return err
	}
	if !cfg.Secrets.OperatorTokenValid() || len(provided) != len(cfg.Secrets.Server.Token) || subtle.ConstantTimeCompare([]byte(provided), []byte(cfg.Secrets.Server.Token)) != 1 {
		return maintenanceExitError{code: 77, message: schedulerText(cfg, "cli.scheduler_auth_failed")}
	}
	return nil
}

func handleSchedulerMaintenanceView(action string, args []string, languages ...string) error {
	cfg, err := config.LoadFromFiles()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	if len(languages) > 0 {
		cfg.Server.I18N.DefaultLanguage = languages[0]
	}
	if err := validateSchedulerViewArgs(cfg, action, args); err != nil {
		return err
	}
	if err := authorizeSchedulerMaintenance(cfg); err != nil {
		return err
	}
	store, err := openConfiguredDatabase(cfg, filepath.Join(paths.DatabaseDir(), "server.db"), 2)
	if err != nil {
		return fmt.Errorf("open scheduler database: %w", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Printf("scheduler database close failed: %v", err)
		}
	}()
	if action == "list" {
		return printSchedulerList(cfg, store)
	}
	id := args[0]
	state, err := store.LoadSchedulerTask(id)
	if err != nil {
		return fmt.Errorf("load scheduler task: %w", err)
	}
	task, configured := cfg.Server.Scheduler.Tasks[id]
	if !schedulerTaskKnown(configured, state.Found) {
		return maintenanceExitError{code: 66, message: schedulerTextFormat(cfg, "cli.scheduler_not_found", map[string]string{"id": id})}
	}
	if configured {
		state.ID, state.Schedule, state.Enabled = id, task.Schedule, task.Enabled
	}
	switch action {
	case "show":
		return printSchedulerShow(cfg, store, state)
	case "history":
		return printSchedulerHistory(cfg, store, id)
	case "enable", "disable":
		if !schedulerTaskKnown(configured, state.Found) {
			return maintenanceExitError{code: 66, message: schedulerTextFormat(cfg, "cli.scheduler_not_found", map[string]string{"id": id})}
		}
		enabled := action == "enable"
		if err := config.SaveSchedulerTaskEnabled(id, enabled); err != nil {
			return fmt.Errorf("save scheduler task configuration: %w", err)
		}
		if err := recordSchedulerToggleAudit(cfg, id, state.Enabled, enabled); err != nil {
			return err
		}
		_, err := fmt.Fprintln(os.Stdout, schedulerTextFormat(cfg, "cli.scheduler_changed", map[string]string{"id": id, "enabled": schedulerText(cfg, schedulerEnabledKey(enabled))}))
		return err
	default:
		return maintenanceExitError{code: 2, message: schedulerText(cfg, "cli.scheduler_usage")}
	}
}

func validateSchedulerViewArgs(cfg *config.ServerConfig, action string, args []string) error {
	validAction := action == "list" || action == "show" || action == "history" || action == "enable" || action == "disable"
	validCount := action == "list" && len(args) == 0 || action != "list" && len(args) == 1
	if !validAction || !validCount {
		return maintenanceExitError{code: 2, message: schedulerText(cfg, "cli.scheduler_usage")}
	}
	return nil
}

func printSchedulerList(cfg *config.ServerConfig, store *database.Store) error {
	states, err := store.SchedulerTasks()
	if err != nil {
		return fmt.Errorf("list scheduler tasks: %w", err)
	}
	stateByID := make(map[string]database.SchedulerTaskState, len(states))
	for _, state := range states {
		stateByID[state.ID] = state
	}
	byID := make(map[string]database.SchedulerTaskState, len(stateByID)+len(cfg.Server.Scheduler.Tasks))
	for id, state := range stateByID {
		byID[id] = state
	}
	for id, task := range cfg.Server.Scheduler.Tasks {
		state := stateByID[id]
		state.ID, state.Schedule, state.Enabled = id, task.Schedule, task.Enabled
		byID[id] = state
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", schedulerText(cfg, "cli.scheduler_id"), schedulerText(cfg, "cli.scheduler_status"), schedulerText(cfg, "cli.scheduler_schedule"), schedulerText(cfg, "cli.scheduler_last_run"), schedulerText(cfg, "cli.scheduler_next_run"), schedulerText(cfg, "cli.scheduler_enabled")); err != nil {
		return err
	}
	for _, id := range ids {
		state := byID[id]
		lastRun := schedulerTime(state.LastRun)
		if !state.LastRun.IsZero() {
			history, err := store.SchedulerHistory(id, 1)
			if err != nil {
				return fmt.Errorf("load scheduler duration for %s: %w", id, err)
			}
			if len(history) > 0 {
				lastRun += " (" + history[0].Duration.String() + ")"
			}
		}
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", schedulerTaskLabel(id), schedulerStatusText(cfg, state.LastStatus), state.Schedule, lastRun, schedulerTime(state.NextRun), schedulerText(cfg, schedulerEnabledKey(state.Enabled))); err != nil {
			return err
		}
	}
	return w.Flush()
}

func schedulerTaskLabel(id string) string {
	words := strings.FieldsFunc(strings.ReplaceAll(id, "-", "_"), func(r rune) bool { return r == '_' })
	for i, word := range words {
		words[i] = strings.ToUpper(word[:1]) + word[1:]
	}
	return strings.Join(words, " ")
}

func schedulerTaskKnown(configured, persisted bool) bool {
	return configured || persisted
}

func printSchedulerShow(cfg *config.ServerConfig, store *database.Store, state database.SchedulerTaskState) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	values := [][2]string{{"cli.scheduler_id", state.ID}, {"cli.scheduler_schedule", state.Schedule}, {"cli.scheduler_enabled", schedulerText(cfg, schedulerEnabledKey(state.Enabled))}, {"cli.scheduler_status", schedulerStatusText(cfg, state.LastStatus)}, {"cli.scheduler_last_run", schedulerTime(state.LastRun)}, {"cli.scheduler_next_run", schedulerTime(state.NextRun)}, {"cli.scheduler_run_count", fmt.Sprint(state.RunCount)}, {"cli.scheduler_fail_count", fmt.Sprint(state.FailCount)}, {"cli.scheduler_retry_count", fmt.Sprint(state.RetryCount)}}
	for _, value := range values {
		if _, err := fmt.Fprintf(w, "%s:\t%s\n", schedulerText(cfg, value[0]), value[1]); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return printSchedulerHistory(cfg, store, state.ID)
}

func printSchedulerHistory(cfg *config.ServerConfig, store *database.Store, id string) error {
	entries, err := store.SchedulerHistory(id, 50)
	if err != nil {
		return fmt.Errorf("load scheduler history: %w", err)
	}
	if len(entries) == 0 {
		_, err = fmt.Fprintln(os.Stdout, schedulerText(cfg, "cli.scheduler_empty_history"))
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", schedulerText(cfg, "cli.scheduler_started"), schedulerText(cfg, "cli.scheduler_finished"), schedulerText(cfg, "cli.scheduler_status"), schedulerText(cfg, "cli.scheduler_error")); err != nil {
		return err
	}
	for _, entry := range entries {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", schedulerTime(entry.StartedAt), schedulerTime(entry.FinishedAt), schedulerStatusText(cfg, entry.Status), entry.Error); err != nil {
			return err
		}
	}
	return w.Flush()
}

func recordSchedulerToggleAudit(cfg *config.ServerConfig, id string, oldEnabled, newEnabled bool) error {
	settings := cfg.Server.Logs.Audit
	if !settings.Enabled || !settings.Events.Server {
		return nil
	}
	filename := settings.Filename
	if filename == "" {
		filename = "audit.log"
	}
	logger, err := audit.Open(paths.LogDir(), audit.WithFilename(filename), audit.WithRotation(settings.Rotate, settings.Keep, settings.Compress), audit.WithUserAgent(settings.IncludeUserAgent))
	if err != nil {
		return fmt.Errorf("open scheduler audit log: %w", err)
	}
	defer func() {
		if err := logger.Close(); err != nil {
			log.Printf("scheduler audit logger close failed: %v", err)
		}
	}()
	name := "scheduler.task_disabled"
	if newEnabled {
		name = "scheduler.task_enabled"
	}
	actor := audit.Actor{Type: "operator", ID: "root"}
	if current, err := user.Current(); err == nil && current.Uid != "0" {
		actor.ID = current.Username
	}
	_, err = logger.Append(audit.Event{Event: name, Category: "scheduler", Severity: "info", Actor: actor, Result: "success", Target: &audit.Target{Type: "scheduler_task", ID: id}, Details: map[string]any{"task": id, "source": "cli", "old_enabled": oldEnabled, "new_enabled": newEnabled}, Source: "cli"})
	return err
}

func schedulerText(cfg *config.ServerConfig, key string) string {
	lang := "en"
	if cfg != nil && cfg.Server.I18N.DefaultLanguage != "" {
		lang = cfg.Server.I18N.DefaultLanguage
	}
	return i18n.Translate(lang, key)
}
func schedulerTextFormat(cfg *config.ServerConfig, key string, args map[string]string) string {
	lang := "en"
	if cfg != nil && cfg.Server.I18N.DefaultLanguage != "" {
		lang = cfg.Server.I18N.DefaultLanguage
	}
	return i18n.TranslateFormat(lang, key, args)
}
func schedulerEnabledKey(enabled bool) string {
	if enabled {
		return "cli.scheduler_yes"
	}
	return "cli.scheduler_no"
}
func schedulerStatusText(cfg *config.ServerConfig, status string) string {
	if strings.TrimSpace(status) == "" {
		status = "pending"
	}
	key := map[string]string{"success": "cli.scheduler_status_success", "failed": "cli.scheduler_status_failed", "failure": "cli.scheduler_status_failed", "running": "cli.scheduler_status_running", "skipped": "cli.scheduler_status_skipped", "pending": "cli.scheduler_status_pending", "queued": "cli.scheduler_status_queued", "retrying": "cli.scheduler_status_retrying", "interrupted": "cli.scheduler_status_interrupted"}[strings.ToLower(status)]
	if key == "" {
		return status
	}
	return schedulerText(cfg, key)
}
func schedulerTime(value time.Time) string {
	if value.IsZero() {
		return "-"
	}
	return value.UTC().Format(time.RFC3339)
}
