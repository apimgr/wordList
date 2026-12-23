package app

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/backup"
	commonformat "github.com/apimgr/wordList/src/common/format"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/email"
	"github.com/apimgr/wordList/src/paths"
	openpgp "github.com/apimgr/wordList/src/pgp"
	"github.com/apimgr/wordList/src/privilege"
	"github.com/apimgr/wordList/src/server"
	"golang.org/x/term"
)

func handleMaintenanceCommand(command string, args []string, runtimeOptions ...config.RuntimeCLIConfig) error {
	return handleMaintenanceCommandWithBinaryReplacer(command, args, nil, runtimeOptions...)
}

func handleMaintenanceCommandWithBinaryReplacer(command string, args []string, replaceBinary func(string, string) error, runtimeOptions ...config.RuntimeCLIConfig) error {
	language := maintenanceLanguage(runtimeOptions...)
	switch command {
	case "update":
		if len(args) == 0 {
			return handleUpdateCommandWithBinaryReplacer("yes", nil, replaceBinary, language)
		}
		return handleUpdateCommandWithBinaryReplacer(args[0], args[1:], replaceBinary, language)
	case "backup":
		return handleBackupCommand(args, language)
	case "restore":
		if len(args) != 1 {
			return errors.New(i18n.Translate(language, "cli.server_maintenance_restore_usage"))
		}
		return handleRestoreCommand(args[0], language)
	case "mode":
		if len(args) != 1 {
			return errors.New(i18n.Translate(language, "cli.server_maintenance_mode_usage"))
		}
		return handleMaintenanceMode(args[0], language)
	case "security":
		return handleSecurityReports(args, language)
	case "token":
		return handleTokenMaintenance(args, language)
	case "data":
		return handleDataMaintenance(args, language)
	case "compliance":
		return handleComplianceMaintenance(args, language)
	case "tor":
		return handleTorMaintenance(args)
	case "pgp":
		return handlePGPMaintenance(args, language)
	case "secret":
		return handleSecretMaintenance(args, runtimeOptions...)
	case "email":
		return handleEmailMaintenance(args, runtimeOptions...)
	case "scheduler":
		return handleSchedulerMaintenance(args, language)
	default:
		return errors.New(i18n.TranslateFormat(language, "cli.server_maintenance_unknown_command", map[string]string{"command": command}))
	}
}

func maintenanceLanguage(runtimeOptions ...config.RuntimeCLIConfig) string {
	if len(runtimeOptions) > 0 {
		return i18n.ResolveLanguage(runtimeOptions[0].Lang, "")
	}
	return i18n.ResolveLanguage("", "")
}

func handleEmailMaintenance(args []string, runtimeOptions ...config.RuntimeCLIConfig) error {
	language := maintenanceLanguage(runtimeOptions...)
	if len(args) == 0 || args[0] != "test" {
		return errors.New(i18n.Translate(language, "cli.server_email_usage"))
	}
	args = args[1:]
	recipient, dryRun := "", false
	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch {
		case arg == "--dry-run":
			dryRun = true
		case strings.HasPrefix(arg, "--to="):
			recipient = strings.TrimPrefix(arg, "--to=")
		case arg == "--to" && index+1 < len(args):
			index++
			recipient = args[index]
		default:
			return errors.New(i18n.Translate(language, "cli.server_email_usage"))
		}
	}
	if err := authorizeSecurityMaintenance(language); err != nil {
		return err
	}
	cfg, err := config.LoadFromFiles()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	appURL := server.BuildURL(nil, "")
	parsedURL, err := url.Parse(appURL)
	if err != nil || parsedURL.Hostname() == "" {
		return errors.New(i18n.Translate(language, "cli.server_email_fqdn_error"))
	}
	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	if appName == "" {
		appName = "wordList"
	}
	values := map[string]string{
		"app_name": appName, "app_url": appURL, "fqdn": parsedURL.Hostname(),
		"ip": "192.168.1.100", "timestamp": time.Now().UTC().Format(time.RFC3339),
		"year":                  fmt.Sprint(time.Now().UTC().Year()),
		"notification_reply_to": cfg.Server.Notifications.Email.ReplyTo,
	}
	templateDir := filepath.Join(paths.ConfigDir(), "template", "email")
	if dryRun {
		validationErrors := email.ValidateTemplateOverrides(templateDir)
		for _, name := range email.TemplateNames() {
			directory := templateDir
			if len(validationErrors) > 0 {
				directory = ""
			}
			template, err := email.LoadTemplate(directory, name)
			if err != nil {
				return fmt.Errorf("validate email template %s: %w", name, err)
			}
			template = localizeOperatorEmailTemplate(name, operatorEmailLanguage(cfg), template)
			subject, body := template.Render(values)
			if _, err := fmt.Fprintf(os.Stdout, "[%s]\nSubject: %s\n%s\n\n", name, subject, body); err != nil {
				return fmt.Errorf("write email template preview: %w", err)
			}
		}
		if len(validationErrors) > 0 {
			for _, validationErr := range validationErrors {
				if _, err := fmt.Fprintln(os.Stderr, validationErr); err != nil {
					return fmt.Errorf("write email template validation error: %w", err)
				}
			}
			return maintenanceExitError{code: 65, message: i18n.Translate(language, "cli.server_email_template_validation_failed")}
		}
		return nil
	}
	if recipient == "" {
		recipient = strings.TrimSpace(cfg.Server.Notifications.Email.ReplyTo)
	}
	if recipient == "" {
		return errors.New(i18n.Translate(language, "cli.server_email_recipient_required"))
	}
	if strings.TrimSpace(cfg.Server.Notifications.Email.From.Email) == "" {
		cfg.Server.Notifications.Email.From.Email = "no-reply@" + parsedURL.Hostname()
	}
	if strings.TrimSpace(cfg.Server.Notifications.Email.From.Name) == "" {
		cfg.Server.Notifications.Email.From.Name = appName
	}
	template, err := email.LoadTemplate(templateDir, "test")
	if err != nil {
		return err
	}
	template = localizeOperatorEmailTemplate("test", operatorEmailLanguage(cfg), template)
	subject, body := template.Render(values)
	subject = "[TEST] " + subject
	manager := email.NewManager(smtpConfigFrom(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := manager.Check(ctx); err != nil {
		return fmt.Errorf("SMTP is not ready: %w", err)
	}
	message := email.Message{
		FromName: cfg.Server.Notifications.Email.From.Name, FromEmail: cfg.Server.Notifications.Email.From.Email,
		ReplyTo: cfg.Server.Notifications.Email.ReplyTo, To: recipient, Subject: subject,
		Text: body, MessageDomain: parsedURL.Hostname(),
	}
	sendingMessage := i18n.TranslateFormat(language, "cli.server_email_sending", map[string]string{
		"recipient": recipient,
		"subject":   subject,
	})
	if _, err := fmt.Fprintln(os.Stdout, sendingMessage); err != nil {
		return fmt.Errorf("write email test confirmation: %w", err)
	}
	if err := manager.Send(ctx, message); err != nil {
		return fmt.Errorf("send test email: %w", err)
	}
	store, err := database.OpenSQLite(filepath.Join(paths.DatabaseDir(), "server.db"), 2)
	if err != nil {
		return fmt.Errorf("open audit database: %w", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_log (level,category,action,target_type,target_id,details,success) VALUES ('info','email','test_sent','template','test','SMTP test message sent',1)`)
		return err
	}); err != nil {
		return fmt.Errorf("record email test in audit log: %w", err)
	}
	return nil
}

type maintenanceExitError struct {
	code    int
	message string
}

func (err maintenanceExitError) Error() string { return err.message }
func (err maintenanceExitError) ExitCode() int { return err.code }

func handleSecurityReports(args []string, languages ...string) error {
	language := maintenanceLanguageCode(languages...)
	action, status, output, trackingID, err := parseSecurityMaintenanceArgs(args)
	if err != nil {
		return err
	}
	if err := authorizeSecurityMaintenance(); err != nil {
		return err
	}
	_, cfg, err := prepareBackupContext()
	if err != nil {
		return err
	}
	store, err := database.OpenSQLite(filepath.Join(paths.DatabaseDir(), "server.db"), 2)
	if err != nil {
		return fmt.Errorf("open security report database: %w", err)
	}
	defer func() { _ = store.Close() }()
	if action == "update" {
		update, err := parseSecurityReportUpdate(args[2:])
		if err != nil {
			return err
		}
		oldStatus, newStatus, err := store.UpdateSecurityReport(context.Background(), trackingID, update)
		if err != nil {
			return err
		}
		server.RecordSecurityEvent("security.report_updated", map[string]string{
			"tracking_id": trackingID, "old_status": oldStatus, "new_status": newStatus,
		})
		server.RecordAudit(serverAuditEvent("security.report_updated", map[string]any{"tracking_id": trackingID, "old_status": oldStatus, "new_status": newStatus}))
		sendSecurityReportStatusNotice(cfg, store, trackingID, newStatus, update)
		_, err = fmt.Fprintf(os.Stdout, "Security report updated: %s\n", trackingID)
		return err
	}
	return runSecurityReportAction(store, action, status, output, trackingID, os.Stdout, language)
}

func sendSecurityReportStatusNotice(cfg *config.ServerConfig, store *database.Store, trackingID, status string, update database.SecurityReportUpdate) {
	if cfg == nil || store == nil {
		return
	}
	contact, err := store.SecurityReportContact(context.Background(), trackingID, cfg.Secrets.EncryptionKey)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("WARN: security report %s status update recorded but researcher contact is unavailable", trackingID)
		}
		return
	}
	lang, err := store.SecurityReportLanguage(context.Background(), trackingID)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Printf("WARN: security report %s status update recorded but researcher language is unavailable", trackingID)
		}
		return
	}
	lang = researcherEmailLanguage(cfg, lang)
	appURL := server.BuildURL(nil, "")
	parsedURL, err := url.Parse(appURL)
	if err != nil || parsedURL.Hostname() == "" {
		log.Printf("WARN: security report %s status update recorded but email host could not be resolved", trackingID)
		return
	}
	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	if appName == "" {
		appName = "wordList"
	}
	fromName := strings.TrimSpace(cfg.Server.Notifications.Email.From.Name)
	if fromName == "" {
		fromName = appName
	}
	fromEmail := strings.TrimSpace(cfg.Server.Notifications.Email.From.Email)
	if fromEmail == "" {
		fromEmail = "no-reply@" + parsedURL.Hostname()
	}
	comment, disclosureDate := "", ""
	if update.ResearcherNote != nil && strings.TrimSpace(*update.ResearcherNote) != "" {
		comment = strings.TrimSpace(*update.ResearcherNote)
	}
	if update.DisclosureDate != nil && strings.TrimSpace(*update.DisclosureDate) != "" {
		disclosureDate = strings.TrimSpace(*update.DisclosureDate)
	}
	subject, body := securityReportStatusEmailContent(lang, appName, trackingID, status, comment, disclosureDate)
	template, err := email.LoadTemplate(filepath.Join(paths.ConfigDir(), "template", "email"), "security_status")
	if err != nil {
		log.Printf("WARN: security report %s status update recorded but email template is unavailable", trackingID)
		return
	}
	subject, body = template.Render(map[string]string{"subject": subject, "translated_body": body})
	manager := email.NewManager(smtpConfigFrom(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := manager.Check(ctx); err != nil {
		log.Printf("WARN: security report %s status update recorded but SMTP is unavailable", trackingID)
		return
	}
	message := email.Message{
		FromName: fromName, FromEmail: fromEmail, ReplyTo: strings.TrimSpace(cfg.Server.Notifications.Email.ReplyTo),
		To: contact["email"], Subject: subject,
		Text: body, MessageDomain: parsedURL.Hostname(),
	}
	if err := manager.Send(ctx, message); err != nil {
		log.Printf("WARN: security report %s status update recorded but researcher email delivery failed", trackingID)
	}
}

func securityReportStatusEmailContent(lang, appName, trackingID, status, comment, disclosureDate string) (string, string) {
	values := map[string]string{
		"app_name": appName, "tracking_id": trackingID, "status": status,
		"comment": comment, "disclosure_date": disclosureDate,
	}
	return i18n.TranslateFormat(lang, "email.security_status_subject", values),
		i18n.TranslateFormat(lang, "email.security_status_body", values)
}

func researcherEmailLanguage(cfg *config.ServerConfig, language string) string {
	if cfg == nil || !i18n.IsSupported(language) {
		return "en"
	}
	cfg.ReadLock()
	defer cfg.ReadUnlock()
	for _, available := range cfg.Server.I18N.AvailableLanguages {
		if available == language {
			return language
		}
	}
	return "en"
}

func runSecurityReportAction(store *database.Store, action, status, output, trackingID string, stdout io.Writer, languages ...string) error {
	language := maintenanceLanguageCode(languages...)
	switch action {
	case "list", "show":
		reports, err := store.ListSecurityReports(context.Background(), status)
		if err != nil {
			return err
		}
		if action == "show" {
			for _, report := range reports {
				if report.TrackingID == trackingID {
					_, err := fmt.Fprintf(stdout, "Tracking ID: %s\nStatus: %s\nSeverity: %s\nComponent: %s\nCreated: %s\nUpdated: %s\nResearcher comment: %s\nDisclosure date: %s\n", report.TrackingID, report.Status, report.Severity, report.Component, commonformat.FormatTimeInZone(report.CreatedAt, language, commonformat.ConfiguredTimeZone()), commonformat.FormatTimeInZone(report.UpdatedAt, language, commonformat.ConfiguredTimeZone()), report.ResearcherComment, report.DisclosureDate)
					return err
				}
			}
			return errors.New("security report not found")
		}
		writer := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		if _, err := fmt.Fprintln(writer, "TRACKING ID\tSTATUS\tSEVERITY\tCOMPONENT\tCREATED\tUPDATED"); err != nil {
			return err
		}
		for _, report := range reports {
			if _, err := fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\n", report.TrackingID, report.Status, report.Severity, report.Component, commonformat.FormatTimeInZone(report.CreatedAt, language, commonformat.ConfiguredTimeZone()), commonformat.FormatTimeInZone(report.UpdatedAt, language, commonformat.ConfiguredTimeZone())); err != nil {
				return err
			}
		}
		return writer.Flush()
	case "export":
		payload, err := store.ExportSecurityReport(context.Background(), trackingID)
		if err != nil {
			return err
		}
		if output == "-" {
			if _, err := stdout.Write(payload); err != nil {
				return fmt.Errorf("write encrypted report: %w", err)
			}
			return nil
		}
		if output == "" {
			output = trackingID + ".asc"
		}
		file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return fmt.Errorf("create encrypted report export: %w", err)
		}
		written, writeErr := file.Write(payload)
		if writeErr != nil || written != len(payload) {
			_ = file.Close()
			_ = os.Remove(output)
			if writeErr == nil {
				writeErr = errors.New("short write")
			}
			return fmt.Errorf("write encrypted report export: %w", writeErr)
		}
		if err := file.Close(); err != nil {
			_ = os.Remove(output)
			return fmt.Errorf("close encrypted report export: %w", err)
		}
		log.Printf("security.report_exported tracking_id=%q", trackingID)
		_, err = fmt.Fprintln(stdout, output)
		return err
	}
	return errors.New("unsupported security report action")
}

func parseSecurityMaintenanceArgs(args []string) (action, status, output, trackingID string, err error) {
	if len(args) == 0 {
		return "", "", "", "", errors.New("usage: --maintenance security {list [--status STATUS]|show TRACKING_ID|export TRACKING_ID [--output FILE]}")
	}
	action = args[0]
	switch action {
	case "list":
		if len(args) == 3 && args[1] == "--status" {
			status = args[2]
		} else if len(args) != 1 {
			return "", "", "", "", errors.New("usage: --maintenance security list [--status STATUS]")
		}
	case "show":
		if len(args) != 2 {
			return "", "", "", "", errors.New("usage: --maintenance security show TRACKING_ID")
		}
		trackingID = args[1]
	case "export":
		if len(args) != 2 && len(args) != 4 || len(args) == 4 && args[2] != "--output" {
			return "", "", "", "", errors.New("usage: --maintenance security export TRACKING_ID [--output FILE]")
		}
		trackingID = args[1]
		if len(args) == 4 {
			output = args[3]
		}
	case "update":
		if len(args) < 4 {
			return "", "", "", "", errors.New("usage: --maintenance security update TRACKING_ID [--status STATUS] [--comment TEXT] [--disclosure-date YYYY-MM-DD] [--severity LEVEL]")
		}
		trackingID = args[1]
	default:
		return "", "", "", "", fmt.Errorf("unknown security report action %q", action)
	}
	return action, status, output, trackingID, nil
}

func parseSecurityReportUpdate(args []string) (database.SecurityReportUpdate, error) {
	var update database.SecurityReportUpdate
	seen := map[string]bool{}
	for len(args) > 0 {
		if len(args) < 2 || !strings.HasPrefix(args[0], "--") || seen[args[0]] {
			return database.SecurityReportUpdate{}, errors.New("invalid security report update arguments")
		}
		flag, value := args[0], args[1]
		seen[flag] = true
		switch flag {
		case "--status":
			update.Status = &value
		case "--comment":
			update.ResearcherNote = &value
		case "--disclosure-date":
			update.DisclosureDate = &value
		case "--severity":
			update.Severity = &value
		default:
			return database.SecurityReportUpdate{}, fmt.Errorf("unknown security report update option %q", flag)
		}
		args = args[2:]
	}
	if update.Status == nil && update.ResearcherNote == nil && update.DisclosureDate == nil && update.Severity == nil {
		return database.SecurityReportUpdate{}, errors.New("security report update requires at least one field")
	}
	return update, nil
}

func authorizeSecurityMaintenance(languages ...string) error {
	language := i18n.ResolveLanguage("", "")
	if len(languages) > 0 {
		language = i18n.ResolveLanguage(languages[0], "")
	}
	if privilege.IsElevated() {
		return nil
	}
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("identify current user: %w", err)
	}
	if current.Username != "wordList" {
		return errors.New(i18n.Translate(language, "cli.server_security_requires_admin"))
	}
	_, cfg, err := prepareBackupContext()
	if err != nil {
		return err
	}
	token, err := promptSecret(i18n.Translate(language, "cli.server_operator_token_prompt"))
	if err != nil {
		return err
	}
	if !cfg.Secrets.OperatorTokenValid() || subtle.ConstantTimeCompare([]byte(token), []byte(cfg.Secrets.Server.Token)) != 1 {
		return errors.New(i18n.Translate(language, "cli.server_operator_token_invalid"))
	}
	return nil
}

func handleBackupCommand(args []string, languages ...string) (returnErr error) {
	language := maintenanceLanguageCode(languages...)
	if len(args) > 0 && args[0] == "test" {
		return handleBackupTest(args[1:], language)
	}
	includeSSL, includeData := false, false
	filename := ""
	for _, arg := range args {
		switch arg {
		case "--include-ssl":
			includeSSL = true
		case "--include-data":
			includeData = true
		default:
			if filename != "" {
				return errors.New(i18n.Translate(language, "cli.server_backup_usage"))
			}
			filename = arg
		}
	}
	identity, cfg, err := prepareBackupContext()
	if err != nil {
		return err
	}
	if cfg.BackupPasswordUnreadable() {
		return errors.New("configured backup password cannot be decrypted")
	}
	databasePath := filepath.Join(paths.DatabaseDir(), "server.db")
	if !storeRemote(cfg) {
		databasePath, err = configuredSQLiteDatabasePath(cfg.Server.Database, databasePath)
		if err != nil {
			return err
		}
	}
	store, err := openConfiguredDatabase(cfg, databasePath, 2)
	if err != nil {
		return fmt.Errorf("open backup database: %w", err)
	}
	appSecrets, err := readAppSecrets(store)
	if err != nil {
		_ = store.Close()
		return fmt.Errorf("read application secrets for backup: %w", err)
	}
	if storeRemote(cfg) {
		snapshotDir, snapshotErr := backup.NewProjectTempDir("backup-db-")
		if snapshotErr != nil {
			_ = store.Close()
			return fmt.Errorf("create temporary remote database backup snapshot: %w", snapshotErr)
		}
		defer func() {
			if cleanupErr := os.RemoveAll(snapshotDir); cleanupErr != nil {
				returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary remote database backup snapshot: %w", cleanupErr))
			}
		}()
		snapshotCache, cacheErr := database.OpenSQLiteCache(filepath.Join(snapshotDir, "server.db"), 0, false)
		if cacheErr != nil {
			_ = store.Close()
			return fmt.Errorf("open temporary remote database backup snapshot: %w", cacheErr)
		}
		if cacheErr = snapshotCache.SetEncryptionKey(cfg.Secrets.EncryptionKey); cacheErr == nil {
			cacheErr = snapshotCache.SyncFull(context.Background(), store)
		}
		closeCacheErr := snapshotCache.Close()
		if cacheErr != nil {
			_ = store.Close()
			return errors.Join(fmt.Errorf("snapshot remote database for backup: %w", cacheErr), closeCacheErr)
		}
		if closeCacheErr != nil {
			_ = store.Close()
			return fmt.Errorf("close temporary remote database backup snapshot: %w", closeCacheErr)
		}
		databasePath = filepath.Join(snapshotDir, "server.db")
	}
	if err := store.Close(); err != nil {
		return fmt.Errorf("close backup database after reading application secrets: %w", err)
	}
	options := backupOptions(cfg, includeSSL, includeData, filename)
	if storeRemote(cfg) {
		options.Database = databasePath
		log.Printf("INFO: backup database driver=%s; remote contents were exported to the local backup snapshot", cfg.Server.Database.EffectiveDriver())
	} else {
		options.Database = databasePath
	}
	options.AppSecrets = appSecrets
	result, err := backup.Create(options)
	if err != nil {
		return err
	}
	if identity != nil {
		if err := privilege.ChownServiceFile(result.Path); err != nil {
			_ = os.Remove(result.Path)
			return err
		}
	}
	for _, warning := range result.Warnings {
		if _, err := fmt.Fprintf(os.Stderr, "WARN: %s\n", warning); err != nil {
			return fmt.Errorf("write backup warning: %w", err)
		}
	}
	_, err = fmt.Fprintln(os.Stdout, result.Path)
	return err
}

func handleBackupTest(args []string, languages ...string) error {
	language := maintenanceLanguageCode(languages...)
	if len(args) > 1 {
		return errors.New(i18n.Translate(language, "cli.server_backup_test_usage"))
	}
	_, cfg, err := prepareBackupContext()
	if err != nil {
		return err
	}
	path := ""
	archives := make([]string, 0, 3)
	if len(args) == 1 {
		path = args[0]
		archives = append(archives, path)
	} else {
		path, err = newestBackup(paths.BackupDir(), language)
		if err != nil {
			return err
		}
		archives = backupTestArchives(paths.BackupDir(), path)
	}
	password := ""
	for _, archive := range archives {
		encrypted, inspectErr := isEncryptedBackup(archive)
		if inspectErr != nil {
			return inspectErr
		}
		if encrypted {
			password = os.Getenv("WORDLIST_BACKUP_PASSWORD")
			if password == "" {
				if !term.IsTerminal(int(os.Stdin.Fd())) {
					return errors.New("backup password is required; set WORDLIST_BACKUP_PASSWORD or run this command in a terminal")
				}
				password, err = promptBackupPassword(language)
				if err != nil {
					return err
				}
			}
			break
		}
	}
	for _, archive := range archives {
		manifest, verifyErr := backup.Verify(archive, password, restoreLimits(cfg))
		if verifyErr != nil {
			return fmt.Errorf("verify backup %s: %w", filepath.Base(archive), verifyErr)
		}
		if _, err := fmt.Fprintln(os.Stdout, backupVerifiedMessage(language, filepath.Base(archive), commonformat.FormatTimeInZone(manifest.SnapshotAt, language, commonformat.ConfiguredTimeZone()), commonformat.Count(int64(len(manifest.Files)), cfg.Server.I18N.DefaultLanguage))); err != nil {
			return err
		}
	}
	return nil
}

func backupTestArchives(directory, fullPath string) []string {
	archives := []string{fullPath}
	for _, name := range []string{"wordList-daily.tar.gz", "wordList-daily.tar.gz.enc", "wordList-hourly.tar.gz", "wordList-hourly.tar.gz.enc"} {
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err == nil && info.Mode().IsRegular() {
			archives = append(archives, path)
		}
	}
	return archives
}

func handleRestoreCommand(path string, languages ...string) error {
	language := maintenanceLanguageCode(languages...)
	_, cfg, err := prepareBackupContext()
	if err != nil {
		return err
	}
	encryptedArchive, err := isEncryptedBackup(path)
	if err != nil {
		return err
	}
	newBackupPassword, passwordMissing := backupPasswordForRestore(encryptedArchive, os.Getenv("WORDLIST_BACKUP_PASSWORD_NEW"))
	if passwordMissing {
		return errors.New(i18n.Translate(language, "cli.server_backup_new_password_required"))
	}
	archivePassword := os.Getenv("WORDLIST_BACKUP_PASSWORD")
	if !paths.IsApplicationContainer() && cfg.Server.PIDFile {
		active, err := privilege.PIDFileActive(paths.PIDFile())
		if err != nil {
			return err
		}
		if active {
			return errors.New(i18n.Translate(language, "cli.server_restore_stop_server"))
		}
	}
	databasePath := filepath.Join(paths.DatabaseDir(), "server.db")
	if !storeRemote(cfg) {
		databasePath, err = configuredSQLiteDatabasePath(cfg.Server.Database, databasePath)
		if err != nil {
			return err
		}
	}
	info, statErr := os.Stat(databasePath)
	emptyDatabase := errors.Is(statErr, fs.ErrNotExist) || statErr == nil && info.Size() == 0
	remoteState := database.RestoreState{}
	var inspectErr error
	if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return fmt.Errorf("inspect database before restore: %w", statErr)
	}
	if storeRemote(cfg) {
		remoteStore, err := openConfiguredDatabase(cfg, databasePath, 2)
		if err != nil {
			return fmt.Errorf("open remote database before restore: %w", err)
		}
		remoteState, inspectErr = remoteStore.InspectRestoreState(context.Background())
		closeErr := remoteStore.Close()
		if inspectErr != nil {
			return fmt.Errorf("inspect remote database before restore: %w", inspectErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close remote database after restore inspection: %w", closeErr)
		}
		emptyDatabase = !remoteState.HasData
	}
	authorized := privilege.IsElevated() || emptyDatabase
	if !authorized {
		current, err := user.Current()
		if err != nil {
			return fmt.Errorf("identify current user: %w", err)
		}
		if current.Username != "wordList" {
			return errors.New(i18n.Translate(language, "cli.server_restore_requires_admin"))
		}
		token, err := promptSecret(i18n.Translate(language, "cli.server_restore_token_prompt"))
		if err != nil {
			return err
		}
		authorized = cfg.Secrets.OperatorTokenValid() && subtle.ConstantTimeCompare([]byte(token), []byte(cfg.Secrets.Server.Token)) == 1
		if !authorized {
			return errors.New(i18n.Translate(language, "cli.server_operator_token_invalid"))
		}
	}
	remote := storeRemote(cfg)
	archiveHasSQLite := false
	keepLiveKeyMaterial := false
	restoreDatabasePath := databasePath
	var restoreTempDir string
	if remote {
		restoreTempDir, err = backup.NewProjectTempDir("restore-db-")
		if err != nil {
			return fmt.Errorf("create temporary remote restore source: %w", err)
		}
		defer func() { _ = os.RemoveAll(restoreTempDir) }()
		restoreDatabasePath = filepath.Join(restoreTempDir, "server.db")
	}
	manifest, err := backup.Restore(path, archivePassword, backup.RestoreOptions{
		ConfigDir: paths.ConfigDir(), DataDir: paths.DataDir(), Database: restoreDatabasePath,
		CachePath: func() string {
			if remote {
				return cfg.Server.Database.Cache.Path
			}
			return ""
		}(),
		Limits: restoreLimits(cfg), OperatorToken: cfg.Secrets.Server.Token,
		Authorized: authorized, Confirm: func() (bool, error) { return confirmRestore(language) },
		PasswordPrompt: func() (string, error) { return promptBackupPassword(language) },
		Audit:          backupAudit,
		BeforeInstall: func(contents map[string][]byte, archivedSecrets map[string]string) error {
			archiveHasSQLite = contents["server.db"] != nil
			if encryptedArchive {
				secrets, exists := contents["secrets.yml"]
				if !exists {
					return errors.New("encrypted backup does not contain secrets.yml for password storage")
				}
				updated, err := config.SetBackupPasswordInSecretsYAML(secrets, newBackupPassword)
				if err != nil {
					return fmt.Errorf("prepare restored backup password: %w", err)
				}
				contents["secrets.yml"] = updated
			}
			if !remote {
				return nil
			}
			liveStore, err := openConfiguredDatabase(cfg, databasePath, 2)
			if err != nil {
				return fmt.Errorf("open live remote database for key material comparison: %w", err)
			}
			liveState, inspectErr := liveStore.InspectRestoreState(context.Background())
			closeErr := liveStore.Close()
			if inspectErr != nil {
				return fmt.Errorf("inspect live remote state for restore comparison: %w", inspectErr)
			}
			if closeErr != nil {
				return fmt.Errorf("close remote database after key material comparison: %w", closeErr)
			}
			archiveInstallationSecret := archivedSecrets["installation_secret"]
			archiveFingerprint := archivedSecrets["pgp.fingerprint"]
			var mismatches []string
			if liveState.HasData && (liveState.InstallationSecret == "" || archiveInstallationSecret == "" || subtle.ConstantTimeCompare([]byte(liveState.InstallationSecret), []byte(archiveInstallationSecret)) != 1) {
				mismatches = append(mismatches, "installation_secret")
			}
			if liveState.HasData && (liveState.PGPFingerprint == "" || archiveFingerprint == "" || !strings.EqualFold(liveState.PGPFingerprint, archiveFingerprint)) {
				mismatches = append(mismatches, "pgp_fingerprint")
			}
			if publicKey, exists := contents[filepath.ToSlash(filepath.Join("security", "pgp.pub.asc"))]; exists {
				actualFingerprint, err := openpgp.Fingerprint(publicKey)
				if err != nil || archiveFingerprint != "" && !strings.EqualFold(actualFingerprint, archiveFingerprint) {
					mismatches = append(mismatches, "archive_pgp_fingerprint")
				}
			}
			if len(mismatches) > 0 {
				keepLiveKeyMaterial = true
				for name := range contents {
					base := filepath.Base(filepath.FromSlash(name))
					if strings.HasPrefix(base, "pgp.") || base == "keyservers.state" {
						delete(contents, name)
					}
				}
				log.Printf("WARN: restore.key_material_kept mismatch=%s", strings.Join(mismatches, ","))
			}
			return nil
		},
		AppSecretsWriter: func(values map[string]string) error {
			restoredConfig, err := config.LoadFromFiles()
			if err != nil {
				return fmt.Errorf("load restored database configuration: %w", err)
			}
			if remote {
				if err := config.SaveDatabaseSettings(restoredConfig, cfg.Server.Database); err != nil {
					return fmt.Errorf("preserve target remote database settings: %w", err)
				}
				restoredConfig, err = config.LoadFromFiles()
				if err != nil {
					return fmt.Errorf("reload target remote database settings: %w", err)
				}
			}
			configuredPath := databasePath
			if !storeRemote(restoredConfig) {
				configuredPath, err = configuredSQLiteDatabasePath(restoredConfig.Server.Database, databasePath)
				if err != nil {
					return err
				}
			}
			store, err := openConfiguredDatabase(restoredConfig, configuredPath, 2)
			if err != nil {
				return fmt.Errorf("open restored database for application secrets: %w", err)
			}
			defer func() { _ = store.Close() }()
			if storeRemote(restoredConfig) {
				if keepLiveKeyMaterial || archiveHasSQLite {
					return nil
				}
				_, err = store.RestoreAppSecretsIfAbsent(context.Background(), values)
				return err
			}
			return replaceAppSecrets(store, values)
		},
	})
	if err != nil {
		return err
	}
	if remote && archiveHasSQLite && !keepLiveKeyMaterial {
		if info, err := os.Stat(restoreDatabasePath); err == nil && info.Mode().IsRegular() {
			restoredConfig, configErr := config.LoadFromFiles()
			if configErr != nil {
				return fmt.Errorf("load restored database configuration: %w", configErr)
			}
			store, openErr := openConfiguredDatabase(restoredConfig, databasePath, 2)
			if openErr != nil {
				return fmt.Errorf("open remote database for restore seeding: %w", openErr)
			}
			seeded, seedErr := store.SeedFromSQLite(context.Background(), restoreDatabasePath)
			closeErr := store.Close()
			if seedErr != nil {
				return fmt.Errorf("seed empty remote database from restored SQLite data: %w", seedErr)
			}
			if closeErr != nil {
				return fmt.Errorf("close remote database after restore seeding: %w", closeErr)
			}
			if !seeded {
				log.Printf("INFO: restored SQLite data was not applied because the remote database already contains data")
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect restored SQLite data: %w", err)
		}
	}
	restoredConfig, configErr := config.LoadFromFiles()
	if configErr != nil {
		log.Printf("WARN: restored configuration could not be loaded for PGP publication: %v", configErr)
	} else if configuredPath, pathErr := configuredStorePath(restoredConfig, databasePath); pathErr != nil {
		log.Printf("WARN: restored PGP keyserver publication will retry: %v", pathErr)
	} else if store, openErr := openConfiguredDatabase(restoredConfig, configuredPath, 2); openErr != nil {
		log.Printf("WARN: restored PGP keyserver publication will retry: %v", openErr)
	} else if publishErr := publishRestoredPGPKey(store, restoredConfig); publishErr != nil {
		log.Printf("WARN: restored PGP keyserver publication will retry: %v", publishErr)
		_ = store.Close()
	} else {
		_ = store.Close()
	}
	_, err = fmt.Fprintln(os.Stdout, backupRestoredMessage(language, filepath.Base(path), commonformat.FormatTimeInZone(manifest.SnapshotAt, language, commonformat.ConfiguredTimeZone())))
	return err
}

func backupVerifiedMessage(language, filename, timestamp, fileCount string) string {
	return i18n.TranslateFormat(language, "cli.server_backup_verified", map[string]string{
		"filename":  filename,
		"timestamp": timestamp,
		"count":     fileCount,
	})
}

func backupRestoredMessage(language, filename, timestamp string) string {
	return i18n.TranslateFormat(language, "cli.server_backup_restored", map[string]string{
		"filename":  filename,
		"timestamp": timestamp,
	})
}

func storeRemote(cfg *config.ServerConfig) bool {
	return cfg != nil && cfg.Server.Database.EffectiveDriver() != "sqlite"
}

func configuredStorePath(cfg *config.ServerConfig, defaultPath string) (string, error) {
	if storeRemote(cfg) {
		return defaultPath, nil
	}
	return configuredSQLiteDatabasePath(cfg.Server.Database, defaultPath)
}

func publishRestoredPGPKey(store *database.Store, cfg *config.ServerConfig) error {
	if store == nil {
		return errors.New("restored database is unavailable for PGP publication")
	}
	var err error
	installationSecret, err := store.InstallationSecret(context.Background())
	if err != nil {
		return err
	}
	files, err := openpgp.NewFiles(paths.ConfigDir(), installationSecret)
	if err != nil {
		return err
	}
	pair, err := files.LoadPair()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := files.SavePublicArchive(pair); err != nil {
		return err
	}
	state, err := openpgp.OpenKeyserverState(paths.ConfigDir())
	if err != nil {
		return err
	}
	return openpgp.PublishKey(context.Background(), state, cfg.Web.Security.Keyservers, pair.Fingerprint, pair.Public, time.Now, func(host, fingerprint, message string) {
		log.Printf("security.pgp_keyserver host=%s fingerprint=%s result=deferred error=%q", host, fingerprint, message)
	})
}

func prepareBackupContext() (*privilege.Identity, *config.ServerConfig, error) {
	directories := privilege.Directories{
		Config: paths.ConfigDir(), Data: paths.DataDir(), Cache: paths.CacheDir(),
		Log: paths.LogDir(), Backup: paths.BackupDir(), PID: paths.PIDFile(), DB: paths.DatabaseDir(),
	}
	var identity *privilege.Identity
	var err error
	if privilege.IsElevated() {
		identity, err = privilege.PrepareSystem(directories)
	} else {
		err = privilege.PrepareUser(directories)
	}
	if err != nil {
		return nil, nil, err
	}
	cfg, err := config.LoadFromFiles()
	if err != nil {
		return nil, nil, fmt.Errorf("load backup configuration: %w", err)
	}
	if identity != nil {
		if err := privilege.ChownConfigTree(paths.ConfigDir(), identity); err != nil {
			return nil, nil, fmt.Errorf("secure configuration ownership: %w", err)
		}
	}
	return identity, cfg, nil
}

func backupOptions(cfg *config.ServerConfig, includeSSL, includeData bool, filename string) backup.Options {
	retention := cfg.Server.Backup.Retention
	mode := fs.FileMode(0700)
	if privilege.IsElevated() {
		mode = 0755
	}
	options := backup.Options{
		ProjectName: "wordList", Version: Version, BackupDir: paths.BackupDir(),
		ConfigDir: paths.ConfigDir(), DataDir: paths.DataDir(),
		Database: filepath.Join(paths.DatabaseDir(), "server.db"), Password: cfg.BackupPassword(),
		Compliance: cfg.ComplianceEnabled(), IncludeSSL: includeSSL, IncludeData: includeData,
		Filename: filename, DirectoryMode: mode,
		DiskThreshold: cfg.Server.Backup.DiskThreshold,
		Retention: backup.Retention{MaxBackups: retention.MaxBackups, KeepWeekly: retention.KeepWeekly,
			KeepMonthly: retention.KeepMonthly, KeepYearly: retention.KeepYearly, MaxTotalSize: retention.MaxTotalSize},
		Audit: backupAudit,
	}
	if storeRemote(cfg) {
		options.CachePath = cfg.Server.Database.Cache.Path
	}
	return options
}

func readAppSecrets(store *database.Store) (map[string]string, error) {
	rows, err := store.ReadDB().Query(`SELECT name, value FROM app_secrets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	secrets := make(map[string]string)
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			return nil, err
		}
		secrets[name] = value
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return secrets, nil
}

func replaceAppSecrets(store *database.Store, secrets map[string]string) error {
	ctx := context.Background()
	names := make([]string, 0, len(secrets))
	for name := range secrets {
		names = append(names, name)
	}
	sort.Strings(names)
	return store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets`); err != nil {
			return err
		}
		for _, name := range names {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?)`, name, secrets[name], time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
		return nil
	})
}

func backupAudit(event string, fields map[string]any) {
	severity := "info"
	result := "success"
	switch event {
	case "backup.failed", "backup.password_unreadable", "backup.verification_failed", "backup.skipped_disk_full":
		severity = "error"
		result = "failure"
	case "backup.corrupt_base_header":
		severity = "warn"
		result = "failure"
	}
	server.RecordAudit(audit.Event{
		Event: event, Category: "backup", Severity: severity,
		Actor: audit.Actor{Type: "system"}, Result: result, Source: "scheduler", Details: fields,
	})
	log.Printf("backup event=%s", event)
}

func newestBackup(directory string, languages ...string) (string, error) {
	path, err := findLatestFullBackup(directory)
	if err != nil {
		return "", err
	}
	if path == "" {
		language := maintenanceLanguageCode(languages...)
		return "", errors.New(i18n.Translate(language, "cli.server_backup_no_full_backup"))
	}
	return path, nil
}

func latestFullBackup(directory string) (string, error) {
	path, err := findLatestFullBackup(directory)
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", nil
	}
	return filepath.Base(path), nil
}

func findLatestFullBackup(directory string) (string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("read backup directory: %w", err)
	}
	candidates := make([]string, 0)
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), "wordList_backup_") &&
			(strings.HasSuffix(entry.Name(), ".tar.gz") || strings.HasSuffix(entry.Name(), ".tar.gz.enc")) {
			candidates = append(candidates, filepath.Join(directory, entry.Name()))
		}
	}
	if len(candidates) == 0 {
		return "", nil
	}
	sort.Sort(sort.Reverse(sort.StringSlice(candidates)))
	return candidates[0], nil
}

func confirmRestore(languages ...string) (bool, error) {
	language := maintenanceLanguageCode(languages...)
	if _, err := fmt.Fprint(os.Stderr, i18n.Translate(language, "cli.server_restore_confirm_prompt")); err != nil {
		return false, fmt.Errorf("write restore confirmation prompt: %w", err)
	}
	var answer string
	if _, err := fmt.Fscan(os.Stdin, &answer); err != nil {
		return false, fmt.Errorf("read restore confirmation: %w", err)
	}
	return answer == "RESTORE", nil
}

func promptBackupPassword(languages ...string) (string, error) {
	language := maintenanceLanguageCode(languages...)
	return promptSecret(i18n.Translate(language, "cli.server_backup_password_prompt"))
}

func maintenanceLanguageCode(languages ...string) string {
	if len(languages) > 0 {
		return i18n.ResolveLanguage(languages[0], "")
	}
	return i18n.ResolveLanguage("", "")
}

func restoreLimits(cfg *config.ServerConfig) backup.Limits {
	limits := backup.DefaultLimits()
	if cfg == nil {
		return limits
	}
	if value := parseBackupSize(cfg.Server.Restore.MaxArchiveSize); value > 0 {
		limits.MaxArchiveSize = value
	}
	if value := parseBackupSize(cfg.Server.Restore.MaxExpandedSize); value > 0 {
		limits.MaxExpandedSize = value
	}
	if value := parseBackupSize(cfg.Server.Restore.MaxFileSize); value > 0 {
		limits.MaxFileSize = value
	}
	if cfg.Server.Restore.MaxFiles > 0 {
		limits.MaxFiles = cfg.Server.Restore.MaxFiles
	}
	if cfg.Server.Restore.MaxRatio > 0 {
		limits.MaxRatio = cfg.Server.Restore.MaxRatio
	}
	return limits
}

func parseBackupSize(value string) int64 {
	value = strings.ToUpper(strings.TrimSpace(value))
	if value == "" {
		return 0
	}
	multiplier := int64(1)
	for _, unit := range []struct {
		suffix string
		factor int64
	}{{"KIB", 1 << 10}, {"MIB", 1 << 20}, {"GIB", 1 << 30}, {"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}, {"K", 1 << 10}, {"M", 1 << 20}, {"G", 1 << 30}, {"B", 1}} {
		if strings.HasSuffix(value, unit.suffix) {
			multiplier = unit.factor
			value = strings.TrimSpace(strings.TrimSuffix(value, unit.suffix))
			break
		}
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount <= 0 || amount > int64(^uint64(0)>>1)/multiplier {
		return 0
	}
	return amount * multiplier
}

func isEncryptedBackup(path string) (bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return false, fmt.Errorf("open backup header: %w", err)
	}
	defer func() { _ = file.Close() }()
	var header [5]byte
	count, err := file.Read(header[:])
	if err != nil && count == 0 {
		return false, fmt.Errorf("read backup header: %w", err)
	}
	return count == len(header) && string(header[:]) == "BKUP1", nil
}

func backupPasswordForRestore(encrypted bool, password string) (string, bool) {
	if !encrypted {
		return "", false
	}
	if password == "" {
		return "", true
	}
	return password, false
}

func promptSecret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("a terminal is required to enter this secret securely")
	}
	if _, err := fmt.Fprint(os.Stderr, prompt); err != nil {
		return "", fmt.Errorf("write secure prompt: %w", err)
	}
	value, err := term.ReadPassword(fd)
	if _, printErr := fmt.Fprintln(os.Stderr); err == nil && printErr != nil {
		err = printErr
	}
	if err != nil {
		return "", fmt.Errorf("read secret: %w", err)
	}
	return strings.TrimSpace(string(value)), nil
}
