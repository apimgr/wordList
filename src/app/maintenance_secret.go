package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/paths"
	openpgp "github.com/apimgr/wordList/src/pgp"
	"github.com/apimgr/wordList/src/privilege"
)

func handleSecretMaintenance(args []string, runtimeOptions ...config.RuntimeCLIConfig) error {
	language := maintenanceLanguage(runtimeOptions...)
	if len(args) != 2 || args[0] != "rotate" || args[1] != "encryption_key" && args[1] != "installation_secret" {
		return errors.New(i18n.Translate(language, "cli.server_secret_usage"))
	}
	if err := authorizeSecurityMaintenance(language); err != nil {
		return secretMaintenanceFailure(language, err)
	}
	_, cfg, err := prepareBackupContext()
	if err != nil {
		return secretMaintenanceFailure(language, err)
	}
	if err := ensureEncryptionRotationServerStopped(cfg, runtimeOptions...); err != nil {
		return secretMaintenanceFailure(language, err)
	}
	if args[1] == "encryption_key" {
		if err := confirmEncryptionKeyRotation(cfg, language); err != nil {
			return secretMaintenanceFailure(language, err)
		}
	} else if err := confirmInstallationSecretRotation(cfg, language); err != nil {
		return secretMaintenanceFailure(language, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	store, err := openConfiguredDatabase(cfg, filepath.Join(paths.DatabaseDir(), "server.db"), 2)
	if err != nil {
		return secretMaintenanceFailure(language, err)
	}
	defer func() { _ = store.Close() }()
	if args[1] == "encryption_key" {
		if err := rotateEncryptionKey(ctx, cfg, store); err != nil {
			return secretMaintenanceFailure(language, err)
		}
		if err := completeEncryptionKeyRotationAudit(context.Background(), cfg, store); err != nil {
			return secretMaintenanceFailure(language, err)
		}
		fmt.Println(i18n.Translate(language, "cli.server_secret_encryption_rotated"))
		return nil
	}
	if err := rotateInstallationSecret(ctx, store); err != nil {
		return secretMaintenanceFailure(language, err)
	}
	if err := recoverInstallationSecretRotation(ctx, cfg, store); err != nil {
		return secretMaintenanceFailure(language, err)
	}
	fmt.Println(i18n.Translate(language, "cli.server_secret_installation_rotated"))
	return nil
}

func secretMaintenanceFailure(language string, err error) error {
	if err != nil {
		log.Printf("ERROR: secret.rotation_failed error=%q", sanitizeLogMessage(err.Error()))
	}
	return errors.New(i18n.Translate(language, "cli.server_secret_failed"))
}

func confirmInstallationSecretRotation(cfg *config.ServerConfig, language string) error {
	const phrase = "ROTATE INSTALLATION SECRET"
	if _, err := fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.server_secret_confirm", map[string]string{"phrase": phrase})); err != nil {
		return err
	}
	var answer string
	if _, err := fmt.Fscan(os.Stdin, &answer); err != nil {
		return fmt.Errorf("read rotation confirmation: %w", err)
	}
	if strings.TrimSpace(answer) != phrase {
		return errors.New(i18n.Translate(language, "cli.server_secret_cancelled"))
	}
	if !privilege.IsElevated() {
		token, err := promptSecret(i18n.Translate(language, "cli.server_secret_token_prompt"))
		if err != nil {
			return err
		}
		if !cfg.Secrets.OperatorTokenValid() || subtle.ConstantTimeCompare([]byte(token), []byte(cfg.Secrets.Server.Token)) != 1 {
			return errors.New(i18n.Translate(language, "cli.server_secret_token_invalid"))
		}
	}
	return nil
}

func rotateInstallationSecret(ctx context.Context, store *database.Store) error {
	if store == nil {
		return errors.New("database is required to rotate the installation secret")
	}
	next := make([]byte, 32)
	if _, err := rand.Read(next); err != nil {
		return fmt.Errorf("generate replacement installation secret: %w", err)
	}
	if err := store.RotateInstallationSecret(ctx, next, time.Now().UTC()); err != nil {
		return fmt.Errorf("persist installation-secret rotation: %w", err)
	}
	return nil
}

func recoverInstallationSecretRotation(ctx context.Context, cfg *config.ServerConfig, store *database.Store) error {
	if cfg == nil || store == nil {
		return nil
	}
	current, previous, err := store.InstallationSecretsForValidation(ctx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("load installation secrets for PGP recovery: %w", err)
	}
	files, err := openpgp.NewFiles(paths.ConfigDir(), current)
	if err != nil {
		return fmt.Errorf("open PGP storage for installation-secret recovery: %w", err)
	}
	if err := files.ReencryptPrivateKey(previous); err != nil {
		return fmt.Errorf("finish PGP private-key re-encryption: %w", err)
	}
	pending, err := store.InstallationSecretRotationAuditPending(ctx)
	if err != nil || !pending {
		return err
	}
	if err := appendSecretRotationAudit(cfg, "security.installation_secret_rotated"); err != nil {
		return err
	}
	return store.ClearInstallationSecretRotationAuditPending(ctx)
}

func confirmEncryptionKeyRotation(cfg *config.ServerConfig, language string) error {
	const phrase = "ROTATE ENCRYPTION KEY"
	if _, err := fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.server_secret_confirm", map[string]string{"phrase": phrase})); err != nil {
		return err
	}
	var answer string
	if _, err := fmt.Fscan(os.Stdin, &answer); err != nil {
		return fmt.Errorf("read rotation confirmation: %w", err)
	}
	if strings.TrimSpace(answer) != phrase {
		return errors.New(i18n.Translate(language, "cli.server_secret_cancelled"))
	}
	if !privilege.IsElevated() {
		token, err := promptSecret(i18n.Translate(language, "cli.server_secret_token_prompt"))
		if err != nil {
			return err
		}
		if !cfg.Secrets.OperatorTokenValid() || subtle.ConstantTimeCompare([]byte(token), []byte(cfg.Secrets.Server.Token)) != 1 {
			return errors.New(i18n.Translate(language, "cli.server_secret_token_invalid"))
		}
	}
	return nil
}

func ensureEncryptionRotationServerStopped(cfg *config.ServerConfig, runtimeOptions ...config.RuntimeCLIConfig) error {
	if cfg == nil {
		return errors.New("configuration is required to verify server state")
	}
	active, err := privilege.PIDFileActive(paths.PIDFile())
	if err != nil {
		return fmt.Errorf("check server PID file: %w", err)
	}
	if active {
		return errors.New("stop the server before rotating secrets")
	}
	startup := privilege.ReadStartupSettings(paths.ConfigDir(), false)
	if startup.Port == "" && cfg.Server.Port != "" {
		startup.Port = cfg.Server.Port
	}
	if startup.Address == "" {
		startup.Address = cfg.Server.Address
	}
	options := config.RuntimeCLIConfig{}
	if len(runtimeOptions) > 0 {
		options = runtimeOptions[0]
	}
	environmentPort := os.Getenv("PORT")
	port, err := privilege.ChoosePort(options.Port, environmentPort, startup.Port, paths.IsApplicationContainer())
	if err != nil {
		return fmt.Errorf("resolve effective server port: %w", err)
	}
	if startup.PIDFileEnabled && !paths.IsApplicationContainer() {
		return nil
	}
	portConfigured := startup.PortConfigured || strings.TrimSpace(startup.Port) != ""
	if options.Port == "" && environmentPort == "" && !portConfigured && !paths.IsApplicationContainer() {
		return errors.New("cannot safely verify the server is stopped with a random port and PID files disabled; specify --port or enable server.pidfile")
	}
	host := strings.TrimSpace(startup.Address)
	if options.Address != "" {
		host = options.Address
	} else if listen := os.Getenv("LISTEN"); listen != "" {
		host = listen
	}
	hosts := []string{host}
	switch host {
	case "", "::", "[::]":
		hosts = []string{"::1", "127.0.0.1"}
	case "0.0.0.0":
		hosts = []string{"127.0.0.1"}
	}
	for _, candidatePort := range strings.Split(port, ",") {
		for _, candidateHost := range hosts {
			address := net.JoinHostPort(strings.Trim(candidateHost, "[]"), candidatePort)
			connection, dialErr := net.DialTimeout("tcp", address, 250*time.Millisecond)
			if dialErr == nil {
				_ = connection.Close()
				return errors.New("stop the server before rotating secrets")
			}
			if !errors.Is(dialErr, syscall.ECONNREFUSED) {
				return fmt.Errorf("cannot confirm the server is stopped at %s: %w", address, dialErr)
			}
		}
	}
	return nil
}

func rotateEncryptionKey(ctx context.Context, cfg *config.ServerConfig, store *database.Store) error {
	if cfg == nil || store == nil || len(cfg.Secrets.EncryptionKey) != 32 {
		return errors.New("configuration and a valid active encryption key are required")
	}
	if previous, err := store.AppSecret(ctx, "encryption_key_previous"); err != nil {
		return err
	} else if previous != "" {
		return errors.New("an encryption-key rotation is still in its 30-day grace period")
	}
	if _, err := os.Lstat(filepath.Join(paths.ConfigDir(), "secrets.yml.new")); err == nil {
		return errors.New("a staged encryption-key rotation requires startup recovery before another rotation")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect staged secrets file: %w", err)
	}
	nextKey := make([]byte, 32)
	if _, err := rand.Read(nextKey); err != nil {
		return fmt.Errorf("generate replacement encryption key: %w", err)
	}
	if err := config.SaveStagedEncryptionKey(cfg, nextKey); err != nil {
		return fmt.Errorf("stage replacement secrets file: %w", err)
	}
	rotatedAt := time.Now().UTC()
	if err := store.PrepareEncryptionKeyRotation(ctx, cfg.Secrets.EncryptionKey, nextKey, rotatedAt); err != nil {
		return fmt.Errorf("persist wrapped previous encryption key: %w", err)
	}
	if err := config.PromoteStagedEncryptionKey(); err != nil {
		return err
	}
	previous, err := store.PreviousEncryptionKey(ctx, nextKey, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("load wrapped previous encryption key: %w", err)
	}
	if err := store.ReencryptAtRest(ctx, nextKey, previous); err != nil {
		return fmt.Errorf("reencrypt stored data: %w", err)
	}
	return nil
}

func recoverEncryptionKeyRotation(ctx context.Context, cfg *config.ServerConfig, store *database.Store) error {
	if cfg == nil || store == nil || len(cfg.Secrets.EncryptionKey) != 32 {
		return nil
	}
	stagedKey, stageErr := config.StagedEncryptionKey()
	if stageErr != nil && !errors.Is(stageErr, os.ErrNotExist) {
		return fmt.Errorf("inspect staged encryption-key rotation: %w", stageErr)
	}
	currentKey := cfg.Secrets.EncryptionKey
	if stageErr == nil {
		if strings.EqualFold(fmt.Sprintf("%x", stagedKey), fmt.Sprintf("%x", currentKey)) {
			return errors.New("staged and active encryption keys unexpectedly match")
		}
		if err := store.PrepareEncryptionKeyRotation(ctx, currentKey, stagedKey, time.Now().UTC()); err != nil {
			return fmt.Errorf("resume previous-key wrapping: %w", err)
		}
		if err := config.PromoteStagedEncryptionKey(); err != nil {
			return err
		}
		active, err := config.LoadForReload()
		if err != nil {
			return fmt.Errorf("load activated secrets file: %w", err)
		}
		currentKey = active.Secrets.EncryptionKey
		cfg.Secrets = active.Secrets
	} else {
		wrapped, err := store.AppSecret(ctx, "encryption_key_previous")
		if err != nil {
			return err
		}
		if wrapped == "" {
			return completeEncryptionKeyRotationAudit(ctx, cfg, store)
		}
		previous, err := store.PreviousEncryptionKey(ctx, currentKey, time.Now().UTC())
		if err != nil {
			retired, retireErr := store.DeleteExpiredPreviousEncryptionKey(ctx, time.Now().UTC())
			if retireErr != nil {
				return retireErr
			}
			if retired {
				return completeEncryptionKeyRotationAudit(ctx, cfg, store)
			}
			discarded, discardErr := store.DiscardOrphanedPreviousEncryptionKey(ctx, currentKey)
			if discardErr != nil {
				return discardErr
			}
			if discarded {
				log.Printf("WARN: discarded orphaned previous encryption key; repeat the rotation")
				return nil
			}
			return fmt.Errorf("recover previous encryption key: %w", err)
		}
		if err := store.ReencryptAtRest(ctx, currentKey, previous); err != nil {
			return fmt.Errorf("finish interrupted encryption-key rotation: %w", err)
		}
		return completeEncryptionKeyRotationAudit(ctx, cfg, store)
	}
	previousKey, err := store.PreviousEncryptionKey(ctx, currentKey, time.Now().UTC())
	if err != nil {
		retired, retireErr := store.DeleteExpiredPreviousEncryptionKey(ctx, time.Now().UTC())
		if retireErr != nil {
			return retireErr
		}
		if retired {
			return completeEncryptionKeyRotationAudit(ctx, cfg, store)
		}
		return fmt.Errorf("recover previous encryption key: %w", err)
	}
	if err := store.ReencryptAtRest(ctx, currentKey, previousKey); err != nil {
		return fmt.Errorf("finish interrupted encryption-key rotation: %w", err)
	}
	return completeEncryptionKeyRotationAudit(ctx, cfg, store)
}

func completeEncryptionKeyRotationAudit(ctx context.Context, cfg *config.ServerConfig, store *database.Store) error {
	pending, err := store.EncryptionKeyRotationAuditPending(ctx)
	if err != nil || !pending {
		return err
	}
	if err := appendSecretRotationAudit(cfg, "security.encryption_key_rotated"); err != nil {
		return err
	}
	return store.ClearEncryptionKeyRotationAuditPending(ctx)
}

func appendSecretRotationAudit(cfg *config.ServerConfig, event string) error {
	if cfg == nil {
		return errors.New("configuration is required to record secret rotation")
	}
	reason := "operator-requested encryption key rotation"
	graceDays := 30
	if event == "security.installation_secret_rotated" {
		reason = "operator-requested installation secret rotation"
		graceDays = 7
	}
	options := []audit.Option{
		audit.WithFilename(cfg.Server.Logs.Audit.Filename),
		audit.WithUserAgent(cfg.Server.Logs.Audit.IncludeUserAgent),
		audit.WithRotation(cfg.Server.Logs.Audit.Rotate, cfg.Server.Logs.Audit.Keep, cfg.Server.Logs.Audit.Compress),
	}
	logger, err := audit.Open(paths.LogDir(), options...)
	if err != nil {
		return fmt.Errorf("open audit log for secret rotation: %w", err)
	}
	defer func() { _ = logger.Close() }()
	_, err = logger.Append(audit.Event{
		Event: event, Category: "security", Severity: "info",
		Actor:  audit.Actor{Type: "operator", ID: currentOperatorName(), IP: "local"},
		Result: "success", Source: "cli",
		Details: map[string]any{"reason": reason, "grace_days": graceDays},
	})
	if err != nil {
		return fmt.Errorf("record secret rotation audit event: %w", err)
	}
	return nil
}
