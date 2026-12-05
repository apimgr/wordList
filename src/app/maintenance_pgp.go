package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/mail"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/paths"
	openpgp "github.com/apimgr/wordList/src/pgp"
	"github.com/apimgr/wordList/src/privilege"
	"github.com/apimgr/wordList/src/server"
)

func handlePGPMaintenance(args []string, languages ...string) (returnErr error) {
	language := i18n.ResolveLanguage("", "")
	if len(languages) > 0 {
		language = languages[0]
	}
	if len(args) == 0 {
		return errors.New(i18n.Translate(language, "cli.server_pgp_usage"))
	}
	if err := authorizeSecurityMaintenance(language); err != nil {
		return err
	}
	ctx := context.Background()
	cfg, err := config.LoadFromFiles()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	store, err := database.OpenSQLite(filepath.Join(paths.DatabaseDir(), "server.db"), 2)
	if err != nil {
		return fmt.Errorf("open PGP database: %w", err)
	}
	defer func() { returnErr = errors.Join(returnErr, store.Close()) }()
	installationSecret, err := store.InstallationSecret(ctx)
	if err != nil {
		return fmt.Errorf("load installation secret: %w", err)
	}
	files, err := openpgp.NewFiles(paths.ConfigDir(), installationSecret)
	if err != nil {
		return err
	}
	keyservers, err := openpgp.OpenKeyserverState(paths.ConfigDir())
	if err != nil {
		return err
	}
	if len(args) == 1 && args[0] == "generate" {
		return generatePGPKey(ctx, cfg, store, files, keyservers, language)
	}
	if len(args) == 1 && args[0] == "rotate" {
		reason, err := confirmPGPSensitive(i18n.Translate(language, "cli.server_pgp_operation_rotate"), cfg, language)
		if err != nil {
			return err
		}
		return rotatePGPKey(ctx, cfg, store, files, keyservers, reason, language)
	}
	if len(args) == 1 && args[0] == "publish" {
		return publishPGPKey(ctx, cfg, files, keyservers)
	}
	if len(args) >= 1 && args[0] == "import" {
		return importPGPKey(ctx, args[1:], cfg, store, files, keyservers, language)
	}
	if len(args) == 1 && args[0] == "delete" {
		reason, err := confirmPGPSensitive(i18n.Translate(language, "cli.server_pgp_operation_delete"), cfg, language)
		if err != nil {
			return err
		}
		if err := files.Delete(); err != nil {
			return err
		}
		if err := store.SetAppSecret(ctx, "pgp.revoked", "true"); err != nil {
			return err
		}
		for _, name := range []string{"pgp.created_at", "pgp.expires_at", "pgp.last_rotated_at", "pgp.retired_at"} {
			if err := store.SetAppSecret(ctx, name, ""); err != nil {
				return err
			}
		}
		server.RecordAudit(serverAuditEvent("security.pgp_deleted", map[string]any{"actor": currentOperatorName(), "reason": reason}))
		log.Printf("security.pgp_deleted reason=%q", reason)
		return nil
	}
	if len(args) >= 2 && args[0] == "export" {
		switch args[1] {
		case "public":
			if len(args) > 3 {
				return errors.New("usage: --maintenance pgp export public [path]")
			}
			publicKey, err := files.LoadPublic()
			if err != nil {
				return err
			}
			if len(args) == 3 {
				if err := os.WriteFile(args[2], publicKey, 0644); err != nil {
					return err
				}
				return nil
			}
			_, err = os.Stdout.Write(publicKey)
			return err
		case "private":
			if len(args) != 3 || strings.TrimSpace(args[2]) == "" {
				return errors.New("usage: --maintenance pgp export private <path>")
			}
			reason, err := confirmPGPSensitive(i18n.Translate(language, "cli.server_pgp_operation_export"), cfg, language)
			if err != nil {
				return err
			}
			if err := enforcePGPExportLimit(ctx, store, currentOperatorName(), time.Now().UTC()); err != nil {
				return err
			}
			private, err := files.LoadPrivate()
			if err != nil {
				return err
			}
			if err := writePrivatePGPExport(args[2], private); err != nil {
				return err
			}
			event := privateKeyExportAuditEvent(reason)
			server.RecordAudit(event)
			return nil
		}
	}
	return fmt.Errorf("unsupported PGP maintenance action %q", strings.Join(args, " "))
}

func generatePGPKey(ctx context.Context, cfg *config.ServerConfig, store *database.Store, files *openpgp.Files, keyservers *openpgp.KeyserverState, language string) error {
	if _, err := files.LoadPair(); err == nil {
		return errors.New("a project PGP keypair already exists")
	}
	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	if appName == "" {
		appName = "wordList"
	}
	identity := strings.TrimSpace(cfg.Server.Contact.Security.Email)
	if identity == "" {
		identity = strings.TrimSpace(cfg.WebSecurity.Admin)
	}
	if identity == "" {
		identity = "security@localhost"
	}
	pair, err := openpgp.GenerateKeyPair(fmt.Sprintf("%s Security <%s>", appName, identity), time.Now().UTC().AddDate(2, 0, 0))
	if err != nil {
		return err
	}
	if err := files.SavePair(pair); err != nil {
		return err
	}
	if err := files.SavePublicArchive(pair); err != nil {
		return err
	}
	created, expires := time.Now().UTC().Format(time.RFC3339), time.Now().UTC().AddDate(2, 0, 0).Format(time.RFC3339)
	for name, value := range map[string]string{"pgp.fingerprint": pair.Fingerprint, "pgp.created_at": created, "pgp.expires_at": expires, "pgp.last_rotated_at": "", "pgp.revoked": "false"} {
		if err := store.SetAppSecret(ctx, name, value); err != nil {
			return err
		}
	}
	server.RecordAudit(serverAuditEvent("security.pgp_generated", map[string]any{"fingerprint": pair.Fingerprint}))
	fmt.Println(i18n.TranslateFormat(language, "cli.server_pgp_fingerprint", map[string]string{"fingerprint": pair.Fingerprint}))
	if err := publishPGPKey(ctx, cfg, files, keyservers); err != nil {
		log.Printf("WARN: PGP keyserver publication will retry: %v", err)
	}
	return nil
}

func rotatePGPKey(ctx context.Context, cfg *config.ServerConfig, store *database.Store, files *openpgp.Files, keyservers *openpgp.KeyserverState, reason, language string) error {
	oldPair, err := files.LoadPair()
	if err != nil {
		return fmt.Errorf("load existing PGP keypair: %w", err)
	}
	appName := strings.TrimSpace(cfg.Server.Branding.Title)
	if appName == "" {
		appName = "wordList"
	}
	identity := strings.TrimSpace(cfg.Server.Contact.Security.Email)
	if identity == "" {
		identity = strings.TrimSpace(cfg.WebSecurity.Admin)
	}
	newPair, err := openpgp.GenerateKeyPair(fmt.Sprintf("%s Security <%s>", appName, identity), time.Now().UTC().AddDate(2, 0, 0))
	if err != nil {
		return err
	}
	if err := files.SavePublicArchive(oldPair); err != nil {
		return fmt.Errorf("archive previous public key for outstanding submissions: %w", err)
	}
	if err := files.SavePublicArchive(newPair); err != nil {
		return fmt.Errorf("archive new public key for keyserver retries: %w", err)
	}
	rotationSignature, err := openpgp.SignRotatedPublicKey(oldPair.Private, newPair.Public)
	if err != nil {
		return fmt.Errorf("sign rotated PGP key: %w", err)
	}
	if err := files.StagePair(newPair); err != nil {
		return err
	}
	now := time.Now().UTC()
	metadata := map[string]string{
		"pgp.fingerprint":        newPair.Fingerprint,
		"pgp.created_at":         now.Format(time.RFC3339),
		"pgp.expires_at":         now.AddDate(2, 0, 0).Format(time.RFC3339),
		"pgp.last_rotated_at":    now.Format(time.RFC3339),
		"pgp.retired_at":         now.Format(time.RFC3339),
		"pgp.rotation_signature": base64.StdEncoding.EncodeToString(rotationSignature),
	}
	if err := store.RotatePGPSecurityReports(ctx, oldPair.Private, newPair.Public, metadata); err != nil {
		_ = files.RemoveStaged()
		return fmt.Errorf("commit PGP report re-encryption: %w", err)
	}
	if err := files.CommitStaged(); err != nil {
		return fmt.Errorf("complete committed PGP rotation (recovery will retry on startup): %w", err)
	}
	server.RecordAudit(serverAuditEvent("security.pgp_rotated", map[string]any{"fingerprint": newPair.Fingerprint, "reason": reason}))
	fmt.Println(i18n.TranslateFormat(language, "cli.server_pgp_fingerprint", map[string]string{"fingerprint": newPair.Fingerprint}))
	if err := publishPGPKey(ctx, cfg, files, keyservers); err != nil {
		log.Printf("WARN: rotated PGP keyserver publication will retry: %v", err)
	}
	return nil
}

func publishPGPKey(ctx context.Context, cfg *config.ServerConfig, files *openpgp.Files, keyservers *openpgp.KeyserverState) error {
	if files == nil || keyservers == nil {
		return errors.New("PGP keyserver publication is unavailable")
	}
	pair, err := files.LoadPair()
	if err != nil {
		return err
	}
	if err := files.SavePublicArchive(pair); err != nil {
		return err
	}
	hosts := append([]string(nil), cfg.WebSecurity.Keyservers...)
	return openpgp.PublishKey(ctx, keyservers, hosts, pair.Fingerprint, pair.Public, time.Now, func(host, fingerprint, message string) {
		log.Printf("security.pgp_keyserver host=%s fingerprint=%s result=deferred error=%q", host, fingerprint, message)
	})
}

func importPGPKey(ctx context.Context, args []string, cfg *config.ServerConfig, store *database.Store, files *openpgp.Files, keyservers *openpgp.KeyserverState, languages ...string) error {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		return errors.New("usage: --maintenance pgp import FILE")
	}
	language := maintenanceLanguageCode(languages...)
	reason, err := confirmPGPSensitive(i18n.Translate(language, "cli.server_pgp_operation_import"), cfg, language)
	if err != nil {
		return err
	}
	if _, err := files.LoadPair(); err == nil {
		return errors.New("a project PGP keypair already exists; rotate it instead of importing over it")
	}
	info, err := os.Lstat(args[0])
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 8<<20 {
		return errors.New("imported PGP key must be a regular file no larger than 8 MiB")
	}
	private, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	pair, err := openpgp.ImportPrivateKey(private)
	if err != nil {
		return err
	}
	if !pair.ExpiresAt.IsZero() && !pair.ExpiresAt.After(time.Now().UTC()) {
		return errors.New("imported PGP key is expired")
	}
	expected := strings.TrimSpace(cfg.Server.Contact.Security.Email)
	if expected == "" {
		expected = strings.TrimSpace(cfg.WebSecurity.Admin)
	}
	parsedExpected, expectedErr := mail.ParseAddress(expected)
	if expectedErr == nil && pair.IdentityEmail != "" && !strings.EqualFold(parsedExpected.Address, pair.IdentityEmail) {
		if _, err := fmt.Fprintf(os.Stderr, "Imported key identity %q does not match configured security contact %q. Type OVERRIDE to continue: ", pair.IdentityEmail, parsedExpected.Address); err != nil {
			return err
		}
		override, err := readSensitiveLine(32)
		if err != nil {
			return err
		}
		if override != "OVERRIDE" {
			return errors.New("imported PGP key identity mismatch was not overridden")
		}
	}
	if err := files.SavePair(pair); err != nil {
		return err
	}
	if err := files.SavePublicArchive(pair); err != nil {
		return err
	}
	metadata := map[string]string{
		"pgp.fingerprint":     pair.Fingerprint,
		"pgp.created_at":      pair.CreatedAt.Format(time.RFC3339),
		"pgp.expires_at":      pair.ExpiresAt.Format(time.RFC3339),
		"pgp.last_rotated_at": "",
		"pgp.revoked":         "false",
	}
	for name, value := range metadata {
		if err := store.SetAppSecret(ctx, name, value); err != nil {
			return err
		}
	}
	server.RecordAudit(serverAuditEvent("security.pgp_imported", map[string]any{"fingerprint": pair.Fingerprint, "identity": pair.IdentityEmail, "reason": reason}))
	if err := publishPGPKey(ctx, cfg, files, keyservers); err != nil {
		log.Printf("WARN: imported PGP keyserver publication will retry: %v", err)
	}
	return nil
}

func confirmPGPSensitive(operation string, cfg *config.ServerConfig, languages ...string) (string, error) {
	language := maintenanceLanguageCode(languages...)
	reader := bufio.NewReader(os.Stdin)
	if _, err := fmt.Fprint(os.Stderr, i18n.Translate(language, "cli.server_pgp_reason_prompt")); err != nil {
		return "", err
	}
	enteredReason, err := readSensitiveLineFrom(reader, 512)
	if err != nil {
		return "", err
	}
	enteredReason = strings.TrimSpace(enteredReason)
	if enteredReason == "" {
		return "", errors.New(i18n.Translate(language, "cli.server_pgp_reason_required"))
	}
	if _, err := fmt.Fprint(os.Stderr, i18n.TranslateFormat(language, "cli.server_pgp_confirm_prompt", map[string]string{"phrase": "CONFIRM", "operation": operation})); err != nil {
		return "", err
	}
	confirmation, err := readSensitiveLineFrom(reader, 64)
	if err != nil {
		return "", err
	}
	if confirmation != "CONFIRM" {
		return "", errors.New(i18n.Translate(language, "cli.server_pgp_not_confirmed"))
	}
	if !privilege.IsElevated() {
		token, err := promptSecret(i18n.Translate(language, "cli.server_secret_token_prompt"))
		if err != nil {
			return "", err
		}
		if !cfg.Secrets.OperatorTokenValid() || subtle.ConstantTimeCompare([]byte(token), []byte(cfg.Secrets.Server.Token)) != 1 {
			return "", errors.New(i18n.Translate(language, "cli.server_secret_token_invalid"))
		}
	}
	return enteredReason, nil
}

func readSensitiveLine(maxBytes int) (string, error) {
	return readSensitiveLineFrom(bufio.NewReader(os.Stdin), maxBytes)
}

func readSensitiveLineFrom(reader *bufio.Reader, maxBytes int) (string, error) {
	var value strings.Builder
	for {
		char, err := reader.ReadByte()
		if err != nil {
			return "", err
		}
		if char == '\n' {
			return strings.TrimSuffix(value.String(), "\r"), nil
		}
		if value.Len() >= maxBytes {
			return "", errors.New("sensitive-operation input is too long")
		}
		value.WriteByte(char)
	}
}

func writePrivatePGPExport(path string, private []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(private); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func enforcePGPExportLimit(ctx context.Context, store *database.Store, operator string, now time.Time) error {
	if store == nil {
		return errors.New("PGP export rate limiter is unavailable")
	}
	identity := sha256.Sum256([]byte(operator))
	name := "pgp.export." + hex.EncodeToString(identity[:])
	return store.Write(ctx, func(tx *sql.Tx) error {
		var previous string
		err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name=?`, name).Scan(&previous)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if previous != "" {
			unix, parseErr := strconv.ParseInt(previous, 10, 64)
			if parseErr != nil {
				return errors.New("PGP export rate-limit state is invalid")
			}
			if now.Sub(time.Unix(unix, 0)) < time.Hour {
				return errors.New("private-key export is limited to once per hour per operator")
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, name, strconv.FormatInt(now.Unix(), 10), now.UTC().Format(time.RFC3339Nano))
		return err
	})
}

func currentOperatorName() string {
	current, err := user.Current()
	if err != nil {
		return "unknown"
	}
	return current.Username
}

func serverAuditEvent(event string, details map[string]any) audit.Event {
	return audit.Event{Event: event, Category: "security", Severity: "info", Actor: audit.Actor{Type: "operator", ID: currentOperatorName(), IP: "local"}, Result: "success", Source: "cli", Details: details}
}

func privateKeyExportAuditEvent(reason string) audit.Event {
	operator := currentOperatorName()
	return audit.Event{
		Event: "security.private_key_exported", Category: "security", Severity: "info",
		Actor: audit.Actor{Type: "operator", ID: operator}, Result: "success", Source: "cli",
		Details: map[string]any{"operator": operator, "reason": reason},
	}
}
