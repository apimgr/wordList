package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/email"
)

const maintenanceRecoveryNoticeFile = "maintenance-recovery.json"

type maintenanceRecoveryNotice struct {
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
}

func notifyMaintenanceRecoveredFromPreviousRun(cfg *config.ServerConfig, mailer *email.Manager, dataDir string) {
	if cfg == nil {
		return
	}
	notice, err := readMaintenanceRecoveryNotice(dataDir)
	if err != nil {
		log.Printf("WARN: pending maintenance recovery notice could not be read: %v", err)
		return
	}
	if notice == nil {
		return
	}
	cfg.ReadLock()
	enabled := cfg.Server.Maintenance.Notify.OnExit
	cfg.ReadUnlock()
	if !enabled {
		if err := removeMaintenanceRecoveryNotice(dataDir); err != nil {
			log.Printf("WARN: disabled maintenance recovery notice could not be removed: %v", err)
		}
		return
	}
	if !sendOperatorEmail(cfg, mailer, true, "maintenance_recovered", map[string]string{
		"reason": notice.Reason,
		"since":  notice.Since.UTC().Format(time.RFC3339),
	}) {
		return
	}
	if err := removeMaintenanceRecoveryNotice(dataDir); err != nil {
		log.Printf("WARN: sent maintenance recovery notice could not be removed: %v", err)
	}
}

func writeMaintenanceRecoveryNotice(dataDir string, since time.Time) error {
	if since.IsZero() {
		return errors.New("maintenance recovery start time is required")
	}
	dirInfo, err := os.Lstat(dataDir)
	if err != nil {
		return fmt.Errorf("inspect data directory for maintenance notice: %w", err)
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("maintenance notice data path must be a real directory")
	}
	data, err := json.Marshal(maintenanceRecoveryNotice{Reason: "operator restart", Since: since.UTC()})
	if err != nil {
		return fmt.Errorf("encode maintenance recovery notice: %w", err)
	}
	temporary, err := os.CreateTemp(dataDir, ".maintenance-recovery-*")
	if err != nil {
		return fmt.Errorf("create maintenance recovery notice: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure maintenance recovery notice: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write maintenance recovery notice: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync maintenance recovery notice: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close maintenance recovery notice: %w", err)
	}
	path := filepath.Join(dataDir, maintenanceRecoveryNoticeFile)
	if existing, err := readMaintenanceRecoveryNotice(dataDir); err != nil {
		return err
	} else if existing != nil {
		if err := removeMaintenanceRecoveryNotice(dataDir); err != nil {
			return err
		}
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("publish maintenance recovery notice: %w", err)
	}
	return syncMaintenanceNoticeDirectory(dataDir)
}

func readMaintenanceRecoveryNotice(dataDir string) (*maintenanceRecoveryNotice, error) {
	path := filepath.Join(dataDir, maintenanceRecoveryNoticeFile)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect maintenance recovery notice: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("maintenance recovery notice must be a private regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read maintenance recovery notice: %w", err)
	}
	var notice maintenanceRecoveryNotice
	if err := json.Unmarshal(data, &notice); err != nil || notice.Reason != "operator restart" || notice.Since.IsZero() {
		return nil, errors.New("maintenance recovery notice is invalid")
	}
	return &notice, nil
}

func removeMaintenanceRecoveryNotice(dataDir string) error {
	path := filepath.Join(dataDir, maintenanceRecoveryNoticeFile)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect maintenance recovery notice before removal: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return errors.New("refusing to remove an unsafe maintenance recovery notice")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove maintenance recovery notice: %w", err)
	}
	return syncMaintenanceNoticeDirectory(dataDir)
}
