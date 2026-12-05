package database

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	openpgpcrypto "github.com/apimgr/wordList/src/pgp"
)

// SecurityReportSubmission contains the report data accepted for encrypted storage.
// The plaintext fields are serialized only in memory and are never written to SQLite.
type SecurityReportSubmission struct {
	IDWindow           int64          `json:"id_window"`
	Severity           string         `json:"severity"`
	Component          string         `json:"component"`
	Body               map[string]any `json:"body"`
	Contact            map[string]any `json:"contact"`
	CreditPref         string         `json:"credit_pref"`
	CreditName         string         `json:"credit_name,omitempty"`
	ResearcherLanguage string         `json:"researcher_language,omitempty"`
	StatusToken        string         `json:"-"`
}

// SecurityReportRecord contains the non-sensitive fields returned to operators.
type SecurityReportRecord struct {
	TrackingID        string
	Status            string
	Severity          string
	Component         string
	ResearcherComment string
	DisclosureDate    string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// SecurityResearcherStatus exposes only the triage fields approved for the
// public, token-protected researcher status page.
type SecurityResearcherStatus struct {
	Status            string
	ResearcherComment string
	DisclosureDate    string
}

// SecurityThanksRecord is the public, contact-free hall-of-fame entry.
type SecurityThanksRecord struct {
	Credit      string `json:"credit"`
	Severity    string `json:"severity"`
	DisclosedOn string `json:"disclosed_on"`
}

// SecurityReportLanguage returns the canonical language selected when the
// researcher submitted the report.
func (s *Store) SecurityReportLanguage(ctx context.Context, trackingID string) (string, error) {
	if s == nil || !validSecurityTrackingID(trackingID) {
		return "", errors.New("security report language is unavailable")
	}
	var language string
	if err := s.queryRowContext(ctx, `SELECT researcher_language FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&language); err != nil {
		return "", fmt.Errorf("read security report language: %w", err)
	}
	language, err := canonicalResearcherLanguage(language)
	if err != nil {
		return "en", nil
	}
	return language, nil
}

func canonicalResearcherLanguage(language string) (string, error) {
	language = strings.TrimSpace(language)
	if language == "" {
		return "en", nil
	}
	for _, supported := range i18n.Supported() {
		if language == supported.Code {
			return language, nil
		}
	}
	return "", errors.New("unsupported security report language")
}

// SecurityReportContact decrypts only the contact envelope after an
// authorized operator action; it never reads or decrypts report content.
func (s *Store) SecurityReportContact(ctx context.Context, trackingID string, key []byte) (map[string]string, error) {
	if s == nil || !validSecurityTrackingID(trackingID) || len(key) != 32 {
		return nil, errors.New("security report contact is unavailable")
	}
	var encrypted []byte
	if err := s.queryRowContext(ctx, `SELECT contact_enc FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&encrypted); err != nil {
		return nil, fmt.Errorf("read encrypted security report contact: %w", err)
	}
	if len(encrypted) == 0 {
		return nil, errors.New("security report contact is unavailable")
	}
	plaintext, replacement, err := s.decryptAtRestWithGrace(ctx, key, string(encrypted))
	if err != nil {
		s.recordDecryptFailure("security_reports", trackingID)
		return nil, fmt.Errorf("decrypt security report contact: %w", err)
	}
	if replacement != string(encrypted) {
		if err := s.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE security_reports SET contact_enc=?,updated_at=CURRENT_TIMESTAMP WHERE tracking_id=?`, []byte(replacement), trackingID)
			return err
		}); err != nil {
			return nil, fmt.Errorf("reencrypt security report contact row %s after grace-key read: %w", trackingID, err)
		}
	}
	var contact map[string]string
	if err := json.Unmarshal([]byte(plaintext), &contact); err != nil || strings.TrimSpace(contact["email"]) == "" {
		return nil, errors.New("security report contact data is invalid")
	}
	return contact, nil
}

// ConsumeSecurityReportStatus validates the opaque token and permits at most
// one read per UTC date. Closed reports stop accepting reads after 30 days.
func (s *Store) ConsumeSecurityReportStatus(ctx context.Context, trackingID, token string, now time.Time) (SecurityResearcherStatus, error) {
	if s == nil || !validSecurityTrackingID(trackingID) || len(token) != 64 {
		return SecurityResearcherStatus{}, errors.New("invalid security report status link")
	}
	tokenBytes, err := hex.DecodeString(token)
	if err != nil || len(tokenBytes) != sha256.Size {
		return SecurityResearcherStatus{}, errors.New("invalid security report status link")
	}
	tokenHash := sha256.Sum256([]byte(token))
	var status SecurityResearcherStatus
	now = now.UTC()
	err = s.Write(ctx, func(tx *sql.Tx) error {
		var storedHash string
		var lastUsed sql.NullString
		var disclosureDate sql.NullString
		var closedAt sql.NullTime
		if err := tx.QueryRowContext(ctx, `SELECT status,researcher_comment,disclosure_date,token_hash,CAST(token_last_used AS TEXT),closed_at FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&status.Status, &status.ResearcherComment, &disclosureDate, &storedHash, &lastUsed, &closedAt); err != nil {
			return err
		}
		storedBytes, err := hex.DecodeString(storedHash)
		if err != nil || len(storedBytes) != sha256.Size || subtle.ConstantTimeCompare(storedBytes, tokenHash[:]) != 1 {
			return errors.New("invalid security report status link")
		}
		if closedAt.Valid && !now.Before(closedAt.Time.UTC().AddDate(0, 0, 30)) {
			return errors.New("security report status link has expired")
		}
		today := now.Format("2006-01-02")
		if lastUsed.Valid && lastUsed.String == today {
			return errors.New("security report status link was already used today")
		}
		if disclosureDate.Valid {
			status.DisclosureDate = disclosureDate.String
		}
		_, err = tx.ExecContext(ctx, `UPDATE security_reports SET token_last_used=? WHERE tracking_id=?`, today, trackingID)
		return err
	})
	if err != nil {
		return SecurityResearcherStatus{}, fmt.Errorf("read security report status: %w", err)
	}
	return status, nil
}

// ListSecurityThanks returns public acknowledgments without contact data.
func (s *Store) ListSecurityThanks(ctx context.Context) ([]SecurityThanksRecord, error) {
	if s == nil {
		return nil, errors.New("database is unavailable")
	}
	rows, err := s.queryContext(ctx, `SELECT credit,severity,disclosed_on FROM security_thanks ORDER BY disclosed_on DESC,credit COLLATE NOCASE`)
	if err != nil {
		return nil, fmt.Errorf("list security acknowledgments: %w", err)
	}
	defer func() { _ = rows.Close() }()
	entries := make([]SecurityThanksRecord, 0)
	for rows.Next() {
		var entry SecurityThanksRecord
		if err := rows.Scan(&entry.Credit, &entry.Severity, &entry.DisclosedOn); err != nil {
			return nil, fmt.Errorf("read security acknowledgment: %w", err)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate security acknowledgments: %w", err)
	}
	return entries, nil
}

// SecurityReportUpdate contains only operator-editable public metadata.
type SecurityReportUpdate struct {
	Status         *string
	ResearcherNote *string
	DisclosureDate *string
	Severity       *string
}

// PurgeClosedSecurityReports deletes only terminal reports closed before cutoff.
func (s *Store) PurgeClosedSecurityReports(ctx context.Context, cutoff time.Time) (int64, error) {
	if s == nil {
		return 0, errors.New("database is unavailable")
	}
	if cutoff.IsZero() {
		return 0, errors.New("security report purge cutoff is required")
	}
	var deleted int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM security_reports WHERE closed_at IS NOT NULL AND closed_at < ?`, cutoff.UTC())
		if err != nil {
			return err
		}
		deleted, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("purge closed security reports: %w", err)
	}
	return deleted, nil
}

// ListSecurityReports returns metadata only; encrypted report content is never included.
func (s *Store) ListSecurityReports(ctx context.Context, status string) ([]SecurityReportRecord, error) {
	if s == nil {
		return nil, errors.New("database is unavailable")
	}
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "", "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix":
	default:
		return nil, errors.New("invalid security report status")
	}
	query := `SELECT tracking_id,status,severity,component,researcher_comment,disclosure_date,created_at,updated_at FROM security_reports`
	args := []any{}
	if status != "" {
		query += ` WHERE status=?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC,tracking_id`
	rows, err := s.queryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list security report metadata: %w", err)
	}
	defer func() { _ = rows.Close() }()
	reports := make([]SecurityReportRecord, 0)
	for rows.Next() {
		var report SecurityReportRecord
		var disclosureDate sql.NullString
		if err := rows.Scan(&report.TrackingID, &report.Status, &report.Severity, &report.Component, &report.ResearcherComment, &disclosureDate, &report.CreatedAt, &report.UpdatedAt); err != nil {
			return nil, fmt.Errorf("read security report metadata: %w", err)
		}
		if disclosureDate.Valid {
			report.DisclosureDate = disclosureDate.String
		}
		reports = append(reports, report)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate security report metadata: %w", err)
	}
	return reports, nil
}

// ExportSecurityReport returns only the encrypted payload and algorithm header.
func (s *Store) ExportSecurityReport(ctx context.Context, trackingID string) ([]byte, error) {
	if s == nil {
		return nil, errors.New("database is unavailable")
	}
	if !validSecurityTrackingID(trackingID) {
		return nil, errors.New("invalid security report tracking id")
	}
	var encrypted []byte
	var algorithm string
	if err := s.queryRowContext(ctx, `SELECT body_enc,body_alg FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&encrypted, &algorithm); err != nil {
		return nil, fmt.Errorf("read encrypted security report: %w", err)
	}
	if len(encrypted) == 0 || algorithm != "aes-256-gcm" && algorithm != "pgp" {
		return nil, errors.New("unsupported or empty encrypted security report")
	}
	return []byte("WORDLIST-SECURITY-REPORT/1\n" + algorithm + "\n" + string(encrypted) + "\n"), nil
}

// UpdateSecurityReport changes report metadata without exposing or decrypting report content.
func (s *Store) UpdateSecurityReport(ctx context.Context, trackingID string, update SecurityReportUpdate) (string, string, error) {
	if s == nil || !validSecurityTrackingID(trackingID) {
		return "", "", errors.New("invalid security report tracking id")
	}
	if update.Status == nil && update.ResearcherNote == nil && update.DisclosureDate == nil && update.Severity == nil {
		return "", "", errors.New("no security report fields to update")
	}
	nextStatus := ""
	if update.Status != nil {
		nextStatus = strings.ToLower(strings.TrimSpace(*update.Status))
		switch nextStatus {
		case "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix":
		default:
			return "", "", errors.New("invalid security report status")
		}
	}
	comment := ""
	if update.ResearcherNote != nil {
		comment = strings.TrimSpace(*update.ResearcherNote)
		if len([]rune(comment)) > 2000 {
			return "", "", errors.New("researcher comment exceeds 2000 characters")
		}
	}
	disclosureDate := ""
	if update.DisclosureDate != nil {
		disclosureDate = strings.TrimSpace(*update.DisclosureDate)
		if disclosureDate != "" {
			if _, err := time.Parse("2006-01-02", disclosureDate); err != nil {
				return "", "", errors.New("disclosure date must use YYYY-MM-DD")
			}
		}
	}
	severity := ""
	if update.Severity != nil {
		severity = strings.ToLower(strings.TrimSpace(*update.Severity))
		switch severity {
		case "critical", "high", "medium", "low", "informational":
		default:
			return "", "", errors.New("invalid security report severity")
		}
	}
	oldStatus, newStatus := "", ""
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var currentStatus, currentSeverity, creditPref string
		var creditName sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT status,severity,credit_pref,credit_name FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&currentStatus, &currentSeverity, &creditPref, &creditName); err != nil {
			return err
		}
		oldStatus = currentStatus
		if update.Status != nil {
			if terminalReportStatus(currentStatus) && nextStatus != currentStatus {
				return errors.New("closed security report status cannot change")
			}
			if nextStatus != currentStatus && nextStatus != "wont_fix" && reportStatusOrder(nextStatus) < reportStatusOrder(currentStatus) {
				return errors.New("security report status cannot move backward")
			}
			currentStatus = nextStatus
		}
		newStatus = currentStatus
		if update.Severity != nil {
			currentSeverity = severity
		}
		if update.ResearcherNote == nil {
			if err := tx.QueryRowContext(ctx, `SELECT researcher_comment FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&comment); err != nil {
				return err
			}
		}
		if update.DisclosureDate == nil {
			var currentDate sql.NullString
			if err := tx.QueryRowContext(ctx, `SELECT disclosure_date FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&currentDate); err != nil {
				return err
			}
			if currentDate.Valid {
				disclosureDate = currentDate.String
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE security_reports SET status=?,severity=?,researcher_comment=?,disclosure_date=?,updated_at=CURRENT_TIMESTAMP,closed_at=CASE WHEN ? IN ('disclosed','wont_fix') THEN COALESCE(closed_at,CURRENT_TIMESTAMP) ELSE closed_at END WHERE tracking_id=?`, currentStatus, currentSeverity, comment, nullableReportText(disclosureDate), currentStatus, trackingID)
		if err != nil {
			return err
		}
		if currentStatus == "disclosed" && oldStatus != "disclosed" && creditPref != "no" {
			credit := ""
			if creditPref == "anon" {
				var count int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE credit LIKE 'Anonymous Researcher #%';`).Scan(&count); err != nil {
					return err
				}
				credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
			} else if creditName.Valid {
				credit = creditName.String
			}
			if credit != "" {
				_, err := tx.ExecContext(ctx, `INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on) VALUES(?,?,?,?) ON CONFLICT(tracking_id) DO NOTHING`, trackingID, credit, currentSeverity, time.Now().UTC().Format("2006-01-02"))
				if err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return "", "", fmt.Errorf("update security report: %w", err)
	}
	return oldStatus, newStatus, nil
}

func reportStatusOrder(status string) int {
	switch status {
	case "received":
		return 0
	case "triaged":
		return 1
	case "confirmed":
		return 2
	case "patching":
		return 3
	case "disclosed":
		return 4
	default:
		return -1
	}
}

func terminalReportStatus(status string) bool {
	return status == "disclosed" || status == "wont_fix"
}

func validSecurityTrackingID(id string) bool {
	if len(id) != 20 || !strings.HasPrefix(id, "sec_") {
		return false
	}
	for _, c := range id[4:] {
		if c < '0' || c > '9' {
			if c < 'a' || c > 'f' {
				return false
			}
		}
	}
	return true
}

// CreateSecurityReport encrypts report and contact data before persisting it.
func (s *Store) CreateSecurityReport(ctx context.Context, key []byte, input SecurityReportSubmission, projectPublicKey ...[]byte) (string, error) {
	if s == nil || len(key) != 32 {
		return "", errors.New("security report encryption key must be 32 bytes")
	}
	severity := strings.ToLower(strings.TrimSpace(input.Severity))
	switch severity {
	case "critical", "high", "medium", "low", "informational":
	default:
		return "", errors.New("invalid security report severity")
	}
	component := strings.TrimSpace(input.Component)
	if component == "" || len([]rune(component)) > 255 || input.Body == nil || input.Contact == nil || input.StatusToken == "" {
		return "", errors.New("incomplete security report")
	}
	researcherLanguage, err := canonicalResearcherLanguage(input.ResearcherLanguage)
	if err != nil {
		return "", errors.New("invalid security report researcher language")
	}
	body, err := json.Marshal(input.Body)
	if err != nil {
		return "", fmt.Errorf("encode security report: %w", err)
	}
	contact, err := json.Marshal(input.Contact)
	if err != nil {
		return "", fmt.Errorf("encode security report contact: %w", err)
	}
	bodyAlg := "aes-256-gcm"
	var bodyEnc []byte
	if len(projectPublicKey) > 0 && len(projectPublicKey[0]) > 0 {
		bodyEnc, err = openpgpcrypto.EncryptMessage(projectPublicKey[0], body)
		if err != nil {
			return "", fmt.Errorf("encrypt security report with project PGP key: %w", err)
		}
		bodyAlg = "pgp"
	} else {
		var encrypted string
		encrypted, err = encryptToken(key, string(body))
		if err != nil {
			return "", fmt.Errorf("encrypt security report: %w", err)
		}
		bodyEnc = []byte(encrypted)
	}
	contactEnc, err := encryptToken(key, string(contact))
	if err != nil {
		return "", fmt.Errorf("encrypt security report contact: %w", err)
	}
	trackingID, err := randomSecurityTrackingID()
	if err != nil {
		return "", err
	}
	tokenHash := sha256.Sum256([]byte(input.StatusToken))
	creditPref := strings.ToLower(strings.TrimSpace(input.CreditPref))
	switch creditPref {
	case "name", "handle", "anon", "no":
	default:
		return "", errors.New("invalid security report credit preference")
	}
	creditName := strings.TrimSpace(input.CreditName)
	if creditPref == "name" || creditPref == "handle" {
		if creditName == "" || len([]rune(creditName)) > 100 {
			return "", errors.New("invalid security report credit name")
		}
	} else {
		creditName = ""
	}
	err = s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO security_reports
			(tracking_id,id_window,severity,component,status,body_enc,body_alg,contact_enc,researcher_language,credit_pref,credit_name,token_hash)
			VALUES(?,?,?,?, 'received',?,?,?,?,?,?,?)`,
			trackingID, input.IDWindow, severity, component, bodyEnc, bodyAlg, []byte(contactEnc), researcherLanguage, creditPref, nullableReportText(creditName), hex.EncodeToString(tokenHash[:]))
		return err
	})
	if err != nil {
		return "", fmt.Errorf("store encrypted security report: %w", err)
	}
	return trackingID, nil
}

// RotatePGPSecurityReports re-encrypts every PGP-protected report and records
// the new key fingerprint in the same transaction, which is the rotation commit marker.
func (s *Store) RotatePGPSecurityReports(ctx context.Context, oldPrivate, newPublic []byte, metadata map[string]string) error {
	if s == nil || len(oldPrivate) == 0 || len(newPublic) == 0 {
		return errors.New("old private and new public PGP keys are required")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT tracking_id, body_enc FROM security_reports WHERE body_alg='pgp'`)
		if err != nil {
			return err
		}
		type encryptedReport struct {
			trackingID string
			body       []byte
		}
		reports := make([]encryptedReport, 0)
		for rows.Next() {
			var report encryptedReport
			if err := rows.Scan(&report.trackingID, &report.body); err != nil {
				_ = rows.Close()
				return err
			}
			reports = append(reports, report)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, report := range reports {
			plaintext, err := openpgpcrypto.DecryptMessage(oldPrivate, report.body)
			if err != nil {
				return fmt.Errorf("decrypt PGP report %s during rotation: %w", report.trackingID, err)
			}
			encrypted, err := openpgpcrypto.EncryptMessage(newPublic, plaintext)
			if err != nil {
				return fmt.Errorf("encrypt PGP report %s during rotation: %w", report.trackingID, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc=?, updated_at=CURRENT_TIMESTAMP WHERE tracking_id=? AND body_alg='pgp'`, encrypted, report.trackingID); err != nil {
				return err
			}
		}
		for name, value := range metadata {
			if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\r\n") {
				return errors.New("invalid PGP metadata name")
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, name, value, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
		return nil
	})
}

func randomSecurityTrackingID() (string, error) {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generate security report id: %w", err)
	}
	return "sec_" + hex.EncodeToString(random[:]), nil
}

func nullableReportText(value string) any {
	if value == "" {
		return nil
	}
	return value
}
