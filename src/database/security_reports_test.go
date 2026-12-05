package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCreateSecurityReportEncryptsBodyAndContact(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := []byte("0123456789abcdef0123456789abcdef")
	input := SecurityReportSubmission{
		IDWindow:    100,
		Severity:    "high",
		Component:   "API",
		Body:        map[string]any{"summary": "private vulnerability detail", "steps": "private reproduction"},
		Contact:     map[string]any{"email": "researcher@example.com"},
		CreditPref:  "handle",
		CreditName:  "researcher",
		StatusToken: "private-status-token",
	}
	id, err := store.CreateSecurityReport(context.Background(), key, input)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "sec_") || len(id) != 20 {
		t.Fatalf("tracking ID = %q", id)
	}
	reports, err := store.ListSecurityReports(context.Background(), "received")
	if err != nil || len(reports) != 1 || reports[0].TrackingID != id || reports[0].Severity != "high" || reports[0].Component != "API" {
		t.Fatalf("metadata list = %#v, error = %v", reports, err)
	}
	exported, err := store.ExportSecurityReport(context.Background(), id)
	if err != nil || !strings.Contains(string(exported), "aes-256-gcm") || strings.Contains(string(exported), "private vulnerability detail") {
		t.Fatalf("encrypted export = %q, error = %v", exported, err)
	}
	if _, err := store.ExportSecurityReport(context.Background(), "../../server.db"); err == nil {
		t.Fatal("accepted a malformed tracking id")
	}
	var bodyEnc, contactEnc []byte
	var algorithm, status, tokenHash string
	if err := store.ReadDB().QueryRow(`SELECT body_enc,body_alg,contact_enc,status,token_hash FROM security_reports WHERE tracking_id=?`, id).Scan(&bodyEnc, &algorithm, &contactEnc, &status, &tokenHash); err != nil {
		t.Fatal(err)
	}
	if algorithm != "aes-256-gcm" || status != "received" || len(bodyEnc) == 0 || len(contactEnc) == 0 {
		t.Fatalf("stored report metadata: algorithm=%q status=%q body=%d contact=%d", algorithm, status, len(bodyEnc), len(contactEnc))
	}
	if strings.Contains(string(bodyEnc), "private vulnerability detail") || strings.Contains(string(contactEnc), "researcher@example.com") {
		t.Fatal("plaintext report data was persisted")
	}
	decryptedBody, err := decryptToken(key, string(bodyEnc))
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(decryptedBody), &body); err != nil || body["summary"] != "private vulnerability detail" {
		t.Fatalf("decrypted report body = %q, error = %v", decryptedBody, err)
	}
	decryptedContact, err := decryptToken(key, string(contactEnc))
	if err != nil || !strings.Contains(decryptedContact, "researcher@example.com") {
		t.Fatalf("decrypted contact = %q, error = %v", decryptedContact, err)
	}
	contact, err := store.SecurityReportContact(context.Background(), id, key)
	if err != nil || contact["email"] != "researcher@example.com" {
		t.Fatalf("decrypted contact helper = %#v, error = %v", contact, err)
	}
}

func TestSecurityReportContactDecryptFailureUsesStructuredHandler(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := []byte("0123456789abcdef0123456789abcdef")
	trackingID, err := store.CreateSecurityReport(context.Background(), key, SecurityReportSubmission{
		IDWindow: 100, Severity: "high", Component: "API", Body: map[string]any{"summary": "private"},
		Contact: map[string]any{"email": "researcher@example.com"}, CreditPref: "anon", StatusToken: "status-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE security_reports SET contact_enc=? WHERE tracking_id=?`, []byte("enc:v1:invalid"), trackingID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var gotTable, gotRowID string
	store.SetDecryptFailureHandler(func(table, rowID string) {
		gotTable, gotRowID = table, rowID
	})
	if _, err := store.SecurityReportContact(context.Background(), trackingID, key); err == nil {
		t.Fatal("corrupted security report contact decrypted successfully")
	}
	if gotTable != "security_reports" || gotRowID != trackingID {
		t.Fatalf("decrypt failure = (%q, %q); want (security_reports, %q)", gotTable, gotRowID, trackingID)
	}
}

func TestCreateSecurityReportRejectsInvalidInput(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	base := SecurityReportSubmission{Severity: "urgent", Component: "API", Body: map[string]any{"summary": "x"}, Contact: map[string]any{"email": "x@example.com"}, CreditPref: "no", StatusToken: "token"}
	if _, err := store.CreateSecurityReport(context.Background(), []byte("short"), base); err == nil {
		t.Fatal("accepted an invalid encryption key")
	}
	if _, err := store.CreateSecurityReport(context.Background(), []byte("0123456789abcdef0123456789abcdef"), base); err == nil {
		t.Fatal("accepted an invalid severity")
	}
	base.Severity = "low"
	if _, err := store.CreateSecurityReport(context.Background(), []byte("0123456789abcdef0123456789abcdef"), base); err != nil {
		t.Fatalf("valid report rejected: %v", err)
	}
}

func TestSecurityReportLanguageStoredAndDefaults(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := []byte("0123456789abcdef0123456789abcdef")
	base := SecurityReportSubmission{
		Severity: "low", Component: "API", Body: map[string]any{"summary": "private"},
		Contact: map[string]any{"email": "researcher@example.com"}, CreditPref: "no", StatusToken: "token",
	}
	var lastTrackingID string
	for _, test := range []struct {
		language string
		want     string
	}{{language: "es", want: "es"}, {language: "", want: "en"}} {
		input := base
		input.ResearcherLanguage = test.language
		trackingID, err := store.CreateSecurityReport(context.Background(), key, input)
		if err != nil {
			t.Fatalf("create report with language %q: %v", test.language, err)
		}
		lastTrackingID = trackingID
		language, err := store.SecurityReportLanguage(context.Background(), trackingID)
		if err != nil || language != test.want {
			t.Fatalf("report language = %q, error = %v; want %q", language, err, test.want)
		}
		var stored string
		if err := store.ReadDB().QueryRow(`SELECT researcher_language FROM security_reports WHERE tracking_id=?`, trackingID).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if stored != test.want {
			t.Fatalf("stored report language = %q, want %q", stored, test.want)
		}
	}
	if _, err := store.writeDB.Exec(`UPDATE security_reports SET researcher_language='unsupported' WHERE tracking_id=?`, lastTrackingID); err != nil {
		t.Fatal(err)
	}
	if language, err := store.SecurityReportLanguage(context.Background(), lastTrackingID); err != nil || language != "en" {
		t.Fatalf("invalid stored language = %q, error = %v; want en", language, err)
	}
	base.ResearcherLanguage = "ES"
	if _, err := store.CreateSecurityReport(context.Background(), key, base); err == nil {
		t.Fatal("accepted a noncanonical researcher language")
	}
}

func TestMigrateSecurityReportLanguageAddsCanonicalDefault(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE security_reports (
		tracking_id VARCHAR(32) PRIMARY KEY, id_window BIGINT NOT NULL, severity VARCHAR(16) NOT NULL,
		component VARCHAR(255) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'received',
		body_enc BLOB NOT NULL, body_alg VARCHAR(16) NOT NULL, contact_enc BLOB,
		credit_pref VARCHAR(8) NOT NULL DEFAULT 'no', credit_name VARCHAR(100),
		researcher_comment TEXT NOT NULL DEFAULT '', disclosure_date DATE,
		cve_requested BOOLEAN NOT NULL DEFAULT FALSE, token_hash VARCHAR(64) NOT NULL,
		token_last_used DATE, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, closed_at TIMESTAMP
	)`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO security_reports (tracking_id,id_window,severity,component,body_enc,body_alg,token_hash) VALUES(?,?,?,?,?,?,?)`, "sec_0123456789abcdef", 1, "low", "API", []byte("encrypted"), "aes-256-gcm", "token-hash"); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenSQLite(databasePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	var columnType string
	var notNull int
	var defaultValue sql.NullString
	if err := store.ReadDB().QueryRow(`SELECT type, "notnull", dflt_value FROM pragma_table_info('security_reports') WHERE name='researcher_language'`).Scan(&columnType, &notNull, &defaultValue); err != nil {
		t.Fatal(err)
	}
	if columnType != "VARCHAR(255)" || notNull != 1 || !defaultValue.Valid || defaultValue.String != "'en'" {
		t.Fatalf("researcher_language schema = type %q notnull %d default %#v", columnType, notNull, defaultValue)
	}
	var language string
	if err := store.ReadDB().QueryRow(`SELECT researcher_language FROM security_reports WHERE tracking_id=?`, "sec_0123456789abcdef").Scan(&language); err != nil {
		t.Fatal(err)
	}
	if language != "en" {
		t.Fatalf("migrated report language = %q, want en", language)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("repeat schema migration: %v", err)
	}
}

func TestSecurityReportMetadataAndExportErrors(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.ListSecurityReports(context.Background(), "unknown"); err == nil {
		t.Fatal("accepted an unsupported report status")
	}
	reports, err := store.ListSecurityReports(context.Background(), "")
	if err != nil || len(reports) != 0 {
		t.Fatalf("empty report list = %#v, error = %v", reports, err)
	}
	if _, err := store.ExportSecurityReport(context.Background(), "sec_0000000000000000"); err == nil {
		t.Fatal("exported a missing report")
	}
	for _, id := range []string{"", "sec_000000000000000g", "sec_000000000000000"} {
		if validSecurityTrackingID(id) {
			t.Errorf("accepted malformed report id %q", id)
		}
	}
	if !validSecurityTrackingID("sec_0123456789abcdef") {
		t.Fatal("rejected a valid tracking id")
	}
}

func TestUpdateSecurityReportProgressionAndDisclosureCredit(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	id, err := store.CreateSecurityReport(context.Background(), []byte("0123456789abcdef0123456789abcdef"), SecurityReportSubmission{
		Severity: "medium", Component: "API", Body: map[string]any{"summary": "private"},
		Contact: map[string]any{"email": "private@example.com"}, CreditPref: "anon", StatusToken: "status-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"triaged", "confirmed", "patching", "disclosed"} {
		old, next, err := store.UpdateSecurityReport(context.Background(), id, SecurityReportUpdate{Status: &status})
		if err != nil || next != status {
			t.Fatalf("status update to %s: old=%s next=%s err=%v", status, old, next, err)
		}
	}
	var credit, severity, disclosed string
	if err := store.ReadDB().QueryRow(`SELECT credit,severity,disclosed_on FROM security_thanks WHERE tracking_id=?`, id).Scan(&credit, &severity, &disclosed); err != nil {
		t.Fatal(err)
	}
	if credit != "Anonymous Researcher #1" || severity != "medium" || disclosed == "" {
		t.Fatalf("hall-of-fame entry = %q, %q, %q", credit, severity, disclosed)
	}
	backward := "confirmed"
	if _, _, err := store.UpdateSecurityReport(context.Background(), id, SecurityReportUpdate{Status: &backward}); err == nil {
		t.Fatal("allowed a disclosed report to move backward")
	}
	comment, date := "Coordinated update", "2026-12-01"
	if _, _, err := store.UpdateSecurityReport(context.Background(), id, SecurityReportUpdate{ResearcherNote: &comment, DisclosureDate: &date}); err != nil {
		t.Fatalf("metadata update on a closed report failed: %v", err)
	}
}

func TestUpdateSecurityReportRejectsInvalidMetadata(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	id, err := store.CreateSecurityReport(context.Background(), []byte("0123456789abcdef0123456789abcdef"), SecurityReportSubmission{
		Severity: "low", Component: "API", Body: map[string]any{"summary": "private"}, Contact: map[string]any{"email": "private@example.com"}, CreditPref: "no", StatusToken: "status-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	badStatus, badSeverity, badDate, longNote := "unknown", "urgent", "2026-99-99", strings.Repeat("x", 2001)
	for _, update := range []SecurityReportUpdate{
		{},
		{Status: &badStatus},
		{Severity: &badSeverity},
		{DisclosureDate: &badDate},
		{ResearcherNote: &longNote},
	} {
		if _, _, err := store.UpdateSecurityReport(context.Background(), id, update); err == nil {
			t.Errorf("accepted invalid update %#v", update)
		}
	}
}

func TestPurgeClosedSecurityReportsHonorsRetentionCutoff(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	key := []byte("0123456789abcdef0123456789abcdef")
	closedID, err := store.CreateSecurityReport(context.Background(), key, SecurityReportSubmission{
		Severity: "low", Component: "API", Body: map[string]any{"summary": "closed"}, Contact: map[string]any{"email": "closed@example.com"}, CreditPref: "no", StatusToken: "closed-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	openID, err := store.CreateSecurityReport(context.Background(), key, SecurityReportSubmission{
		Severity: "low", Component: "API", Body: map[string]any{"summary": "open"}, Contact: map[string]any{"email": "open@example.com"}, CreditPref: "no", StatusToken: "open-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	status := "disclosed"
	if _, _, err := store.UpdateSecurityReport(context.Background(), closedID, SecurityReportUpdate{Status: &status}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().AddDate(0, 0, -400).Format(time.RFC3339)
	if _, err := store.writeDB.Exec(`UPDATE security_reports SET closed_at=? WHERE tracking_id=?`, old, closedID); err != nil {
		t.Fatal(err)
	}
	deleted, err := store.PurgeClosedSecurityReports(context.Background(), time.Now().UTC().AddDate(0, 0, -365))
	if err != nil || deleted != 1 {
		t.Fatalf("purge deleted=%d error=%v, want one expired closed report", deleted, err)
	}
	var count int
	if err := store.ReadDB().QueryRow(`SELECT COUNT(*) FROM security_reports WHERE tracking_id IN (?,?)`, closedID, openID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("remaining report count=%d error=%v, want open report only", count, err)
	}
}

func TestSecurityReportStatusTokenIsDailyAndContentFree(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	token := strings.Repeat("a", 64)
	id, err := store.CreateSecurityReport(context.Background(), []byte("0123456789abcdef0123456789abcdef"), SecurityReportSubmission{
		Severity: "high", Component: "API", Body: map[string]any{"summary": "private"},
		Contact: map[string]any{"email": "private@example.com"}, CreditPref: "no", StatusToken: token,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	if _, err := store.ConsumeSecurityReportStatus(context.Background(), id, strings.Repeat("b", 64), now); err == nil {
		t.Fatal("accepted an incorrect status token")
	}
	status, err := store.ConsumeSecurityReportStatus(context.Background(), id, token, now)
	if err != nil || status.Status != "received" || status.ResearcherComment != "" || status.DisclosureDate != "" {
		t.Fatalf("status = %#v, error = %v", status, err)
	}
	if _, err := store.ConsumeSecurityReportStatus(context.Background(), id, token, now.Add(time.Hour)); err == nil {
		t.Fatal("allowed more than one status read on the same UTC date")
	}
	if _, err := store.ConsumeSecurityReportStatus(context.Background(), id, token, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("status token did not become available on the next UTC date: %v", err)
	}
}

func TestListSecurityThanksReturnsOnlyPublicFields(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(databaseTestDir(t), "db", "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	id, err := store.CreateSecurityReport(context.Background(), []byte("0123456789abcdef0123456789abcdef"), SecurityReportSubmission{
		Severity: "medium", Component: "API", Body: map[string]any{"summary": "private"},
		Contact: map[string]any{"email": "private@example.com"}, CreditPref: "handle", CreditName: "researcher", StatusToken: "status-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	disclosed := "disclosed"
	if _, _, err := store.UpdateSecurityReport(context.Background(), id, SecurityReportUpdate{Status: &disclosed}); err != nil {
		t.Fatal(err)
	}
	entries, err := store.ListSecurityThanks(context.Background())
	if err != nil || len(entries) != 1 || entries[0].Credit != "researcher" || entries[0].Severity != "medium" || entries[0].DisclosedOn == "" {
		t.Fatalf("thanks = %#v, error = %v", entries, err)
	}
}
