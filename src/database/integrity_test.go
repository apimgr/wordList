package database

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckIntegrityCleanSQLiteDatabase(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()

	if err := store.CheckIntegrity(context.Background()); err != nil {
		t.Fatalf("CheckIntegrity() error = %v", err)
	}
}

func TestEnsureSchemaReportsMissingPostMigrationColumn(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	if _, err := store.writeDB.Exec(`ALTER TABLE app_secrets DROP COLUMN updated_at`); err != nil {
		t.Fatalf("remove schema column for fixture: %v", err)
	}

	err = store.EnsureSchema(context.Background())
	var anomaly *IntegrityAnomaly
	if !errors.As(err, &anomaly) {
		t.Fatalf("EnsureSchema() error = %v, want IntegrityAnomaly", err)
	}
	if anomaly.Check != "schema_check" || anomaly.Table != "app_secrets" || anomaly.Count != 1 {
		t.Fatalf("schema anomaly = %#v", anomaly)
	}
	if !store.integrityAnomaly.Load() {
		t.Fatal("missing schema column did not activate the write guard")
	}
}

func TestSQLiteIntegrityCheckRecognizesOnlyRequiredPrimaryCodes(t *testing.T) {
	for _, test := range []struct {
		code int
		want string
	}{
		{code: 11, want: "sqlite_corrupt"},
		{code: 26, want: "sqlite_notadb"},
		{code: 10, want: "sqlite_ioerr"},
		{code: 10 | (3 << 8), want: "sqlite_ioerr"},
		{code: 5, want: ""},
		{code: 19, want: ""},
		{code: 6, want: ""},
	} {
		if got := sqliteIntegrityCheck(test.code); got != test.want {
			t.Errorf("sqliteIntegrityCheck(%d) = %q, want %q", test.code, got, test.want)
		}
	}
}

func TestWriteConstraintFailureDoesNotRaiseDatabaseAnomaly(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	ctx := context.Background()
	insert := func() error {
		return store.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES(?)`, "duplicate-owner")
			return err
		})
	}
	if err := insert(); err != nil {
		t.Fatalf("initial owner insert: %v", err)
	}
	err = insert()
	if err == nil {
		t.Fatal("duplicate primary key insert unexpectedly succeeded")
	}
	var anomaly *IntegrityAnomaly
	if errors.As(err, &anomaly) || store.integrityAnomaly.Load() {
		t.Fatalf("ordinary constraint failure was classified as an anomaly: err=%v active=%v", err, store.integrityAnomaly.Load())
	}
}

func TestCheckIntegrityReportsForeignKeyViolationWithoutRowValues(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()

	ctx := context.Background()
	connection, err := store.writeDB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"PRAGMA foreign_keys=OFF",
		"CREATE TABLE integrity_parent (id INTEGER PRIMARY KEY)",
		"CREATE TABLE integrity_child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES integrity_parent(id), value TEXT NOT NULL)",
		"INSERT INTO integrity_child(id, parent_id, value) VALUES (1, 99, 'private-row-value')",
	} {
		if _, err := connection.ExecContext(ctx, statement); err != nil {
			_ = connection.Close()
			t.Fatalf("execute fixture statement %q: %v", statement, err)
		}
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}

	err = store.CheckIntegrity(ctx)
	var anomaly *IntegrityAnomaly
	if !errors.As(err, &anomaly) {
		t.Fatalf("CheckIntegrity() error = %v, want IntegrityAnomaly", err)
	}
	if anomaly.Check != "foreign_key_check" || anomaly.Table != "integrity_child" || anomaly.Count == 0 {
		t.Fatalf("anomaly = %#v", anomaly)
	}
	if strings.Contains(err.Error(), "private-row-value") || strings.Contains(err.Error(), "99") {
		t.Fatalf("anomaly error exposed row data: %v", err)
	}
	if err := store.Write(ctx, func(*sql.Tx) error { return nil }); !errors.Is(err, ErrIntegrityAnomaly) {
		t.Fatalf("Write() error = %v, want ErrIntegrityAnomaly", err)
	}
	if _, err := store.writeDB.ExecContext(ctx, "DELETE FROM integrity_child WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckIntegrity(ctx); err != nil {
		t.Fatalf("CheckIntegrity() after repair = %v", err)
	}
	if store.integrityAnomaly.Load() {
		t.Fatal("clean integrity check did not clear the write guard")
	}
}

func TestStoreWritePreservesOfflineReadOnlyGuard(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()

	store.SetIntegrityAnomaly(true)
	if err := store.Write(context.Background(), func(*sql.Tx) error { return nil }); !errors.Is(err, ErrIntegrityAnomaly) {
		t.Fatalf("Write() with integrity anomaly = %v, want ErrIntegrityAnomaly", err)
	}
	store.SetIntegrityAnomaly(false)
	store.SetReadOnly(true)
	if err := store.Write(context.Background(), func(*sql.Tx) error { return nil }); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Write() with offline cache = %v, want ErrReadOnly", err)
	}
}

func TestSeedFromSQLiteRejectsWriteDuringIntegrityAnomaly(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	store.remote = true
	store.SetIntegrityAnomaly(true)

	if _, err := store.SeedFromSQLite(context.Background(), filepath.Join(t.TempDir(), "restore.db")); !errors.Is(err, ErrIntegrityAnomaly) {
		t.Fatalf("SeedFromSQLite() error = %v, want ErrIntegrityAnomaly", err)
	}
}

func TestCheckIntegrityQueryFailureIsNotAnAnomaly(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	store.SetIntegrityAnomaly(true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = store.CheckIntegrity(ctx)
	var anomaly *IntegrityAnomaly
	if err == nil || errors.As(err, &anomaly) {
		t.Fatalf("CheckIntegrity() error = %v, want non-anomaly query error", err)
	}
	if !store.integrityAnomaly.Load() {
		t.Fatal("query failure cleared the existing integrity-anomaly guard")
	}
}
