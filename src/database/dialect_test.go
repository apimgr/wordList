package database

import (
	"context"
	"strings"
	"testing"
)

func TestRewriteRemoteQueryPlaceholdersAndLiterals(t *testing.T) {
	query := `SELECT name FROM owners WHERE id=? AND note='?' AND detail="?" -- ?`
	for _, test := range []struct {
		driver string
		want   string
	}{
		{driver: "pgx", want: `SELECT name FROM srv_owners WHERE id=$1 AND note='?' AND detail="?" -- ?`},
		{driver: "sqlserver", want: `SELECT name FROM dbo.srv_owners WHERE id=@p1 AND note='?' AND detail="?" -- ?`},
	} {
		if got := rewriteRemoteQuery(query, test.driver); got != test.want {
			t.Errorf("rewriteRemoteQuery(%s) = %q, want %q", test.driver, got, test.want)
		}
	}
}

func TestMySQLDSNUsesAbsoluteUnixSocket(t *testing.T) {
	dsn, err := mysqlDSN("mysql://app:secret@/wordlist?socket=%2Frun%2Fmysqld%2Fmysqld.sock")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dsn, "@unix(/run/mysqld/mysqld.sock)/wordlist") {
		t.Fatalf("MySQL Unix socket DSN = %q", dsn)
	}
	if _, err := mysqlDSN("mysql://app@/wordlist?socket=relative.sock"); err == nil {
		t.Fatal("MySQL DSN accepted a relative Unix socket")
	}
}

func TestOpenRemoteDeferredReturnsStoreWhenInitialProbeFails(t *testing.T) {
	store, err := OpenRemoteDeferred("pgx", "postgres://user:pass@127.0.0.1:1/wordlist?sslmode=disable", 1)
	if err != nil {
		t.Fatalf("OpenRemoteDeferred() error = %v", err)
	}
	if store == nil {
		t.Fatal("OpenRemoteDeferred() returned a nil store")
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close remote store: %v", err)
		}
	}()
	if err := store.Probe(context.Background()); err == nil {
		t.Fatal("Probe() unexpectedly reached the closed local port")
	}
}

func TestRewriteRemoteQueryUpserts(t *testing.T) {
	tests := []struct {
		name, driver, query, want string
	}{
		{
			name:   "postgres ignore",
			driver: "pgx",
			query:  `INSERT OR IGNORE INTO app_secrets(name,value) VALUES(?,?)`,
			want:   `INSERT INTO srv_app_secrets(name,value) VALUES($1,$2) ON CONFLICT DO NOTHING`,
		},
		{
			name:   "mysql upsert",
			driver: "mysql",
			query:  `INSERT INTO app_secrets(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`,
			want:   `INSERT INTO srv_app_secrets(name,value) VALUES(?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)`,
		},
		{
			name:   "sqlserver upsert",
			driver: "sqlserver",
			query:  `INSERT INTO app_secrets(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`,
			want:   `MERGE dbo.srv_app_secrets WITH (HOLDLOCK) AS target USING (VALUES(@p1,@p2)) AS source (name,value) ON target.name=source.name WHEN MATCHED THEN UPDATE SET target.value=source.value WHEN NOT MATCHED THEN INSERT (name,value) VALUES (source.name,source.value)`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := rewriteRemoteQuery(test.query, test.driver); got != test.want {
				t.Errorf("rewriteRemoteQuery() = %q, want %q", got, test.want)
			}
		})
	}
}
