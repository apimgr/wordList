package database

import "testing"

func TestMapServerIdentifiers(t *testing.T) {
	query := `CREATE TABLE IF NOT EXISTS api_tokens (owner_id TEXT REFERENCES owners(id)); CREATE UNIQUE INDEX idx_api_tokens_public_id ON api_tokens(public_id); SELECT 'api_tokens' FROM captcha_challenges`
	want := `CREATE TABLE IF NOT EXISTS srv_api_tokens (owner_id TEXT REFERENCES srv_owners(id)); CREATE UNIQUE INDEX srv_idx_api_tokens_public_id ON srv_api_tokens(public_id); SELECT 'api_tokens' FROM srv_captcha_challenges`
	if got := mapServerIdentifiers(query); got != want {
		t.Fatalf("mapped query = %q, want %q", got, want)
	}
}

func TestMapServerIdentifiersQuotedIdentifiersAndComments(t *testing.T) {
	query := "SELECT \"api_tokens\", `owners`, [captcha_challenges] FROM \"security_reports\" -- api_tokens should stay in this comment\n/* idx_api_tokens_hash and scheduler_tasks stay in this comment */ WHERE name='api_tokens -- not a comment' AND note='it''s owners'"
	want := "SELECT \"srv_api_tokens\", `srv_owners`, [srv_captcha_challenges] FROM \"srv_security_reports\" -- api_tokens should stay in this comment\n/* idx_api_tokens_hash and scheduler_tasks stay in this comment */ WHERE name='api_tokens -- not a comment' AND note='it''s owners'"
	if got := mapServerIdentifiers(query); got != want {
		t.Fatalf("mapped query = %q, want %q", got, want)
	}
}

func TestMapServerIdentifiersIncludesEveryMirroredSchemaTable(t *testing.T) {
	for _, table := range []string{"ip_blocks", "webhook_deliveries", "token_view_nonces"} {
		got := mapServerIdentifiers("SELECT * FROM " + table)
		want := "SELECT * FROM srv_" + table
		if got != want {
			t.Errorf("mapped query for %s = %q, want %q", table, got, want)
		}
	}
	if got := mapServerIdentifiers("CREATE INDEX idx_webhook_deliveries_due ON webhook_deliveries(next_attempt)"); got != "CREATE INDEX srv_idx_webhook_deliveries_due ON srv_webhook_deliveries(next_attempt)" {
		t.Errorf("mapped webhook index = %q", got)
	}
}

func TestNormalizeLibSQLURL(t *testing.T) {
	tests := []struct {
		name, endpoint, token, wantURL, wantToken string
		wantErr                                   bool
	}{
		{name: "https and separate token", endpoint: "https://db.example.test/path", token: "secret", wantURL: "libsql://db.example.test/path", wantToken: "secret"},
		{name: "local sqlite rejected", endpoint: "file:local.db", wantErr: true},
		{name: "missing token", endpoint: "libsql://db.example.test", wantErr: true},
		{name: "authToken rejected", endpoint: "libsql://db.example.test?authToken=secret", wantErr: true},
		{name: "auth_token rejected", endpoint: "libsql://db.example.test?auth_token=secret", wantErr: true},
		{name: "jwt rejected", endpoint: "libsql://db.example.test?jwt=secret", wantErr: true},
		{name: "tls rejected", endpoint: "libsql://db.example.test?tls=1", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotURL, gotToken, err := normalizeLibSQLURL(test.endpoint, test.token)
			if (err != nil) != test.wantErr {
				t.Fatalf("error = %v, wantErr %t", err, test.wantErr)
			}
			if err == nil && (gotURL != test.wantURL || gotToken != test.wantToken) {
				t.Fatalf("normalized = (%q, %q), want (%q, %q)", gotURL, gotToken, test.wantURL, test.wantToken)
			}
		})
	}
}
