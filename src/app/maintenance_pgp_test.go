package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/database"
)

func TestPrivatePGPExportIsExclusiveAndPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.asc")
	if err := writePrivatePGPExport(path, []byte("private key")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("private export permissions = %04o", info.Mode().Perm())
	}
	if err := writePrivatePGPExport(path, []byte("replacement")); err == nil {
		t.Fatal("private export overwrote an existing file")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "private key" {
		t.Fatalf("existing private export = %q, %v", data, err)
	}
}

func TestReadSensitiveLineBoundsInput(t *testing.T) {
	original := os.Stdin
	t.Cleanup(func() { os.Stdin = original })
	for _, test := range []struct {
		name  string
		input string
		limit int
		want  string
		fail  bool
	}{{name: "line", input: "token\r\n", limit: 8, want: "token"}, {name: "too long", input: "longer\n", limit: 3, fail: true}, {name: "eof", input: "", limit: 4, fail: true}} {
		t.Run(test.name, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.WriteString(test.input); err != nil {
				t.Fatal(err)
			}
			_ = writer.Close()
			os.Stdin = reader
			got, err := readSensitiveLine(test.limit)
			_ = reader.Close()
			if test.fail && err == nil {
				t.Fatalf("readSensitiveLine() = %q, nil; want error", got)
			}
			if !test.fail && (err != nil || got != test.want) {
				t.Fatalf("readSensitiveLine() = %q, %v; want %q", got, err, test.want)
			}
		})
	}
}

func TestConfirmPGPSensitiveRequiresReasonAndConfirmation(t *testing.T) {
	original := os.Stdin
	t.Cleanup(func() { os.Stdin = original })
	for _, test := range []struct {
		name  string
		input string
		want  string
		fail  bool
	}{
		{name: "confirmed", input: "rotate key\nCONFIRM\n", want: "rotate key"},
		{name: "missing reason", input: "\n", fail: true},
		{name: "not confirmed", input: "rotate key\nNO\n", fail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.WriteString(test.input); err != nil {
				t.Fatal(err)
			}
			_ = writer.Close()
			os.Stdin = reader
			got, err := confirmPGPSensitive("rotate the project key", nil)
			_ = reader.Close()
			if test.fail && err == nil {
				t.Fatal("confirmPGPSensitive() succeeded; want error")
			}
			if !test.fail && (err != nil || got != test.want) {
				t.Fatalf("confirmPGPSensitive() = %q, %v; want %q", got, err, test.want)
			}
		})
	}
}

func TestConfirmPGPSensitiveUsesRequestedLanguage(t *testing.T) {
	originalStdin, originalStderr := os.Stdin, os.Stderr
	t.Cleanup(func() {
		os.Stdin = originalStdin
		os.Stderr = originalStderr
	})
	reader, input, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := input.WriteString("motivo de prueba\nCONFIRM\n"); err != nil {
		t.Fatal(err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdin = reader
	stderr, output, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = output
	operation := i18n.Translate("es", "cli.server_pgp_operation_rotate")
	_, _ = confirmPGPSensitive(operation, nil, "es")
	_ = reader.Close()
	_ = output.Close()
	prompt, readErr := io.ReadAll(stderr)
	_ = stderr.Close()
	if readErr != nil {
		t.Fatalf("read localized PGP prompts: %v", readErr)
	}
	if !strings.Contains(string(prompt), "Motivo:") || !strings.Contains(string(prompt), "Escriba CONFIRM para "+operation) {
		t.Fatalf("Spanish PGP prompts = %q", prompt)
	}
}

func TestPGPExportLimitIsPerOperatorAndOnePerHour(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close PGP test store: %v", err)
		}
	})
	ctx := context.Background()
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)
	if err := enforcePGPExportLimit(ctx, store, "alice", now); err != nil {
		t.Fatal(err)
	}
	if err := enforcePGPExportLimit(ctx, store, "alice", now.Add(30*time.Minute)); err == nil {
		t.Fatal("same-operator export within an hour succeeded")
	}
	if err := enforcePGPExportLimit(ctx, store, "bob", now.Add(30*time.Minute)); err != nil {
		t.Fatalf("different-operator export was rejected: %v", err)
	}
	if err := enforcePGPExportLimit(ctx, store, "alice", now.Add(time.Hour)); err != nil {
		t.Fatalf("export after one hour was rejected: %v", err)
	}
	if err := enforcePGPExportLimit(ctx, nil, "alice", now); err == nil {
		t.Fatal("export limit accepted a nil database")
	}
}

func TestServerAuditEventHasOperatorIdentity(t *testing.T) {
	event := serverAuditEvent("security.pgp_test", map[string]any{"key": "value"})
	if event.Event != "security.pgp_test" || event.Category != "security" || event.Actor.Type != "operator" || event.Actor.ID == "" || event.Actor.IP != "local" || event.Source != "cli" || event.Result != "success" {
		t.Fatalf("server audit event = %+v", event)
	}
}

func TestPrivateKeyExportAuditNeverTrustsEnvironmentForIP(t *testing.T) {
	t.Setenv("SSH_CLIENT", "2001:db8::1 22 49152")
	t.Setenv("SSH_CONNECTION", "2001:db8::1 49152 192.0.2.10 22")
	event := privateKeyExportAuditEvent("scheduled key rotation")
	operator := currentOperatorName()
	if event.Event != "security.private_key_exported" || event.Source != "cli" || event.Actor.Type != "operator" || event.Actor.ID != operator || event.Actor.IP != "" {
		t.Fatalf("private key export audit actor = %+v", event)
	}
	if len(event.Details) != 2 || event.Details["operator"] != operator || event.Details["reason"] != "scheduled key rotation" {
		t.Fatalf("private key export audit details = %#v", event.Details)
	}
}
