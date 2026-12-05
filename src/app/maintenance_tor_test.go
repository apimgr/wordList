package app

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/paths"
)

func TestOfflineTorStatusIncludesPublishedAddress(t *testing.T) {
	dataDir := t.TempDir()
	paths.InitAll(paths.Overrides{Data: dataDir})
	hostnamePath := filepath.Join(dataDir, "tor", "site", "hostname")
	if err := os.MkdirAll(filepath.Dir(hostnamePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostnamePath, []byte("exampleonion.onion\n"), 0600); err != nil {
		t.Fatal(err)
	}
	output := captureStdout(t, func() {
		if err := printOfflineTorStatus(); err != nil {
			t.Errorf("printOfflineTorStatus(): %v", err)
		}
	})
	if !strings.Contains(output, `"running": false`) || !strings.Contains(output, `"onion_address": "exampleonion.onion"`) {
		t.Fatalf("offline Tor status output = %s", output)
	}
}

func TestTorMaintenanceRejectsInvalidCommandsAndOptions(t *testing.T) {
	if err := handleTorMaintenance(nil); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("empty Tor command error = %v", err)
	}
	if err := handleTorVanity(&config.ServerConfig{}, []string{"start", "--workers=invalid"}, true); err == nil || !strings.Contains(err.Error(), "workers") {
		t.Fatalf("invalid vanity worker error = %v", err)
	}
	if err := handleTorVanity(&config.ServerConfig{}, []string{"start", "--prefix", "abc", "--unexpected"}, true); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("unknown vanity option error = %v", err)
	}
	if err := handleTorVanity(&config.ServerConfig{}, []string{"start"}, true); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("missing vanity prefix error = %v", err)
	}
}

func TestTorRequestSendsOperatorToken(t *testing.T) {
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	var gotAuthorization string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthorization = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"running":true}}`))
	}))
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{}
	cfg.Server.Port = port
	cfg.Secrets.Server.Token = token
	if _, err := torRequest(cfg, http.MethodGet, "status", nil); err != nil {
		t.Fatalf("torRequest(): %v", err)
	}
	if gotAuthorization != "Bearer "+token {
		t.Fatalf("Authorization = %q, want operator bearer token", gotAuthorization)
	}
}

func TestTorOutputAndConfirmationHelpers(t *testing.T) {
	for _, input := range []string{"", "null", `{"running":true}`} {
		var output bytes.Buffer
		originalStdout := os.Stdout
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = writer
		if err := printTorData(json.RawMessage(input)); err != nil {
			t.Errorf("printTorData(%q): %v", input, err)
		}
		_ = writer.Close()
		os.Stdout = originalStdout
		_, _ = output.ReadFrom(reader)
		_ = reader.Close()
		if output.Len() == 0 {
			t.Errorf("printTorData(%q) wrote no JSON", input)
		}
	}
	args, yes := removeTorYesFlag([]string{"restart", "--yes", "--other", "-y"})
	if !yes || strings.Join(args, " ") != "restart --other" {
		t.Fatalf("removeTorYesFlag() = %#v, %t", args, yes)
	}
}
