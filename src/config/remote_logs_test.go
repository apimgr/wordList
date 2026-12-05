package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/paths"
	"gopkg.in/yaml.v3"
)

func TestRemoteLokiCredentialsMigrateAndReloadFromSecrets(t *testing.T) {
	directory := t.TempDir()
	paths.Init(directory, directory)
	configFile := filepath.Join(directory, "server.yml")
	configYAML := "server:\n  logs:\n    remote:\n      loki:\n        auth:\n          type: basic\n          username: collector-user\n          password: first-password\n"
	if err := os.WriteFile(configFile, []byte(configYAML), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFromFiles()
	if err != nil {
		t.Fatalf("LoadFromFiles() error: %v", err)
	}
	auth := loaded.Server.Logs.Remote.Loki.Auth
	if auth.Type != "basic" || auth.Username != "collector-user" || auth.Password != "first-password" {
		t.Fatalf("loaded remote Loki auth = %#v", auth)
	}
	secretsFile := filepath.Join(directory, "secrets.yml")
	secretsData, err := os.ReadFile(secretsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretsData), "collector-user") || !strings.Contains(string(secretsData), "first-password") {
		t.Fatal("remote Loki credentials were not migrated into secrets.yml")
	}
	for _, path := range []string{configFile, filepath.Join(directory, "server.d", "logs.yml")} {
		data, readErr := os.ReadFile(path)
		if readErr == nil && (strings.Contains(string(data), "collector-user") || strings.Contains(string(data), "first-password")) {
			t.Fatalf("remote Loki credentials remain in operator config %s", path)
		}
	}

	var raw map[string]any
	if err := yaml.Unmarshal(secretsData, &raw); err != nil {
		t.Fatal(err)
	}
	server := raw["server"].(map[string]any)
	logs := server["logs"].(map[string]any)
	remote := logs["remote"].(map[string]any)
	loki := remote["loki"].(map[string]any)
	authSecrets := loki["auth"].(map[string]any)
	authSecrets["password"] = "reloaded-password"
	updatedSecrets, err := yaml.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsFile, updatedSecrets, 0600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadForReload()
	if err != nil {
		t.Fatalf("LoadForReload() error: %v", err)
	}
	if got := reloaded.Server.Logs.Remote.Loki.Auth.Password; got != "reloaded-password" {
		t.Fatalf("reloaded Loki password = %q, want secret from updated secrets.yml", got)
	}
}
