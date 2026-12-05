package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/apimgr/wordList/src/paths"
	"gopkg.in/yaml.v3"
)

func TestStagedEncryptionKeyRewrapsEncryptedSettingsAndPromotes(t *testing.T) {
	directory := t.TempDir()
	paths.Init(directory, directory)
	oldKey := []byte("0123456789abcdef0123456789abcdef")
	nextKey := []byte("abcdef0123456789abcdef0123456789")
	previousEncrypted, err := encryptSecret(oldKey, "dns-provider-password")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ServerConfig{Secrets: SecretsConfig{
		EncryptionKey: oldKey,
		Raw: map[string]interface{}{"server": map[string]interface{}{
			"security": map[string]interface{}{"encryption_key": base64.RawStdEncoding.EncodeToString(oldKey), "encryption_key_version": 1},
			"ssl":      map[string]interface{}{"letsencrypt": map[string]interface{}{"dns_credentials": map[string]interface{}{"secret": previousEncrypted}}},
		}},
	}}
	if err := SaveStagedEncryptionKey(cfg, nextKey); err != nil {
		t.Fatal(err)
	}
	stagedPath := filepath.Join(directory, "secrets.yml.new")
	info, err := os.Stat(stagedPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("staged secrets mode = %v, error = %v", info.Mode(), err)
	}
	gotKey, err := StagedEncryptionKey()
	if err != nil || string(gotKey) != string(nextKey) {
		t.Fatalf("staged key did not match the requested replacement, error = %v", err)
	}
	data, err := os.ReadFile(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	serverValues := configMapInterface(raw, "server")
	sslValues := configMapInterface(serverValues, "ssl")
	letsencrypt := configMapInterface(sslValues, "letsencrypt")
	credentials := configMapInterface(letsencrypt, "dns_credentials")
	encoded, _ := credentials["secret"].(string)
	plaintext, err := decryptSecret(nextKey, encoded)
	if err != nil || plaintext != "dns-provider-password" {
		t.Fatalf("staged encrypted setting = %q, error = %v", plaintext, err)
	}
	if err := PromoteStagedEncryptionKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, "secrets.yml")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stagedPath); !os.IsNotExist(err) {
		t.Fatalf("staged file remains after promotion: %v", err)
	}
}
