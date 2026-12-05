package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/apimgr/wordList/src/paths"
	"gopkg.in/yaml.v3"
)

// SaveStagedEncryptionKey writes a complete replacement secrets file without
// activating it. Secret values encrypted by the old key are re-encrypted too.
func SaveStagedEncryptionKey(cfg *ServerConfig, nextKey []byte) error {
	if cfg == nil || len(cfg.Secrets.EncryptionKey) != 32 || len(nextKey) != 32 {
		return errors.New("current and replacement encryption keys must be 32 bytes")
	}
	raw := cloneConfigMap(cfg.Secrets.Raw)
	serverValues := configMapInterface(raw, "server")
	securityValues := configMapInterface(serverValues, "security")
	securityValues["encryption_key"] = base64.RawStdEncoding.EncodeToString(nextKey)
	version := 1
	if current, ok := securityValues["encryption_key_version"].(int); ok && current < int(^uint(0)>>1) {
		version = current + 1
	} else if current, ok := securityValues["encryption_key_version"].(uint64); ok && current < uint64(^uint(0)>>1) {
		version = int(current + 1)
	}
	securityValues["encryption_key_version"] = version
	serverValues["security"] = securityValues
	raw["server"] = serverValues
	rotated, err := reencryptSecretValues(raw, cfg.Secrets.EncryptionKey, nextKey)
	if err != nil {
		return err
	}
	raw, _ = rotated.(map[string]any)
	if _, err := os.Lstat(stagedEncryptionKeyPath()); err == nil {
		return errors.New("a staged encryption-key rotation already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect staged secrets file: %w", err)
	}
	return saveSecrets(stagedEncryptionKeyPath(), SecretsConfig{Raw: raw})
}

// StagedEncryptionKey reads the replacement key from a pending secrets file.
func StagedEncryptionKey() ([]byte, error) {
	path := stagedEncryptionKeyPath()
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("staged secrets file must be a private regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse staged secrets file: %w", err)
	}
	serverValues := configMapInterface(raw, "server")
	securityValues := configMapInterface(serverValues, "security")
	encoded, _ := securityValues["encryption_key"].(string)
	key, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		key, err = base64.StdEncoding.DecodeString(encoded)
	}
	if err != nil || len(key) != 32 {
		return nil, errors.New("staged encryption key is invalid")
	}
	return key, nil
}

// PromoteStagedEncryptionKey atomically activates the staged secrets file.
func PromoteStagedEncryptionKey() error {
	stage, active := stagedEncryptionKeyPath(), filepath.Join(paths.ConfigDir(), "secrets.yml")
	info, err := os.Lstat(stage)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return errors.New("staged secrets file must be a private regular file")
	}
	if err := os.Rename(stage, active); err != nil {
		return fmt.Errorf("activate staged secrets file: %w", err)
	}
	dir, err := os.Open(paths.ConfigDir())
	if err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return fmt.Errorf("sync config directory after key rotation: %w", err)
	}
	return dir.Close()
}

func stagedEncryptionKeyPath() string {
	return filepath.Join(paths.ConfigDir(), "secrets.yml.new")
}

func configMapInterface(parent map[string]interface{}, key string) map[string]interface{} {
	if values, ok := parent[key].(map[string]interface{}); ok && values != nil {
		return values
	}
	values := make(map[string]interface{})
	parent[key] = values
	return values
}

func reencryptSecretValues(value interface{}, oldKey, nextKey []byte) (interface{}, error) {
	switch typed := value.(type) {
	case map[string]interface{}:
		for key, child := range typed {
			rotated, err := reencryptSecretValues(child, oldKey, nextKey)
			if err != nil {
				return nil, fmt.Errorf("reencrypt secret setting %s: %w", key, err)
			}
			typed[key] = rotated
		}
		return typed, nil
	case []interface{}:
		for index, child := range typed {
			rotated, err := reencryptSecretValues(child, oldKey, nextKey)
			if err != nil {
				return nil, fmt.Errorf("reencrypt secret list item %d: %w", index, err)
			}
			typed[index] = rotated
		}
		return typed, nil
	case string:
		if strings.HasPrefix(typed, encryptedSecretPrefix) {
			plaintext, err := decryptSecret(oldKey, typed)
			if err != nil {
				return nil, errors.New("an encrypted setting cannot be decrypted with the active key")
			}
			replacement, err := encryptSecret(nextKey, plaintext)
			if err != nil {
				return nil, err
			}
			return replacement, nil
		}
		return typed, nil
	default:
		return value, nil
	}
}
