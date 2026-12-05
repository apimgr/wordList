package app

import (
	"strings"

	"github.com/apimgr/wordList/src/config"
)

func remoteLogSecretValues(cfg *config.ServerConfig) []string {
	if cfg == nil {
		return nil
	}
	var values []string
	var walk func(any, string)
	walk = func(value any, key string) {
		switch current := value.(type) {
		case map[string]interface{}:
			for childKey, child := range current {
				walk(child, childKey)
			}
		case []interface{}:
			for _, child := range current {
				walk(child, key)
			}
		case string:
			name := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "-", "_"), " ", "_"))
			for _, sensitive := range []string{"token", "password", "passwd", "secret", "credential", "private_key", "api_key", "authorization", "username"} {
				if strings.Contains(name, sensitive) && strings.TrimSpace(current) != "" {
					values = append(values, current)
					return
				}
			}
		}
	}
	walk(cfg.Secrets.Raw, "")
	return values
}
