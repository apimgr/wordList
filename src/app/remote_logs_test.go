package app

import (
	"testing"

	"github.com/apimgr/wordList/src/config"
)

func TestRemoteLogSecretValuesIncludesBasicAuthUsername(t *testing.T) {
	cfg := &config.ServerConfig{Secrets: config.SecretsConfig{Raw: map[string]interface{}{
		"server": map[string]interface{}{
			"logs": map[string]interface{}{
				"remote": map[string]interface{}{
					"loki": map[string]interface{}{
						"auth": map[string]interface{}{"username": "collector-user"},
					},
				},
			},
		},
	}}}
	for _, value := range remoteLogSecretValues(cfg) {
		if value == "collector-user" {
			return
		}
	}
	t.Fatal("remote Basic authentication username was not registered for redaction")
}
