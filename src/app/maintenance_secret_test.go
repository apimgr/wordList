package app

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/paths"
)

func TestEnsureEncryptionRotationServerStopped(t *testing.T) {
	previousConfig, previousData := paths.ConfigDir(), paths.DataDir()
	root := t.TempDir()
	paths.Init(root, root)
	t.Cleanup(func() { paths.Init(previousConfig, previousData) })
	configFile := filepath.Join(root, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  address: 192.0.2.10\n  port: \"12345\"\n  pidfile: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		options config.RuntimeCLIConfig
		useEnv  bool
	}{
		{name: "CLI overrides", options: config.RuntimeCLIConfig{Address: "127.0.0.1"}},
		{name: "environment overrides", useEnv: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			cfg := &config.ServerConfig{}
			cfg.Server.Address = "192.0.2.10"
			cfg.Server.Port = "12345"
			if test.useEnv {
				t.Setenv("LISTEN", "127.0.0.1")
				t.Setenv("PORT", strconv.Itoa(port))
			} else {
				t.Setenv("LISTEN", "")
				t.Setenv("PORT", "")
				test.options.Port = strconv.Itoa(port)
			}
			if err := ensureEncryptionRotationServerStopped(cfg, test.options); err == nil {
				_ = listener.Close()
				t.Fatal("active server listener was accepted for encryption-key rotation")
			}
			if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
			if err := ensureEncryptionRotationServerStopped(cfg, test.options); err != nil {
				t.Fatalf("stopped server check = %v; want nil", err)
			}
		})
	}
}
