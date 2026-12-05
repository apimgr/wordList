//go:build windows

package privilege

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type StartupSettings struct {
	Port            string
	PortConfigured  bool
	Address         string
	DefaultLanguage string
	PIDFileEnabled  bool
	Daemonize       bool
	AuditGroup      string
}

func ReadStartupSettings(configDir string, systemMode bool) StartupSettings {
	settings := StartupSettings{PIDFileEnabled: true}
	for _, path := range startupConfigFiles(configDir) {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var document map[string]any
		if yaml.Unmarshal(data, &document) != nil {
			continue
		}
		server, _ := document["server"].(map[string]any)
		if server == nil {
			continue
		}
		if raw, exists := server["port"]; exists {
			value, valid := startupScalar(raw)
			settings.Port = value
			settings.PortConfigured = valid && value != ""
		}
		if raw, exists := server["address"]; exists {
			value, valid := startupScalar(raw)
			if valid && value != "" {
				settings.Address = value
			} else {
				settings.Address = ""
			}
		}
		if i18n, ok := server["i18n"].(map[string]any); ok {
			if raw, exists := i18n["default_language"]; exists {
				value, valid := startupScalar(raw)
				if valid {
					settings.DefaultLanguage = value
				} else {
					settings.DefaultLanguage = "en"
				}
			}
		}
		if raw, exists := server["pidfile"]; exists {
			if enabled, ok := raw.(bool); ok {
				settings.PIDFileEnabled = enabled
			}
		}
		if raw, exists := server["daemonize"]; exists {
			if enabled, ok := raw.(bool); ok {
				settings.Daemonize = enabled
			} else {
				settings.Daemonize = false
			}
		}
		if systemMode {
			logs, _ := server["logs"].(map[string]any)
			audit, _ := logs["audit"].(map[string]any)
			if raw, exists := audit["group"]; exists {
				value, valid := startupScalar(raw)
				if valid {
					settings.AuditGroup = value
				} else {
					settings.AuditGroup = ""
				}
			}
		}
	}
	return settings
}

func ChoosePort(cliPort, environmentPort, configPort string, applicationContainer bool) (string, error) {
	for _, value := range []string{cliPort, environmentPort, configPort} {
		if strings.TrimSpace(value) != "" {
			ports, err := parsePorts(value)
			if err != nil {
				return "", err
			}
			return strings.Join(ports, ","), nil
		}
	}
	if applicationContainer {
		return "80", nil
	}
	value, err := rand.Int(rand.Reader, big.NewInt(1000))
	if err != nil {
		return "", fmt.Errorf("choose default listen port: %w", err)
	}
	return strconv.Itoa(64000 + int(value.Int64())), nil
}

func SeedFirstRunConfig(configDir string, settings StartupSettings) (bool, error) {
	path := filepath.Join(configDir, "server.yml")
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("configuration file must be a regular file: %s", path)
		}
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("inspect configuration file %s: %w", path, err)
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return false, fmt.Errorf("create configuration directory %s: %w", configDir, err)
	}
	server := map[string]string{"port": settings.Port}
	if settings.Address != "" {
		server["address"] = settings.Address
	}
	data, err := yaml.Marshal(map[string]any{"server": server})
	if err != nil {
		return false, fmt.Errorf("encode initial configuration: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if os.IsExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("write initial configuration %s: %w", path, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return false, fmt.Errorf("write initial configuration %s: %w", path, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return false, fmt.Errorf("sync initial configuration %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return false, fmt.Errorf("close initial configuration %s: %w", path, err)
	}
	return true, nil
}

func BindPrivileged(address, port string) (net.Listener, error) {
	if _, err := parsePort(port); err != nil {
		return nil, err
	}
	return nil, nil
}

// BindConfiguredPorts binds every selected HTTP/HTTPS port before service setup.
// On failure, all listeners already opened by this call are closed.
func BindConfiguredPorts(address, ports string) ([]net.Listener, error) {
	selected, err := parsePorts(ports)
	if err != nil {
		return nil, err
	}
	host := strings.TrimSpace(address)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	listeners := make([]net.Listener, 0, len(selected))
	for _, value := range selected {
		listener, listenErr := net.Listen("tcp", net.JoinHostPort(host, value))
		if listenErr != nil {
			for _, opened := range listeners {
				_ = opened.Close()
			}
			return nil, fmt.Errorf("bind port %s on %s: %w", value, host, listenErr)
		}
		listeners = append(listeners, listener)
	}
	return listeners, nil
}

func parsePort(value string) (int, error) {
	ports, err := parsePorts(value)
	if err != nil {
		return 0, err
	}
	if len(ports) != 1 {
		return 0, fmt.Errorf("invalid single listen port %q", value)
	}
	port, _ := strconv.Atoi(ports[0])
	return port, nil
}

func parsePorts(value string) ([]string, error) {
	parts := strings.Split(strings.TrimSpace(value), ",")
	if len(parts) < 1 || len(parts) > 2 {
		return nil, fmt.Errorf("invalid listen port list %q: specify one or two ports", value)
	}
	ports := make([]string, 0, len(parts))
	seen := make(map[int]bool, len(parts))
	for _, part := range parts {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid listen port %q", strings.TrimSpace(part))
		}
		if seen[port] {
			return nil, fmt.Errorf("invalid listen port list %q: duplicate port %d", value, port)
		}
		seen[port] = true
		ports = append(ports, strconv.Itoa(port))
	}
	return ports, nil
}

func startupScalar(value any) (string, bool) {
	switch value := value.(type) {
	case string:
		return strings.TrimSpace(value), true
	case int:
		return strconv.Itoa(value), true
	case int64:
		return strconv.FormatInt(value, 10), true
	default:
		return "", false
	}
}
