package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/privilege"
	torservice "github.com/apimgr/wordList/src/tor"
)

type torControlEnvelope struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data"`
	Error   string          `json:"error"`
	Message string          `json:"message"`
}

func handleTorMaintenance(args []string) (result error) {
	var cfg *config.ServerConfig
	defer func() {
		if result != nil {
			result = localizeTorMaintenanceError(cfg, result)
		}
	}()
	args, yes := removeTorYesFlag(args)
	if len(args) == 0 {
		return errors.New("usage: --maintenance tor status|validate|restart|regenerate|vanity|import-keys")
	}
	command := args[0]
	var cfgErr error
	cfg, cfgErr = config.LoadForReload()
	if cfgErr != nil || cfg == nil {
		if command == "status" {
			return printOfflineTorStatus()
		}
		return fmt.Errorf("load server configuration: %w", cfgErr)
	}
	if command == "status" || command == "validate" {
		method, endpoint := http.MethodGet, "status"
		if command == "validate" {
			method, endpoint = http.MethodPost, "validate"
		}
		if response, err := torRequest(cfg, method, endpoint, nil); err == nil && response.OK {
			if command == "validate" {
				var result struct {
					Valid bool `json:"valid"`
				}
				if json.Unmarshal(response.Data, &result) == nil && !result.Valid {
					_ = printTorData(response.Data)
					return errors.New("tor configuration is invalid")
				}
			}
			return printTorData(response.Data)
		}
		if command == "status" {
			return printOfflineTorStatus()
		}
		return validateTorConfiguration(cfg)
	}
	if len(args) >= 2 && command == "vanity" {
		return handleTorVanity(cfg, args[1:], yes)
	}
	var path, endpoint string
	var body interface{}
	switch command {
	case "restart":
		if len(args) != 1 {
			return errors.New("usage: --maintenance tor restart")
		}
		endpoint = "restart"
	case "regenerate":
		if len(args) != 1 {
			return errors.New("usage: --maintenance tor regenerate [--yes]")
		}
		if !yes && !confirmTorAction(torCLIText(cfg, "tor_confirm_regenerate")) {
			return errors.New("operation cancelled")
		}
		endpoint, body = "regenerate", map[string]bool{"confirm": true}
	case "import-keys":
		if len(args) != 2 || !filepath.IsAbs(args[1]) {
			return errors.New("usage: --maintenance tor import-keys ABSOLUTE_KEY_DIRECTORY [--yes]")
		}
		if !yes && !confirmTorAction(torCLIText(cfg, "tor_confirm_import")) {
			return errors.New("operation cancelled")
		}
		endpoint, body = "import-keys", map[string]interface{}{"path": args[1], "confirm": true}
	default:
		return fmt.Errorf("unknown Tor command %q", command)
	}
	path = endpoint
	response, err := torRequest(cfg, http.MethodPost, path, body)
	if err != nil {
		if errors.Is(err, errTorServerUnavailable) {
			return errors.New("no running server detected — start the server first")
		}
		return err
	}
	return printTorData(response.Data)
}

func handleTorVanity(cfg *config.ServerConfig, args []string, yes bool) error {
	switch args[0] {
	case "start":
		prefix, workers := "", 0
		for i := 1; i < len(args); i++ {
			switch {
			case strings.HasPrefix(args[i], "--prefix="):
				prefix = strings.TrimPrefix(args[i], "--prefix=")
			case args[i] == "--prefix" && i+1 < len(args):
				i++
				prefix = args[i]
			case strings.HasPrefix(args[i], "--workers="):
				value, err := strconv.Atoi(strings.TrimPrefix(args[i], "--workers="))
				if err != nil {
					return errors.New("workers must be a positive integer")
				}
				workers = value
			case args[i] == "--workers" && i+1 < len(args):
				i++
				value, err := strconv.Atoi(args[i])
				if err != nil {
					return errors.New("workers must be a positive integer")
				}
				workers = value
			default:
				return errors.New("usage: --maintenance tor vanity start --prefix PREFIX [--workers N]")
			}
		}
		if prefix == "" {
			return errors.New("usage: --maintenance tor vanity start --prefix PREFIX [--workers N]")
		}
		_, err := sendTorMutation(cfg, "vanity/start", map[string]interface{}{"prefix": prefix, "workers": workers})
		return err
	case "stop":
		if len(args) != 1 {
			return errors.New("usage: --maintenance tor vanity stop")
		}
		response, err := sendTorMutation(cfg, "vanity/stop", nil)
		if err != nil {
			return err
		}
		return printTorData(response.Data)
	case "apply":
		if len(args) > 2 {
			return errors.New("usage: --maintenance tor vanity apply [ADDRESS] [--yes]")
		}
		address := ""
		if len(args) == 2 {
			address = args[1]
		}
		if !yes && !confirmTorAction(torCLIText(cfg, "tor_confirm_apply")) {
			return errors.New("operation cancelled")
		}
		response, err := sendTorMutation(cfg, "vanity/apply", map[string]interface{}{"address": address, "confirm": true})
		if err != nil {
			return err
		}
		return printTorData(response.Data)
	default:
		return fmt.Errorf("unknown Tor vanity command %q", args[0])
	}
}

func torCLIText(cfg *config.ServerConfig, key string) string {
	language := "en"
	if cfg != nil && cfg.Server.I18N.DefaultLanguage != "" {
		language = cfg.Server.I18N.DefaultLanguage
	}
	return i18n.Translate(language, "cli."+key)
}

func localizeTorMaintenanceError(cfg *config.ServerConfig, err error) error {
	if err == nil {
		return nil
	}
	message := strings.ToLower(err.Error())
	key := "error_connection"
	switch {
	case strings.Contains(message, "no running server detected"):
		key = "tor_no_server"
	case strings.Contains(message, "operation cancelled"):
		key = "tor_cancelled"
	case strings.Contains(message, "workers must be a positive integer"):
		key = "tor_workers_positive"
	case strings.Contains(message, "usage:"):
		key = "error_usage"
	case strings.Contains(message, "configuration") || strings.Contains(message, "config"):
		key = "error_config"
	case strings.Contains(message, "invalid") || strings.Contains(message, "must be") || strings.Contains(message, "prefix"):
		key = "error_invalid"
	}
	return errors.New(torCLIText(cfg, key))
}

func sendTorMutation(cfg *config.ServerConfig, endpoint string, body interface{}) (torControlEnvelope, error) {
	response, err := torRequest(cfg, http.MethodPost, endpoint, body)
	if err != nil {
		if errors.Is(err, errTorServerUnavailable) {
			return torControlEnvelope{}, errors.New("no running server detected — start the server first")
		}
		return torControlEnvelope{}, err
	}
	return response, nil
}

var errTorServerUnavailable = errors.New("no running server detected")

func torRequest(cfg *config.ServerConfig, method, endpoint string, body interface{}) (result torControlEnvelope, returnErr error) {
	if cfg.Server.PIDFile && !paths.IsApplicationContainer() {
		active, err := privilege.PIDFileActive(paths.PIDFile())
		if err != nil {
			return torControlEnvelope{}, fmt.Errorf("check server PID file: %w", err)
		}
		if !active {
			return torControlEnvelope{}, errTorServerUnavailable
		}
	}
	port := strings.TrimSpace(cfg.Server.Port)
	if envPort := strings.TrimSpace(os.Getenv("PORT")); envPort != "" {
		port = envPort
	}
	if port == "" {
		return torControlEnvelope{}, errTorServerUnavailable
	}
	address := net.JoinHostPort("127.0.0.1", port)
	if strings.TrimSpace(cfg.Server.Address) == "::1" {
		address = net.JoinHostPort("::1", port)
	}
	url := "http://" + address + "/server/tor/" + strings.TrimLeft(endpoint, "/")
	var requestBody io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return torControlEnvelope{}, err
		}
		requestBody = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, url, requestBody)
	if err != nil {
		return torControlEnvelope{}, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if cfg.Secrets.OperatorTokenValid() {
		request.Header.Set("Authorization", "Bearer "+cfg.Secrets.Server.Token)
	}
	client := &http.Client{Timeout: 4 * time.Minute, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return torControlEnvelope{}, errTorServerUnavailable
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close Tor control response: %w", err))
		}
	}()
	var envelope torControlEnvelope
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&envelope); err != nil {
		return torControlEnvelope{}, fmt.Errorf("decode Tor control response: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || !envelope.OK {
		message := strings.TrimSpace(envelope.Message)
		if message == "" {
			message = fmt.Sprintf("Tor control request failed with HTTP %d", response.StatusCode)
		}
		return envelope, errors.New(message)
	}
	return envelope, nil
}

func validateTorConfiguration(cfg *config.ServerConfig) error {
	manager, err := torservice.NewManager(context.Background(), torServiceConfig(cfg), torservice.Paths{
		Config: paths.ConfigDir(), Data: paths.DataDir(), Log: paths.LogDir(),
	}, http.NotFoundHandler())
	if err != nil {
		return err
	}
	if err := manager.Close(); err != nil {
		return err
	}
	return printTorData(json.RawMessage(`{"valid":true,"errors":[]}`))
}

func printOfflineTorStatus() error {
	address := ""
	if contents, err := os.ReadFile(filepath.Join(paths.DataDir(), "tor", "site", "hostname")); err == nil {
		address = strings.TrimSpace(string(contents))
	}
	data := map[string]interface{}{"running": false, "version": "", "bootstrap_percent": 0, "circuit_established": false, "vanity": map[string]interface{}{"state": "idle", "candidates": []string{}}}
	if address != "" {
		data["onion_address"] = address
	}
	return printTorDataValue(data)
}

func printTorData(data json.RawMessage) error {
	var value interface{}
	if len(data) == 0 || string(data) == "null" {
		value = map[string]interface{}{}
	} else if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	return printTorDataValue(value)
}

func printTorDataValue(value interface{}) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func removeTorYesFlag(args []string) ([]string, bool) {
	filtered := make([]string, 0, len(args))
	yes := false
	for _, arg := range args {
		if arg == "--yes" || arg == "-y" {
			yes = true
			continue
		}
		filtered = append(filtered, arg)
	}
	return filtered, yes
}

func confirmTorAction(message string) bool {
	fmt.Fprintf(os.Stderr, "%s [y/N] ", message)
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(scanner.Text()))
	return answer == "y" || answer == "yes"
}
