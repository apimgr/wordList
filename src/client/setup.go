package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/common/terminal"
	"golang.org/x/term"
)

func runSetupWizard(configPath string, settings *clientConfig, output, stderr io.Writer) error {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return withExitCode(2, errors.New("no server configured; set server.primary in cli.yml or use --server URL"))
	}
	size := terminal.GetTerminalSize()
	if os.Getenv("TERM") != "dumb" && size.Cols >= 40 {
		return runSetupTUI(configPath, settings)
	}
	return runSetupInline(configPath, settings, output, stderr)
}

func runSetupInline(configPath string, settings *clientConfig, output, stderr io.Writer) error {
	reader := bufio.NewReaderSize(os.Stdin, 1)
	_, _ = fmt.Fprintln(output, i18n.Translate(settings.Lang, "cli.setup_title"))
	_, _ = fmt.Fprint(output, i18n.Translate(settings.Lang, "cli.setup_server_url"), ": ")
	server, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read server URL: %w", err)
	}
	server = strings.TrimSpace(server)
	if err := validateServerURL(server); err != nil {
		return withExitCode(65, err)
	}
	_, _ = fmt.Fprint(output, i18n.Translate(settings.Lang, "cli.setup_token"), ": ")
	tokenBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(output)
	if err != nil {
		return fmt.Errorf("read API token: %w", err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token != "" && !validClientToken(token) {
		return withExitCode(77, errors.New("API token has an invalid format"))
	}
	_, _ = fmt.Fprint(output, i18n.Translate(settings.Lang, "cli.setup_save_prompt"))
	saveConfig, err := readSetupYesNo(reader, true, settings.Lang)
	if err != nil {
		return err
	}
	setDefault := false
	if configPath != configPathDefault() {
		_, _ = fmt.Fprint(output, i18n.Translate(settings.Lang, "cli.setup_default_prompt"))
		setDefault, err = readSetupYesNo(reader, false, settings.Lang)
		if err != nil {
			return err
		}
	}
	connection, err := testClientConnection(server, token)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, i18n.Translate(settings.Lang, "cli.setup_connection_failed"))
		return withExitCode(69, err)
	}
	_, _ = fmt.Fprintln(output, i18n.Translate(settings.Lang, "cli.setup_connection_verified"))
	_, _ = fmt.Fprintln(output, i18n.TranslateFormat(settings.Lang, "cli.setup_server_info", map[string]string{"name": connection.Name, "version": connection.Version}))
	if connection.TokenKind != "" {
		_, _ = fmt.Fprintln(output, i18n.TranslateFormat(settings.Lang, "cli.setup_token_kind", map[string]string{"kind": connection.TokenKind}))
	}
	return persistSetup(configPath, settings, server, token, saveConfig, setDefault)
}

func persistSetup(configPath string, settings *clientConfig, server, token string, saveConfig, setDefault bool) error {
	settings.Server.Primary, settings.Auth.Token = server, token
	if !saveConfig {
		return nil
	}
	if err := saveConfigAt(configPath, settings); err != nil {
		return withExitCode(78, fmt.Errorf("save CLI configuration: %w", err))
	}
	if setDefault && configPath != configPathDefault() {
		defaultConfig, err := loadConfigAt(configPathDefault())
		if err != nil {
			return withExitCode(78, err)
		}
		defaultConfig.Server.Primary, defaultConfig.Auth.Token = server, token
		if err := saveConfigAt(configPathDefault(), defaultConfig); err != nil {
			return withExitCode(78, fmt.Errorf("save default server: %w", err))
		}
	}
	return nil
}

func configPathDefault() string { return filepath.Join(clientConfigDir(), "cli.yml") }

func readSetupYesNo(reader *bufio.Reader, defaultYes bool, language string) (bool, error) {
	answer, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	if answer == "" {
		return defaultYes, nil
	}
	yes := map[string]string{"en": "y yes", "es": "s si sí", "fr": "o oui", "de": "j ja", "it": "s si sì", "ar": "ن نعم"}
	no := map[string]string{"en": "n no", "es": "n no", "fr": "n non", "de": "n nein", "it": "n no", "ar": "ل لا"}
	if strings.Contains(" "+yes[language]+" ", " "+answer+" ") {
		return true, nil
	}
	if strings.Contains(" "+no[language]+" ", " "+answer+" ") {
		return false, nil
	}
	return false, withExitCode(2, errors.New("answer must be yes or no"))
}

type setupConnectionInfo struct {
	Name      string
	Version   string
	TokenKind string
}

type clientTokenStatus uint8

const (
	clientTokenIndeterminate clientTokenStatus = iota
	clientTokenInvalid
	clientTokenValid
)

func checkClientToken(server, token string) (clientTokenStatus, error) {
	request, err := http.NewRequest(http.MethodGet, strings.TrimRight(server, "/")+"/api/"+apiVersion+"/server/auth/check", nil)
	if err != nil {
		return clientTokenIndeterminate, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "wordList-cli/"+Version)
	client := &http.Client{Timeout: requestTimeout}
	response, err := client.Do(request)
	if err != nil {
		return clientTokenIndeterminate, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusUnauthorized {
		return clientTokenInvalid, nil
	}
	if response.StatusCode != http.StatusOK {
		return clientTokenIndeterminate, fmt.Errorf("token check returned %s", response.Status)
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Kind string `json:"kind"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&result); err != nil {
		return clientTokenIndeterminate, fmt.Errorf("decode token check: %w", err)
	}
	if !result.OK || (result.Data.Kind != "operator" && result.Data.Kind != "owner") {
		return clientTokenIndeterminate, errors.New("token check returned an invalid response")
	}
	return clientTokenValid, nil
}

func mayPersistSuppliedToken(server, existing, supplied string) bool {
	if server == "" || !validClientToken(supplied) {
		return false
	}
	if validClientToken(existing) && existing != supplied {
		status, err := checkClientToken(server, existing)
		if err != nil || status != clientTokenInvalid {
			return false
		}
	}
	status, err := checkClientToken(server, supplied)
	return err == nil && status == clientTokenValid
}

func testClientConnection(server, token string) (info setupConnectionInfo, returnErr error) {
	request, err := http.NewRequest(http.MethodGet, strings.TrimRight(server, "/")+"/api/autodiscover", nil)
	if err != nil {
		return setupConnectionInfo{}, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "wordList-cli/"+Version)
	request.Header.Set("Accept-Language", clientLanguage)
	client := &http.Client{Timeout: requestTimeout}
	response, err := client.Do(request)
	if err != nil {
		return setupConnectionInfo{}, fmt.Errorf("cannot connect to server: %w", err)
	}
	defer func() { returnErr = errors.Join(returnErr, response.Body.Close()) }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return setupConnectionInfo{}, fmt.Errorf("server discovery returned %s", response.Status)
	}
	var discovery struct {
		OK   bool `json:"ok"`
		Data struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&discovery); err != nil {
		return setupConnectionInfo{}, fmt.Errorf("decode server discovery: %w", err)
	}
	if !discovery.OK || discovery.Data.Name != "wordList" || strings.TrimSpace(discovery.Data.Version) == "" {
		return setupConnectionInfo{}, errors.New("server discovery did not identify this project")
	}
	info = setupConnectionInfo{Name: discovery.Data.Name, Version: discovery.Data.Version}
	if token == "" {
		return info, nil
	}
	checkURL := strings.TrimRight(server, "/") + "/api/" + apiVersion + "/server/auth/check"
	check, err := http.NewRequest(http.MethodGet, checkURL, nil)
	if err != nil {
		return setupConnectionInfo{}, err
	}
	check.Header.Set("Authorization", "Bearer "+token)
	check.Header.Set("User-Agent", "wordList-cli/"+Version)
	check.Header.Set("Accept-Language", clientLanguage)
	checkResponse, err := client.Do(check)
	if err != nil {
		return setupConnectionInfo{}, fmt.Errorf("cannot validate token: %w", err)
	}
	defer func() { returnErr = errors.Join(returnErr, checkResponse.Body.Close()) }()
	if checkResponse.StatusCode == http.StatusUnauthorized {
		return setupConnectionInfo{}, errors.New("API token was rejected")
	}
	if checkResponse.StatusCode < 200 || checkResponse.StatusCode >= 300 {
		return setupConnectionInfo{}, fmt.Errorf("token check returned %s", checkResponse.Status)
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Kind string `json:"kind"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(checkResponse.Body, 4096)).Decode(&result); err != nil {
		return setupConnectionInfo{}, fmt.Errorf("decode token check: %w", err)
	}
	if !result.OK || (result.Data.Kind != "operator" && result.Data.Kind != "owner") {
		return setupConnectionInfo{}, errors.New("token check returned an invalid response")
	}
	info.TokenKind = result.Data.Kind
	return info, nil
}
