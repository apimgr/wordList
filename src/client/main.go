package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/apimgr/wordList/src/common/display"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/common/output"
	"github.com/apimgr/wordList/src/common/shell"
	"github.com/apimgr/wordList/src/common/version"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/words"
	"github.com/spf13/cobra"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

var (
	Version                    = "devel"
	OfficialSite               = ""
	CommitID                   = "N/A"
	BuildEpoch                 = "0"
	apiVersion                 = "v1"
	requestTimeout             = 30 * time.Second
	requestRetries             = 3
	requestRetryDelay          = time.Second
	clientOutputFormat         = "table"
	clientColorMode            = "auto"
	clientEmojiMode            *bool
	clientForceColor           *bool
	clientPagerMode                  = "auto"
	clientDebug                      = false
	clientQuiet                      = false
	clientVerbose                    = false
	clientCacheEnabled               = true
	clientCacheTTL                   = 5 * time.Minute
	clientCacheMaxSize         int64 = 100 << 20
	clientLoggingFile                = ""
	clientLanguage                   = "en"
	clientLogLevel                   = "warn"
	clientLogRotate                  = "weekly,50MB"
	clientLogKeep                    = "none"
	externalConfigTokenWarning sync.Once
)

type clientConfig struct {
	Lang  string `yaml:"-"`
	Theme struct {
		Mode string `yaml:"mode"`
	} `yaml:"theme"`
	Display struct {
		Mode string `yaml:"mode"`
	} `yaml:"display"`
	TUI struct {
		Enabled bool   `yaml:"enabled"`
		Theme   string `yaml:"theme"`
		Mouse   bool   `yaml:"mouse"`
		Unicode bool   `yaml:"unicode"`
	} `yaml:"tui"`
	Output struct {
		Format  string `yaml:"format"`
		Color   string `yaml:"color"`
		Emoji   *bool  `yaml:"emoji"`
		Pager   string `yaml:"pager"`
		Quiet   bool   `yaml:"quiet"`
		Verbose bool   `yaml:"verbose"`
	} `yaml:"output"`
	Logging struct {
		Level  string `yaml:"level"`
		File   string `yaml:"file"`
		Rotate string `yaml:"rotate"`
		Keep   string `yaml:"keep"`
	} `yaml:"logging"`
	Cache struct {
		Enabled bool           `yaml:"enabled"`
		TTL     clientDuration `yaml:"ttl"`
		MaxSize string         `yaml:"max_size"`
	} `yaml:"cache"`
	Defaults map[string]any `yaml:"defaults"`
	Debug    bool           `yaml:"debug"`
	Update   struct {
		Auto          bool   `yaml:"auto"`
		CheckInterval string `yaml:"check_interval"`
	} `yaml:"update"`
	Server struct {
		Primary    string         `yaml:"primary"`
		APIVersion string         `yaml:"api_version"`
		Timeout    clientDuration `yaml:"timeout"`
		Retry      int            `yaml:"retry"`
		RetryDelay clientDuration `yaml:"retry_delay"`
	} `yaml:"server"`
	Auth struct {
		Token     string `yaml:"token"`
		TokenFile string `yaml:"token_file"`
	} `yaml:"auth"`
}

type clientDuration time.Duration

type cliExitError struct {
	code int
	err  error
}

type clientAPIError struct{ message string }

func (err clientAPIError) Error() string { return err.message }

func (err cliExitError) Error() string { return err.err.Error() }

func (err cliExitError) Unwrap() error { return err.err }

func withExitCode(code int, err error) error {
	if err == nil {
		return nil
	}
	var existing cliExitError
	if errors.As(err, &existing) {
		return err
	}
	return cliExitError{code: code, err: err}
}

func exitCode(err error) int {
	var coded cliExitError
	if errors.As(err, &coded) {
		return coded.code
	}
	return 1
}

func validClientToken(token string) bool {
	if len(token) != 36 || (!strings.HasPrefix(token, "own_") && !strings.HasPrefix(token, "adm_")) {
		return false
	}
	for _, character := range token[4:] {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", character) {
			return false
		}
	}
	return true
}

func (duration *clientDuration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return errors.New("duration must be a scalar string")
	}
	parsed, err := time.ParseDuration(node.Value)
	if err != nil {
		return err
	}
	*duration = clientDuration(parsed)
	return nil
}

func (duration clientDuration) MarshalYAML() (any, error) {
	return time.Duration(duration).String(), nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, errClientRestarted) {
			os.Exit(0)
		}
		message := localizeClientError(clientLanguage, err)
		writeClientLog("ERROR", fmt.Sprintf("client command failed with exit code %d", exitCode(err)))
		fmt.Fprintln(os.Stderr, i18n.TranslateFormat(clientLanguage, "cli.error_prefix", map[string]string{"message": message}))
		os.Exit(exitCode(err))
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	clientArgs := append([]string(nil), args...)
	previousOutputFormat, previousColorMode, previousPagerMode, previousDebug := clientOutputFormat, clientColorMode, clientPagerMode, clientDebug
	previousEmojiMode, previousForceColor := clientEmojiMode, clientForceColor
	previousCacheEnabled, previousCacheTTL, previousCacheMaxSize := clientCacheEnabled, clientCacheTTL, clientCacheMaxSize
	previousLoggingFile := clientLoggingFile
	previousQuiet, previousVerbose := clientQuiet, clientVerbose
	defer func() {
		clientOutputFormat, clientColorMode, clientPagerMode, clientDebug = previousOutputFormat, previousColorMode, previousPagerMode, previousDebug
		clientEmojiMode = previousEmojiMode
		clientForceColor = previousForceColor
		output.SetPreferences(nil, nil)
		clientCacheEnabled, clientCacheTTL, clientCacheMaxSize = previousCacheEnabled, previousCacheTTL, previousCacheMaxSize
		clientLoggingFile = previousLoggingFile
		clientQuiet, clientVerbose = previousQuiet, previousVerbose
	}()
	name := filepath.Base(os.Args[0])
	clientLanguage = languageFromEnvironment()
	parsedFlags, err := parseClientArgs(args, name)
	if err != nil {
		return withExitCode(2, err)
	}
	if parsedFlags.updateCompleted != "" {
		writeClientAudit("cli.update_completed", parsedFlags.updateCompleted)
	}
	if parsedFlags.lang != "" {
		clientLanguage = parsedFlags.lang
	}
	if !i18n.IsSupported(clientLanguage) {
		clientLanguage = "en"
	}
	if parsedFlags.shell != "" {
		shellArgs := append([]string{"--shell", parsedFlags.shell}, parsedFlags.args...)
		if parsedFlags.shell == "help" && len(parsedFlags.args) == 1 && parsedFlags.args[0] == "help" {
			shellArgs = []string{"--shell", "--help"}
		}
		_, err := runShellCommand(shellArgs, stdout, name)
		return err
	}
	if parsedFlags.help {
		helpCommand := parsedFlags.command
		if helpCommand != "" {
			return printCommandHelp(stdout, name, helpCommand)
		}
		return printHelp(stdout, name)
	}
	if parsedFlags.version {
		return writeClientVersion(stdout, name, parsedFlags)
	}
	if err := ensureClientDirectories(); err != nil {
		return fmt.Errorf("initialize CLI directories: %w", err)
	}
	if err := ensureClientLog(); err != nil {
		return fmt.Errorf("initialize CLI log: %w", err)
	}
	if len(args) == 0 {
		settingsPath, err := resolveClientConfigPath(parsedFlags.config)
		if err != nil {
			return withExitCode(78, err)
		}
		settings, err := loadConfigAt(settingsPath)
		if err != nil {
			return withExitCode(78, fmt.Errorf("load CLI configuration: %w", err))
		}
		languageDefault, ok, defaultErr := clientDefaultString(settings.Defaults, "lang")
		if defaultErr != nil {
			return withExitCode(78, fmt.Errorf("invalid CLI language default: %w", defaultErr))
		}
		if !ok {
			languageDefault = "auto"
		}
		settings.Lang = resolveClientLanguage(parsedFlags.lang, languageDefault)
		clientLanguage = settings.Lang
		if _, err := resolveClientInteractiveDefaults(defaultsFromSettings(settings)); err != nil {
			return withExitCode(78, fmt.Errorf("invalid CLI command default: %w", err))
		}
		if parsedFlags.debugSet {
			settings.Debug = parsedFlags.debug
		} else if value := os.Getenv("WORDLIST_DEBUG"); value != "" {
			parsed, parseErr := config.ParseBool(value, settings.Debug)
			if parseErr != nil {
				return withExitCode(78, fmt.Errorf("WORDLIST_DEBUG: %w", parseErr))
			}
			settings.Debug = parsed
		}
		if parsedFlags.output != "" {
			settings.Output.Format = parsedFlags.output
		} else if value := os.Getenv("WORDLIST_OUTPUT_FORMAT"); value != "" {
			settings.Output.Format = value
		}
		if parsedFlags.color != "" {
			settings.Output.Color = parsedFlags.color
		} else if value := os.Getenv("WORDLIST_OUTPUT_COLOR"); value != "" {
			settings.Output.Color = value
		}
		if err := applyClientEmojiEnvironment(settings); err != nil {
			return withExitCode(78, err)
		}
		if settings.Output.Format != "table" && settings.Output.Format != "json" && settings.Output.Format != "plain" {
			return withExitCode(78, errors.New("output.format must be table, json, or plain"))
		}
		if settings.Output.Color, err = config.NormalizeColorMode(settings.Output.Color); err != nil {
			return withExitCode(78, errors.New("output.color must be auto or a boolean value"))
		}
		if settings.Output.Pager != "auto" && settings.Output.Pager != "always" && settings.Output.Pager != "never" {
			return withExitCode(78, errors.New("output.pager must be auto, always, or never"))
		}
		if err := applyClientServerTimeout(settings); err != nil {
			return withExitCode(78, err)
		}
		configureRequests(settings)
		if parsedFlags.tokenSet && !validClientToken(parsedFlags.token) {
			return withExitCode(77, errors.New("API token has an invalid format"))
		}
		serverURL, err := resolveClientServer(parsedFlags.server, parsedFlags.serverSet, parsedFlags.serverEnv, settings.Server.Primary)
		if err != nil {
			return err
		}
		if parsedFlags.serverSet && (settings.Server.Primary == "" || validateServerURL(settings.Server.Primary) != nil) {
			settings.Server.Primary = serverURL
			if err := saveConfigAt(settingsPath, settings); err != nil {
				return withExitCode(78, fmt.Errorf("save server setting: %w", err))
			}
		}
		token := settings.Auth.Token
		if parsedFlags.tokenSet {
			token = parsedFlags.token
			if !validClientToken(token) {
				return withExitCode(77, errors.New("API token has an invalid format"))
			}
		} else if parsedFlags.tokenEnv != "" || parsedFlags.genericTokenEnv != "" {
			token = parsedFlags.tokenEnv
			if token == "" {
				token = parsedFlags.genericTokenEnv
			}
			if !validClientToken(token) {
				return withExitCode(77, errors.New("WORDLIST_TOKEN has an invalid format"))
			}
		} else {
			tokenFile := parsedFlags.tokenFile
			if tokenFile == "" {
				tokenFile = settings.Auth.TokenFile
			}
			if token == "" && tokenFile != "" {
				var readErr error
				token, readErr = readClientToken(tokenFile)
				if readErr != nil {
					return withExitCode(78, fmt.Errorf("read token file: %w", readErr))
				}
				if !validClientToken(token) {
					return withExitCode(77, errors.New("token file does not contain a valid API token"))
				}
			}
		}
		if token != "" && !validClientToken(token) {
			return withExitCode(77, errors.New("API token has an invalid format"))
		}
		if serverURL == "" {
			clientForceColor = nil
			if parsedFlags.color != "" {
				value := parsedFlags.color == "yes"
				clientForceColor = &value
			}
			setClientOutputPreferences(settings.Output.Color, settings.Output.Emoji)
			if settings.Auth.Token == "" {
				settings.Auth.Token = token
			}
			displayEnv := display.DetectDisplayEnv()
			requestedDisplay := strings.ToLower(strings.TrimSpace(settings.Display.Mode))
			if displayEnv.IsDumbTerminal() && (requestedDisplay == "gui" || requestedDisplay == "tui") {
				return withExitCode(2, errors.New("TERM=dumb disables interactive display modes; provide a command or use --help"))
			}
			if requestedDisplay == "gui" && (!clientGUISupported || !displayEnv.HasDisplay) {
				return withExitCode(69, errors.New("gui_unavailable: this binary was built without the gui tag or the platform has no GUI backend"))
			}
			if requestedDisplay == "gui" && displayEnv.IsRemoteSession() {
				return withExitCode(69, errors.New("gui_unavailable: remote sessions must use TUI mode"))
			}
			if requestedDisplay != "tui" && requestedDisplay != "gui" && clientGUISupported && displayEnv.IsAutoDetectDisplayModeGUI() {
				return launchClientGUI("", "", clientThemeMode(settings), settings.Lang, settingsPath, settings)
			}
			if err := runSetupWizard(settingsPath, settings, stdout, stderr); err != nil {
				return err
			}
			serverURL, token = settings.Server.Primary, settings.Auth.Token
		}
		clientOutputFormat, clientColorMode, clientPagerMode, clientDebug = settings.Output.Format, settings.Output.Color, settings.Output.Pager, settings.Debug
		clientEmojiMode = settings.Output.Emoji
		clientForceColor = nil
		if parsedFlags.color != "" {
			value := parsedFlags.color == "yes"
			clientForceColor = &value
		}
		setClientOutputPreferences(settings.Output.Color, settings.Output.Emoji)
		clientQuiet, clientVerbose = settings.Output.Quiet, settings.Output.Verbose
		if parsedFlags.update != "" {
			if err := runClientUpdate(serverURL, token, parsedFlags.update, settings, clientArgs, stdout, stderr); err != nil {
				return err
			}
			return nil
		}
		if err := runClientUpdate(serverURL, token, "", settings, clientArgs, stdout, stderr); err != nil {
			return err
		}
		return runConfiguredDisplayMode(settings, stdout, serverURL, token, name, false)
	}
	hadArguments := len(args) > 0
	serverFlag := parsedFlags.server
	serverFlagSet := parsedFlags.serverSet
	tokenFlag := parsedFlags.token
	tokenFlagSet := parsedFlags.tokenSet
	tokenFileFlag := parsedFlags.tokenFile
	configFlag := parsedFlags.config
	langFlag := parsedFlags.lang
	colorFlag := parsedFlags.color
	outputFlag := parsedFlags.output
	debugFlag := parsedFlags.debug
	debugSet := parsedFlags.debugSet
	updateMode := parsedFlags.update
	args = parsedFlags.args
	command := parsedFlags.command
	if command == "" && len(args) > 0 {
		command, args = args[0], args[1:]
	}
	settingsPath, err := resolveClientConfigPath(configFlag)
	if err != nil {
		return withExitCode(78, err)
	}
	settings, err := loadConfigAt(settingsPath)
	if err != nil {
		return withExitCode(78, fmt.Errorf("load CLI configuration: %w", err))
	}
	if err := applyClientFlagDefaults(&parsedFlags, command, clientFlagDefaults(settings.Defaults)); err != nil {
		return withExitCode(78, fmt.Errorf("invalid CLI flag default: %w", err))
	}
	searchOptions := parsedFlags.searchOptions
	if debugSet {
		settings.Debug = debugFlag
	} else if environmentDebug := os.Getenv("WORDLIST_DEBUG"); environmentDebug != "" {
		if parsed, parseErr := config.ParseBool(environmentDebug, settings.Debug); parseErr == nil {
			settings.Debug = parsed
		}
	}
	if outputFlag != "" {
		settings.Output.Format = outputFlag
	} else if environmentOutput := os.Getenv("WORDLIST_OUTPUT_FORMAT"); environmentOutput != "" {
		settings.Output.Format = environmentOutput
	}
	if colorFlag != "" {
		settings.Output.Color = colorFlag
	} else if environmentColor := os.Getenv("WORDLIST_OUTPUT_COLOR"); environmentColor != "" {
		settings.Output.Color = environmentColor
	}
	if err := applyClientEmojiEnvironment(settings); err != nil {
		return withExitCode(78, err)
	}
	if settings.Output.Format != "table" && settings.Output.Format != "json" && settings.Output.Format != "plain" {
		if outputFlag != "" {
			return withExitCode(2, errors.New("--output must be table, json, or plain"))
		}
		return withExitCode(78, errors.New("output.format must be table, json, or plain"))
	}
	if settings.Output.Color, err = config.NormalizeColorMode(settings.Output.Color); err != nil {
		if colorFlag != "" {
			return withExitCode(2, errors.New("--color must be auto or a boolean value"))
		}
		return withExitCode(78, errors.New("output.color must be auto or a boolean value"))
	}
	if settings.Output.Pager != "auto" && settings.Output.Pager != "always" && settings.Output.Pager != "never" {
		return withExitCode(78, errors.New("output.pager must be auto, always, or never"))
	}
	clientOutputFormat = settings.Output.Format
	clientColorMode = settings.Output.Color
	clientEmojiMode = settings.Output.Emoji
	clientForceColor = nil
	if colorFlag != "" && settings.Output.Color != "auto" {
		value := settings.Output.Color == "on"
		clientForceColor = &value
	}
	setClientOutputPreferences(settings.Output.Color, settings.Output.Emoji)
	clientPagerMode = settings.Output.Pager
	clientDebug = settings.Debug
	if err := applyClientServerTimeout(settings); err != nil {
		return withExitCode(78, err)
	}
	clientQuiet, clientVerbose = settings.Output.Quiet, settings.Output.Verbose
	languageDefault, ok, defaultErr := clientDefaultString(settings.Defaults, "lang")
	if defaultErr != nil {
		return withExitCode(78, fmt.Errorf("invalid CLI language default: %w", defaultErr))
	}
	if !ok {
		languageDefault = "auto"
	}
	settings.Lang = resolveClientLanguage(langFlag, languageDefault)
	clientLanguage = settings.Lang
	configureRequests(settings)
	if tokenFlagSet && !validClientToken(tokenFlag) {
		return withExitCode(77, errors.New("API token has an invalid format"))
	}
	serverURL, err := resolveClientServer(serverFlag, serverFlagSet, parsedFlags.serverEnv, settings.Server.Primary)
	if err != nil {
		if command == "passphrase" || command == "" && !isInteractiveTerminal() {
			serverURL = ""
		} else {
			return err
		}
	}
	if serverFlagSet && (settings.Server.Primary == "" || validateServerURL(settings.Server.Primary) != nil) {
		settings.Server.Primary = serverURL
		if err := saveConfigAt(settingsPath, settings); err != nil {
			return withExitCode(78, fmt.Errorf("save server setting: %w", err))
		}
	}
	token := tokenFlag
	if tokenFlagSet && !validClientToken(token) {
		return withExitCode(77, errors.New("API token has an invalid format"))
	}
	if !tokenFlagSet {
		token = parsedFlags.tokenEnv
		if token == "" {
			token = parsedFlags.genericTokenEnv
		}
		if token == "" {
			token = settings.Auth.Token
		}
		configuredTokenFile := tokenFileFlag
		if configuredTokenFile == "" {
			configuredTokenFile = settings.Auth.TokenFile
		}
		if token == "" && configuredTokenFile != "" {
			var readErr error
			token, readErr = readClientToken(configuredTokenFile)
			if readErr != nil {
				return withExitCode(78, fmt.Errorf("read token file: %w", readErr))
			}
			if !validClientToken(token) {
				return withExitCode(77, errors.New("token file does not contain a valid API token"))
			}
		}
	}
	if token != "" && !validClientToken(token) {
		return withExitCode(77, errors.New("API token has an invalid format"))
	}
	if serverURL != "" {
		if err := validateServerURL(serverURL); err != nil {
			return withExitCode(78, err)
		}
	}
	if tokenFlagSet && settings.Auth.Token != tokenFlag && mayPersistSuppliedToken(serverURL, settings.Auth.Token, tokenFlag) {
		settings.Auth.Token = tokenFlag
		if err := saveConfigAt(settingsPath, settings); err != nil {
			return withExitCode(78, fmt.Errorf("save token setting: %w", err))
		}
	}
	if command == "" && serverURL == "" {
		if err := runSetupWizard(settingsPath, settings, stdout, stderr); err != nil {
			return err
		}
		serverURL, token = settings.Server.Primary, settings.Auth.Token
	}
	if updateMode != "" || serverURL != "" {
		if err := runClientUpdate(serverURL, token, updateMode, settings, clientArgs, stdout, stderr); err != nil {
			return err
		}
	}
	if updateMode != "" {
		return nil
	}
	if command == "" {
		return runConfiguredDisplayMode(settings, stdout, serverURL, token, name, hadArguments)
	}

	switch command {
	case "passphrase":
		return runPassphrase(append(args, parsedFlags.passphraseArgs...), stdout, serverURL, token)
	case "random":
		if serverURL == "" {
			return withExitCode(78, errors.New("random requires --server or server.primary in cli.yml"))
		}
		return runRemoteCount(append(args, parsedFlags.countArgs...), stdout, serverURL, token, "random")
	case "list", "words":
		if serverURL == "" {
			return withExitCode(78, errors.New("words requires --server or server.primary in cli.yml"))
		}
		return requestText(stdout, serverURL, token, "/api/v1/words.txt")
	case "count":
		if serverURL == "" {
			return withExitCode(78, errors.New("count requires --server or server.primary in cli.yml"))
		}
		if len(args) != 0 {
			return withExitCode(2, errors.New("usage: wordList-cli count"))
		}
		return requestText(stdout, serverURL, token, "/api/v1/count.txt")
	case "stats":
		if serverURL == "" {
			return withExitCode(78, errors.New("stats requires --server or server.primary in cli.yml"))
		}
		if len(args) != 0 {
			return withExitCode(2, errors.New("usage: wordList-cli stats"))
		}
		return requestText(stdout, serverURL, token, "/api/v1/stats")
	case "letter":
		if serverURL == "" {
			return withExitCode(78, errors.New("letter requires --server or server.primary in cli.yml"))
		}
		if len(args) != 1 || len(args[0]) != 1 {
			return withExitCode(2, errors.New("usage: wordList-cli letter LETTER"))
		}
		return requestText(stdout, serverURL, token, "/api/v1/letters/"+url.PathEscape(args[0])+".txt")
	case "length":
		if serverURL == "" {
			return withExitCode(78, errors.New("length requires --server or server.primary in cli.yml"))
		}
		if len(args) != 1 {
			return withExitCode(2, errors.New("usage: wordList-cli length N"))
		}
		return requestText(stdout, serverURL, token, "/api/v1/lengths/"+url.PathEscape(args[0])+".txt")
	case "search":
		if serverURL == "" {
			return withExitCode(78, errors.New("search requires --server or server.primary in cli.yml"))
		}
		return runSearch(append(args, searchOptions...), stdout, serverURL, token)
	case "dice":
		if serverURL == "" {
			return withExitCode(78, errors.New("dice requires --server or server.primary in cli.yml"))
		}
		if len(args) != 1 {
			return withExitCode(2, errors.New("usage: wordList-cli dice CODE"))
		}
		return requestText(stdout, serverURL, token, "/api/v1/dice/"+url.PathEscape(args[0])+".txt")
	default:
		if strings.HasPrefix(command, "-") {
			return withExitCode(2, fmt.Errorf("unknown option %q; use --help", command))
		}
		if serverURL == "" {
			return withExitCode(78, errors.New("search requires --server or server.primary in cli.yml"))
		}
		searchArgs := append([]string{command}, args...)
		searchArgs = append(searchArgs, searchOptions...)
		return runSearch(searchArgs, stdout, serverURL, token)
	}
}

func writeClientVersion(stdout io.Writer, name string, flags parsedClientArgs) error {
	output := version.Output(name, Version, CommitID, BuildEpoch, resolveClientLanguage(flags.lang, ""))
	serverURL := flags.server
	if serverURL == "" {
		serverURL = flags.serverEnv
	}
	if serverURL == "" {
		path, err := resolveClientConfigPath(flags.config)
		if err == nil {
			if _, statErr := os.Stat(path); statErr == nil {
				if settings, loadErr := loadConfigAt(path); loadErr == nil {
					serverURL = settings.Server.Primary
				}
			}
		}
	}
	if serverURL != "" {
		if err := validateServerURL(serverURL); err == nil {
			clientLanguage = languageFromEnvironment()
			document, discoverErr := fetchClientDiscovery(serverURL, "")
			if discoverErr == nil && validVersion(document.Data.Version) {
				compatibility := i18n.Translate(clientLanguage, "cli.version_compatible")
				if !validVersion(Version) || strings.Split(strings.TrimPrefix(Version, "v"), ".")[0] != strings.Split(strings.TrimPrefix(document.Data.Version, "v"), ".")[0] {
					compatibility = i18n.Translate(clientLanguage, "cli.version_major_mismatch")
				}
				output += i18n.TranslateFormat(clientLanguage, "cli.version_server", map[string]string{"server": strings.TrimRight(serverURL, "/"), "version": document.Data.Version, "compatibility": compatibility})
			}
		}
	}
	_, err := io.WriteString(stdout, output)
	return err
}

// runSearch accepts both an explicit `search` command and the product's
// smart-argument form where bare arguments are the search term. Query options
// are added through url.Values so user input cannot alter the request path.
func runSearch(args []string, stdout io.Writer, serverURL, token string) error {
	limit := ""
	mode := ""
	command := &cobra.Command{Use: "search", Args: cobra.ArbitraryArgs, SilenceErrors: true, SilenceUsage: true}
	command.Flags().StringVar(&limit, "limit", "", "Maximum number of search results")
	command.Flags().StringVar(&mode, "mode", "", "Search mode: prefix or contains")
	if err := command.ParseFlags(args); err != nil {
		return withExitCode(2, err)
	}
	queryParts := command.Flags().Args()
	query := strings.TrimSpace(strings.Join(queryParts, " "))
	if query == "" {
		return withExitCode(2, errors.New("usage: wordList-cli [search] QUERY [--limit N] [--mode prefix|contains]"))
	}
	if limit != "" {
		parsed, err := strconv.Atoi(limit)
		if err != nil || parsed < 1 || parsed > 1000 {
			return withExitCode(65, errors.New("limit must be between 1 and 1000"))
		}
	}
	if mode != "" && mode != "prefix" && mode != "contains" {
		return withExitCode(65, errors.New("mode must be prefix or contains"))
	}
	endpoint := "/api/v1/search/" + url.PathEscape(query) + ".txt"
	values := url.Values{}
	if limit != "" {
		values.Set("limit", limit)
	}
	if mode != "" {
		values.Set("mode", mode)
	}
	if encoded := values.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	return requestText(stdout, serverURL, token, endpoint)
}

func runShellCommand(args []string, output io.Writer, binaryName string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	if args[0] != "--shell" && !strings.HasPrefix(args[0], "--shell=") {
		return false, nil
	}
	commandArgs := args[1:]
	if strings.HasPrefix(args[0], "--shell=") {
		commandArgs = append([]string{strings.TrimPrefix(args[0], "--shell=")}, commandArgs...)
	}
	if len(commandArgs) == 0 {
		return true, withExitCode(2, errors.New("usage: --shell {completions|init|--help} [SHELL]"))
	}
	if commandArgs[0] == "--help" || commandArgs[0] == "-h" || commandArgs[0] == "help" {
		if len(commandArgs) != 1 {
			return true, withExitCode(2, errors.New("shell help does not accept additional arguments"))
		}
		help := fmt.Sprintf("%s %s\n  --shell completions [SHELL]  %s\n  --shell init [SHELL]         %s\n  %s\n", i18n.TranslateFormat(clientLanguage, "cli.help_title", map[string]string{"binary": binaryName, "version": Version}), i18n.Translate(clientLanguage, "cli.help_shell"), i18n.Translate(clientLanguage, "cli.help_shell_completions"), i18n.Translate(clientLanguage, "cli.help_shell_init"), i18n.Translate(clientLanguage, "cli.help_shell_footer"))
		if _, err := io.WriteString(output, help); err != nil {
			return true, fmt.Errorf("write shell help: %w", err)
		}
		return true, nil
	}
	if len(commandArgs) > 2 {
		return true, withExitCode(2, errors.New("usage: --shell {completions|init} [SHELL]"))
	}
	shellName := shell.Detect(os.Getenv("SHELL"))
	if len(commandArgs) == 2 {
		shellName = shell.Detect(commandArgs[1])
	}
	var result string
	var err error
	switch commandArgs[0] {
	case "completions":
		result, err = shell.Completions(shellName, binaryName)
	case "init":
		if shellName == "sh" || shellName == "dash" || shellName == "ksh" {
			result = "# " + i18n.TranslateFormat(clientLanguage, "cli.shell_init_noop", map[string]string{"binary": binaryName, "shell": shellName}) + "\n"
		} else {
			result, err = shell.Init(shellName, binaryName)
		}
	default:
		return true, withExitCode(2, fmt.Errorf("unknown shell command %q; use --shell --help", commandArgs[0]))
	}
	if err != nil {
		if commandArgs[0] == "completions" && (shellName == "sh" || shellName == "dash" || shellName == "ksh") {
			return true, withExitCode(2, err)
		}
		return true, err
	}
	if _, err := io.WriteString(output, result); err != nil {
		return true, fmt.Errorf("write shell integration: %w", err)
	}
	return true, nil
}

func runPassphrase(args []string, stdout io.Writer, serverURL, token string) error {
	count := 6
	separator := "-"
	capitalizeValue := "true"
	command := &cobra.Command{Use: "passphrase", Args: cobra.NoArgs, SilenceErrors: true, SilenceUsage: true}
	command.Flags().IntVar(&count, "words", count, "number of words (1-20)")
	command.Flags().StringVar(&separator, "separator", separator, "word separator (up to 8 characters)")
	command.Flags().StringVar(&capitalizeValue, "capitalize", capitalizeValue, "capitalize each word")
	command.Flags().Lookup("capitalize").NoOptDefVal = "true"
	if err := command.ParseFlags(args); err != nil {
		return withExitCode(2, err)
	}
	capitalize, err := config.ParseBool(capitalizeValue, true)
	if err != nil {
		return withExitCode(2, fmt.Errorf("invalid --capitalize value: %w", err))
	}
	if command.Flags().NArg() != 0 || count < 1 || count > 20 || utf8.RuneCountInString(separator) > 8 {
		return withExitCode(2, errors.New("words must be 1-20 and separator at most 8 characters"))
	}
	if serverURL != "" {
		endpoint := "/api/v1/passphrase/" + strconv.Itoa(count) + ".txt?separator=" + url.QueryEscape(separator) + "&capitalize=" + strconv.FormatBool(capitalize)
		return requestText(stdout, serverURL, token, endpoint)
	}
	if err := words.Load(); err != nil {
		return errors.New("word list unavailable")
	}
	passphrase, err := words.PassphraseSecure(count, separator, capitalize)
	if err != nil {
		return errors.New("secure random generation unavailable")
	}
	_, err = fmt.Fprintln(stdout, passphrase)
	return err
}

func runRemoteCount(args []string, stdout io.Writer, serverURL, token, endpoint string) error {
	count := 6
	command := &cobra.Command{Use: endpoint, Args: cobra.NoArgs, SilenceErrors: true, SilenceUsage: true}
	command.Flags().IntVar(&count, "count", count, "number of results")
	if err := command.ParseFlags(args); err != nil {
		return withExitCode(2, err)
	}
	if command.Flags().NArg() != 0 || count < 1 || count > 100 {
		return withExitCode(2, errors.New("count must be between 1 and 100"))
	}
	return requestText(stdout, serverURL, token, "/api/v1/"+endpoint+"/"+strconv.Itoa(count)+".txt")
}

func requestText(stdout io.Writer, baseURL, token, path string) error {
	path = configuredAPIPath(path)
	jsonOutput := clientOutputFormat != "plain"
	if jsonOutput {
		path = jsonAPIPath(path)
	}
	cacheKey := ""
	if token == "" && clientCacheEnabled && cacheableClientPath(path) {
		cacheKey = clientResponseCacheKey(baseURL, path, clientLanguage)
		if body, ok := readClientCache(cacheKey, clientCacheTTL); ok {
			return writeClientResponse(stdout, body)
		}
	}
	client := &http.Client{Timeout: requestTimeout}
	started := time.Now()
	if clientVerbose && !clientQuiet {
		_, _ = fmt.Fprintln(os.Stderr, i18n.TranslateFormat(clientLanguage, "cli.status_requesting", map[string]string{"path": path}))
	}
	var lastErr error
	for attempt := 0; attempt <= requestRetries; attempt++ {
		request, err := http.NewRequest(http.MethodGet, strings.TrimRight(baseURL, "/")+path, nil)
		if err != nil {
			return withExitCode(69, fmt.Errorf("build request: %w", err))
		}
		if jsonOutput {
			request.Header.Set("Accept", "application/json")
		} else {
			request.Header.Set("Accept", "text/plain")
		}
		request.Header.Set("User-Agent", "wordList-cli/"+Version)
		request.Header.Set("Accept-Language", clientLanguage)
		writeClientLog("INFO", "request started")
		if clientDebug {
			logClientDebug("GET %s attempt %d", request.URL.Redacted(), attempt+1)
		}
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response, err := client.Do(request)
		if err != nil {
			lastErr = withExitCode(69, fmt.Errorf("cannot connect to server at %s: %w", baseURL, err))
		} else {
			if !jsonOutput && clientVerbose && !clientQuiet {
				_, _ = fmt.Fprintln(os.Stderr, i18n.TranslateFormat(clientLanguage, "cli.status_server", map[string]string{"server": request.URL.Redacted(), "request_id": response.Header.Get("X-Request-ID"), "elapsed": time.Since(started).Round(time.Millisecond).String()}))
			}
			if clientDebug {
				logClientDebug("GET %s returned %s", request.URL.Redacted(), response.Status)
			}
			body, readErr := io.ReadAll(response.Body)
			closeErr := response.Body.Close()
			if readErr != nil {
				lastErr = withExitCode(69, fmt.Errorf("read server response: %w", readErr))
			} else if shouldRetryStatus(response.StatusCode) && attempt < requestRetries {
				writeClientLog("WARN", fmt.Sprintf("server returned %s; retrying request", response.Status))
				lastErr = fmt.Errorf("server returned %s", response.Status)
			} else if response.StatusCode < 200 || response.StatusCode >= 300 {
				var apiError struct {
					Message string `json:"message"`
				}
				_ = json.Unmarshal(body, &apiError)
				if apiError.Message == "" {
					apiError.Message = response.Status
				}
				code := 1
				switch response.StatusCode {
				case http.StatusUnauthorized, http.StatusForbidden:
					code = 77
				case http.StatusNotFound:
					code = 66
				case http.StatusBadRequest, http.StatusUnprocessableEntity:
					code = 65
				}
				return withExitCode(code, clientAPIError{message: apiError.Message})
			} else if closeErr != nil {
				return fmt.Errorf("close server response: %w", closeErr)
			} else {
				if cacheKey != "" {
					writeClientCache(cacheKey, body, clientCacheMaxSize)
				}
				return writeClientResponse(stdout, body)
			}
		}
		if attempt < requestRetries {
			time.Sleep(requestRetryDelay)
		}
	}
	return lastErr
}

func formatClientTable(body []byte) ([]byte, error) {
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || len(envelope.Data) == 0 {
		return nil, errors.New("server did not return a JSON data envelope")
	}
	var data any
	if err := json.Unmarshal(envelope.Data, &data); err != nil {
		return nil, errors.New("server returned invalid JSON data")
	}
	var output bytes.Buffer
	switch value := data.(type) {
	case []any:
		if len(value) == 0 {
			return []byte(i18n.Translate(clientLanguage, "cli.err_no_results") + "\n"), nil
		}
		if _, ok := value[0].(map[string]any); ok {
			rows := make([]map[string]any, 0, len(value))
			for _, item := range value {
				row, ok := item.(map[string]any)
				if !ok {
					return nil, errors.New("server returned inconsistent table rows")
				}
				rows = append(rows, row)
			}
			keys := make([]string, 0, len(rows[0]))
			for key := range rows[0] {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			writer := tabwriter.NewWriter(&output, 0, 4, 2, ' ', 0)
			for index, key := range keys {
				if index > 0 {
					_, _ = io.WriteString(writer, "\t")
				}
				_, _ = io.WriteString(writer, clientHeader(strings.ToUpper(key)))
			}
			_, _ = io.WriteString(writer, "\n")
			for _, row := range rows {
				for index, key := range keys {
					if index > 0 {
						_, _ = io.WriteString(writer, "\t")
					}
					_, _ = fmt.Fprint(writer, tableValue(row[key]))
				}
				_, _ = io.WriteString(writer, "\n")
			}
			if err := writer.Flush(); err != nil {
				return nil, err
			}
			return output.Bytes(), nil
		}
		for _, item := range value {
			_, _ = fmt.Fprintln(&output, tableValue(item))
		}
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		writer := tabwriter.NewWriter(&output, 0, 4, 2, ' ', 0)
		_, _ = io.WriteString(writer, clientHeader("FIELD")+"\t"+clientHeader("VALUE")+"\n")
		for _, key := range keys {
			_, _ = fmt.Fprintf(writer, "%s\t%s\n", key, tableValue(value[key]))
		}
		if err := writer.Flush(); err != nil {
			return nil, err
		}
	default:
		_, _ = fmt.Fprintln(&output, tableValue(value))
	}
	return output.Bytes(), nil
}

func clientHeader(value string) string {
	if !clientColorEnabled() {
		return value
	}
	return "\x1b[1;36m" + value + "\x1b[0m"
}

func clientColorEnabled() bool {
	return output.ColorEnabled(clientForceColor)
}

func clientEmojiEnabled() bool { return output.EmojiEnabled() }

func setClientOutputPreferences(colorMode string, emoji *bool) {
	var color *bool
	switch colorMode {
	case "on":
		value := true
		color = &value
	case "off":
		value := false
		color = &value
	default:
		if value, err := config.ParseBool(colorMode, false); err == nil && strings.TrimSpace(colorMode) != "" {
			color = &value
		}
	}
	output.SetPreferences(color, emoji)
}

func clientColorEnabledFor(mode string, environment display.DisplayEnv) bool {
	if !environment.IsTerminal {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(mode), "auto") || strings.TrimSpace(mode) == "" {
		return display.CanUseANSI(environment)
	}
	value, err := config.ParseBool(mode, false)
	if err != nil {
		return false
	}
	return value
}

func logClientDebug(format string, values ...any) {
	if !clientLogAllows("debug") {
		return
	}
	writeClientLog("DEBUG", fmt.Sprintf(format, values...))
}

func tableValue(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return strings.ReplaceAll(strings.ReplaceAll(text, "\n", "\\n"), "\t", " ")
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func jsonAPIPath(path string) string {
	pathPart, query, hasQuery := strings.Cut(path, "?")
	pathPart = strings.TrimSuffix(pathPart, ".txt")
	if hasQuery {
		return pathPart + "?" + query
	}
	return pathPart
}

func languageFromEnvironment() string {
	value := strings.TrimSpace(os.Getenv("LC_ALL"))
	if value == "" {
		value = strings.TrimSpace(os.Getenv("LANG"))
	}
	if value == "" {
		return ""
	}
	value = strings.SplitN(value, ".", 2)[0]
	value = strings.SplitN(value, "@", 2)[0]
	value = strings.SplitN(value, "_", 2)[0]
	if i18n.IsSupported(value) {
		return strings.ToLower(value)
	}
	return "en"
}

func resolveClientLanguage(flagLanguage, configuredLanguage string) string {
	for _, candidate := range []string{flagLanguage, configuredLanguage, languageFromEnvironment()} {
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		if candidate == "" || candidate == "auto" {
			continue
		}
		if i18n.IsSupported(candidate) {
			return candidate
		}
		return "en"
	}
	return "en"
}

func configureRequests(settings *clientConfig) {
	if settings == nil {
		return
	}
	clientLoggingFile = settings.Logging.File
	clientLogLevel = settings.Logging.Level
	if settings.Debug {
		clientLogLevel = "debug"
	}
	clientLogRotate = settings.Logging.Rotate
	clientLogKeep = settings.Logging.Keep
	configuredVersion := strings.Trim(strings.TrimSpace(settings.Server.APIVersion), "/")
	if configuredVersion == "" || strings.ContainsAny(configuredVersion, ".%?#\\/ ") {
		apiVersion = "v1"
	} else {
		apiVersion = configuredVersion
	}
	requestTimeout = time.Duration(settings.Server.Timeout)
	if requestTimeout <= 0 {
		requestTimeout = 30 * time.Second
	}
	updateHTTPClient.Timeout = requestTimeout
	requestRetries = settings.Server.Retry
	if requestRetries < 0 {
		requestRetries = 3
	}
	requestRetryDelay = time.Duration(settings.Server.RetryDelay)
	if requestRetryDelay <= 0 {
		requestRetryDelay = time.Second
	}
	configureClientCache(settings.Cache.Enabled, time.Duration(settings.Cache.TTL), settings.Cache.MaxSize)
}

func applyClientServerTimeout(settings *clientConfig) error {
	value := os.Getenv("WORDLIST_SERVER_TIMEOUT")
	if value == "" {
		return nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return fmt.Errorf("WORDLIST_SERVER_TIMEOUT must be a positive duration")
	}
	settings.Server.Timeout = clientDuration(duration)
	return nil
}

func applyClientEmojiEnvironment(settings *clientConfig) error {
	value, ok := os.LookupEnv("WORDLIST_OUTPUT_EMOJI")
	if !ok {
		return nil
	}
	current := settings.Output.Emoji != nil && *settings.Output.Emoji
	parsed, err := config.ParseBool(value, current)
	if err != nil {
		return fmt.Errorf("WORDLIST_OUTPUT_EMOJI: %w", err)
	}
	settings.Output.Emoji = &parsed
	return nil
}

func configureClientCache(enabled bool, ttl time.Duration, maxSize string) {
	clientCacheEnabled = enabled
	if ttl > 0 {
		clientCacheTTL = ttl
	}
	clientCacheMaxSize = parseClientSize(maxSize)
}

func writeClientResponse(output io.Writer, body []byte) error {
	switch clientOutputFormat {
	case "json":
		var formatted bytes.Buffer
		if err := json.Indent(&formatted, body, "", "  "); err != nil {
			return withExitCode(69, errors.New("server did not return valid JSON"))
		}
		formatted.WriteByte('\n')
		body = formatted.Bytes()
	case "table":
		formatted, err := formatClientTable(body)
		if err != nil {
			return withExitCode(69, err)
		}
		body = formatted
	}
	if clientPagerMode != "never" && output == os.Stdout && term.IsTerminal(int(os.Stdout.Fd())) && (clientPagerMode == "always" || bytes.Count(body, []byte("\n")) >= 24) {
		pager := os.Getenv("PAGER")
		if pager == "" {
			pager = "less"
		}
		if executable, err := exec.LookPath(pager); err == nil {
			command := exec.Command(executable)
			command.Stdin = bytes.NewReader(body)
			command.Stdout = os.Stdout
			command.Stderr = os.Stderr
			if err := command.Run(); err == nil {
				return nil
			}
		}
	}
	_, err := output.Write(body)
	return err
}

func configuredAPIPath(path string) string {
	const defaultPrefix = "/api/v1/"
	if strings.HasPrefix(path, defaultPrefix) {
		return "/api/" + apiVersion + "/" + strings.TrimPrefix(path, defaultPrefix)
	}
	return path
}

func shouldRetryStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
}

func validateServerURL(value string) error {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("server URL must be an http or https origin without credentials, query, or fragment")
	}
	return nil
}

func resolveClientServer(flagValue string, flagSet bool, environmentValue, configuredValue string) (string, error) {
	candidates := []struct {
		name  string
		value string
		fatal bool
	}{}
	if flagSet {
		candidates = append(candidates, struct {
			name  string
			value string
			fatal bool
		}{"--server", flagValue, true})
	} else {
		if environmentValue != "" {
			candidates = append(candidates, struct {
				name  string
				value string
				fatal bool
			}{"WORDLIST_SERVER_PRIMARY", environmentValue, true})
		}
		if domain := strings.TrimSpace(os.Getenv("DOMAIN")); domain != "" {
			port := strings.TrimSpace(os.Getenv("PORT"))
			value := domain
			if !strings.Contains(domain, "://") {
				scheme := "https"
				if port == "80" {
					scheme = "http"
				}
				value = scheme + "://" + domain
				if port != "" {
					value += ":" + port
				}
			}
			candidates = append(candidates, struct {
				name  string
				value string
				fatal bool
			}{"DOMAIN", value, true})
		}
		if configuredValue != "" {
			candidates = append(candidates, struct {
				name  string
				value string
				fatal bool
			}{"server.primary", configuredValue, false})
		}
		if strings.TrimSpace(OfficialSite) != "" {
			candidates = append(candidates, struct {
				name  string
				value string
				fatal bool
			}{"OfficialSite", strings.TrimSpace(OfficialSite), false})
		}
	}
	var tried []string
	for _, candidate := range candidates {
		tried = append(tried, candidate.value)
		if err := validateServerURL(candidate.value); err != nil {
			if candidate.fatal {
				return "", withExitCode(78, fmt.Errorf("%s %q: %w", candidate.name, candidate.value, err))
			}
			continue
		}
		if _, err := testClientConnection(candidate.value, ""); err == nil {
			return candidate.value, nil
		} else if candidate.fatal {
			return "", withExitCode(69, fmt.Errorf("%s server %q failed autodiscover: %w", candidate.name, candidate.value, err))
		}
	}
	if isInteractiveTerminal() && !flagSet && environmentValue == "" {
		return "", nil
	}
	if len(tried) == 0 {
		return "", withExitCode(78, errors.New("server setup required: configure --server, WORDLIST_SERVER_PRIMARY, DOMAIN, server.primary, or a valid OfficialSite"))
	}
	return "", withExitCode(69, fmt.Errorf("server setup required: no WordList server passed autodiscover; tried: %s; configure --server, WORDLIST_SERVER_PRIMARY, DOMAIN, server.primary, or a valid OfficialSite", strings.Join(tried, ", ")))
}

func runConfiguredDisplayMode(settings *clientConfig, output io.Writer, serverURL, token, binary string, hadArguments bool) error {
	if _, err := resolveClientInteractiveDefaults(defaultsFromSettings(settings)); err != nil {
		return withExitCode(78, fmt.Errorf("invalid CLI command default: %w", err))
	}
	displayEnv := display.DetectDisplayEnv()
	displayMode := strings.ToLower(strings.TrimSpace(settings.Display.Mode))
	if displayMode == "" {
		displayMode = "auto"
	}
	if displayEnv.IsDumbTerminal() {
		return withExitCode(2, errors.New("TERM=dumb disables interactive display modes; provide a command or use --help"))
	}
	switch displayMode {
	case "gui":
		if !clientGUISupported || !displayEnv.HasDisplay {
			return withExitCode(69, errors.New("gui_unavailable: this binary was built without the gui tag or the platform has no GUI backend"))
		}
		if displayEnv.IsRemoteSession() {
			return withExitCode(69, errors.New("gui_unavailable: remote sessions must use TUI mode"))
		}
		return launchClientGUI(serverURL, token, clientThemeMode(settings), settings.Lang, settings)
	case "tui":
		if !isInteractiveTerminal() || displayEnv.IsDumbTerminal() {
			return withExitCode(2, errors.New("TUI mode requires an interactive terminal"))
		}
	case "auto":
		switch selectClientDisplayMode(displayEnv, clientGUISupported) {
		case display.DisplayModeGUI:
			return launchClientGUI(serverURL, token, clientThemeMode(settings), settings.Lang, settings)
		case display.DisplayModeTUI:
			if !isInteractiveTerminal() {
				if hadArguments {
					return withExitCode(2, errors.New("a command is required; use --help"))
				}
				return withExitCode(2, errors.New("interactive display mode requires a terminal; provide a command or use --help"))
			}
		default:
			if hadArguments {
				return withExitCode(2, errors.New("a command is required; use --help"))
			}
			return withExitCode(2, errors.New("interactive display mode requires a terminal; provide a command or use --help"))
		}
	default:
		return withExitCode(78, errors.New("display.mode must be auto, tui, or gui"))
	}
	if !settings.TUI.Enabled {
		return withExitCode(78, errors.New("TUI mode is disabled in cli.yml"))
	}
	return runTUIWithSettings(serverURL, token, clientTUIThemeMode(settings), settings.Lang, settings)
}

func selectClientDisplayMode(displayEnv display.DisplayEnv, guiSupported bool) display.DisplayMode {
	if displayEnv.IsDumbTerminal() {
		return display.DisplayModeCLI
	}
	if guiSupported && displayEnv.IsAutoDetectDisplayModeGUI() {
		return display.DisplayModeGUI
	}
	if displayEnv.IsTerminal {
		return display.DisplayModeTUI
	}
	if displayEnv.IsAutoDetectDisplayModeHeadless() {
		return display.DisplayModeHeadless
	}
	return display.DisplayModeCLI
}

func isInteractiveTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && display.DetectDisplayEnv().IsTerminal
}

func configPath() string {
	return filepath.Join(clientConfigDir(), "cli.yml")
}

func resolveClientConfigPath(value string) (string, error) {
	if value == "" {
		return configPath(), nil
	}
	if value == "~" || strings.HasPrefix(value, "~/") {
		home := userHomeDir()
		if home == "" {
			return "", errors.New("user home directory is unavailable")
		}
		if value == "~" {
			value = home
		} else {
			value = filepath.Join(home, value[2:])
		}
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(clientConfigDir(), value)
	}
	value = filepath.Clean(value)
	if filepath.Ext(value) == "" {
		if _, err := os.Lstat(value + ".yml"); err == nil {
			return value + ".yml", nil
		}
		if _, err := os.Lstat(value + ".yaml"); err == nil {
			return value + ".yaml", nil
		}
		return value + ".yml", nil
	}
	return value, nil
}

func clientConfigDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("APPDATA"), "apimgr", "wordList")
	}
	root := os.Getenv("XDG_CONFIG_HOME")
	if root == "" {
		root = filepath.Join(userHomeDir(), ".config")
	}
	return filepath.Join(root, "apimgr", "wordList")
}

func clientConfigPathIsManaged(path string) (bool, error) {
	lexicalManaged, err := clientConfigPathIsLexicallyManaged(path)
	if err != nil || !lexicalManaged {
		return false, err
	}
	configDir, err := filepath.Abs(clientConfigDir())
	if err != nil {
		return false, err
	}
	resolvedDir, err := resolveClientPathPrefix(configDir)
	if err != nil {
		return false, err
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	resolvedPath, err := resolveClientPathPrefix(absPath)
	if err != nil {
		return false, err
	}
	relative, err := filepath.Rel(resolvedDir, resolvedPath)
	if err != nil {
		return false, err
	}
	return clientPathIsWithin(relative), nil
}

func clientConfigPathIsLexicallyManaged(path string) (bool, error) {
	configDir, err := filepath.Abs(clientConfigDir())
	if err != nil {
		return false, err
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	relative, err := filepath.Rel(configDir, absPath)
	if err != nil {
		return false, err
	}
	return clientPathIsWithin(relative), nil
}

func clientPathIsWithin(relative string) bool {
	if relative == "." {
		return true
	}
	if filepath.IsAbs(relative) {
		return false
	}
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		if component == ".." {
			return false
		}
	}
	return true
}

func resolveClientPathPrefix(path string) (string, error) {
	current := filepath.Clean(path)
	var missing []string
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			for index := len(missing) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, missing[index])
			}
			return resolved, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", err
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
}

func clientDataRoot() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("LOCALAPPDATA"), "apimgr", "wordList")
	}
	root := os.Getenv("XDG_DATA_HOME")
	if root == "" {
		root = filepath.Join(userHomeDir(), ".local", "share")
	}
	return filepath.Join(root, "apimgr", "wordList")
}

func clientCacheDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(clientDataRoot(), "cache")
	}
	root := os.Getenv("XDG_CACHE_HOME")
	if root == "" {
		root = filepath.Join(userHomeDir(), ".cache")
	}
	return filepath.Join(root, "apimgr", "wordList")
}

func clientLogDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(clientDataRoot(), "log")
	}
	root := os.Getenv("XDG_STATE_HOME")
	if root == "" {
		root = filepath.Join(userHomeDir(), ".local", "log")
	}
	return filepath.Join(root, "apimgr", "wordList")
}

func userHomeDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

func ensureClientDirectories() error {
	if runtime.GOOS == "windows" {
		if os.Getenv("APPDATA") == "" || os.Getenv("LOCALAPPDATA") == "" {
			return errors.New("windows user config and data directories are unavailable")
		}
	} else if userHomeDir() == "" && (os.Getenv("XDG_CONFIG_HOME") == "" || os.Getenv("XDG_DATA_HOME") == "" || os.Getenv("XDG_CACHE_HOME") == "" || os.Getenv("XDG_STATE_HOME") == "") {
		return errors.New("user home directory is unavailable")
	}
	directories := []string{clientConfigDir(), clientDataRoot(), clientCacheDir(), clientLogDir()}
	for _, directory := range directories {
		if directory == "" {
			return errors.New("user directory is unavailable")
		}
		if err := os.MkdirAll(directory, 0700); err != nil {
			return fmt.Errorf("create %s: %w", directory, err)
		}
		if err := secureClientDirectory(directory); err != nil {
			return fmt.Errorf("secure %s: %w", directory, err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(directory, 0700); err != nil {
				return fmt.Errorf("secure %s: %w", directory, err)
			}
		}
	}
	return nil
}

func ensureClientLog() error {
	path := clientLogPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := openClientLogFile(path)
	if err != nil {
		return err
	}
	return file.Close()
}

func clientLogPath() string {
	if clientLoggingFile == "" {
		return filepath.Join(clientLogDir(), "cli.log")
	}
	if clientLoggingFile == "~" || strings.HasPrefix(clientLoggingFile, "~/") {
		home := userHomeDir()
		if clientLoggingFile == "~" {
			return home
		}
		return filepath.Join(home, clientLoggingFile[2:])
	}
	if !filepath.IsAbs(clientLoggingFile) {
		return filepath.Join(clientConfigDir(), clientLoggingFile)
	}
	return filepath.Clean(clientLoggingFile)
}

func loadConfig() (*clientConfig, error) {
	return loadConfigAt(configPath())
}

func loadConfigAt(path string) (*clientConfig, error) {
	settings := &clientConfig{}
	settings.Display.Mode = "auto"
	settings.TUI.Enabled = true
	settings.Theme.Mode = "auto"
	settings.TUI.Theme = "dark"
	settings.TUI.Mouse = true
	settings.TUI.Unicode = true
	settings.Server.APIVersion = "v1"
	settings.Server.Timeout = clientDuration(30 * time.Second)
	settings.Server.Retry = 3
	settings.Server.RetryDelay = clientDuration(time.Second)
	settings.Output.Format = "table"
	settings.Output.Color = "auto"
	settings.Output.Pager = "auto"
	settings.Defaults = map[string]any{"lang": "auto"}
	settings.Logging.Level = "warn"
	settings.Logging.Rotate = "weekly,50MB"
	settings.Logging.Keep = "none"
	settings.Cache.Enabled = true
	settings.Cache.TTL = clientDuration(5 * time.Minute)
	settings.Cache.MaxSize = "100MB"
	if path == "" {
		return settings, nil
	}
	managedPath, err := clientConfigPathIsManaged(path)
	if err != nil {
		return nil, fmt.Errorf("resolve CLI configuration path: %w", err)
	}
	linkInfo, linkErr := os.Lstat(path)
	if linkErr == nil && linkInfo.Mode()&os.ModeSymlink != 0 {
		lexicalManaged, err := clientConfigPathIsLexicallyManaged(path)
		if err != nil {
			return nil, fmt.Errorf("resolve CLI configuration path: %w", err)
		}
		if lexicalManaged {
			return nil, errors.New("managed CLI configuration may not be a symlink")
		}
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		if !managedPath {
			return nil, errors.New("external CLI configuration must already exist")
		}
		settings.Theme.Mode = "auto"
		if err := saveConfigAt(path, settings); err != nil {
			return nil, fmt.Errorf("create default CLI configuration: %w", err)
		}
		return settings, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("CLI configuration must be a regular file")
	}
	if managedPath {
		if err := secureExistingClientFile(path); err != nil {
			return nil, fmt.Errorf("secure CLI configuration ACL: %w", err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(path, 0600); err != nil {
				return nil, fmt.Errorf("secure CLI configuration permissions: %w", err)
			}
		}
	} else if runtime.GOOS != "windows" && info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("external CLI configuration must not be writable by group or others")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(data, settings); err != nil {
		return nil, err
	}
	if !managedPath && runtime.GOOS != "windows" && settings.Auth.Token != "" && info.Mode().Perm()&0044 != 0 {
		externalConfigTokenWarning.Do(func() {
			writeClientLog("warn", "selected external CLI configuration contains a token readable by group or others")
		})
	}
	if settings.Defaults == nil {
		settings.Defaults = map[string]any{"lang": "auto"}
	} else if _, ok := settings.Defaults["lang"]; !ok {
		settings.Defaults["lang"] = "auto"
	}
	if settings.Display.Mode == "" {
		settings.Display.Mode = "auto"
	}
	if settings.Theme.Mode == "" {
		settings.Theme.Mode = "auto"
	}
	if settings.TUI.Theme == "" {
		settings.TUI.Theme = settings.Theme.Mode
	}
	if !validClientThemeMode(settings.Theme.Mode) || !validClientThemeMode(settings.TUI.Theme) {
		return nil, errors.New("theme.mode and tui.theme must be auto, dark, or light")
	}
	if settings.Output.Pager == "" {
		settings.Output.Pager = "auto"
	}
	if settings.Logging.Level == "" {
		settings.Logging.Level = "warn"
	}
	if settings.Logging.Rotate == "" {
		settings.Logging.Rotate = "weekly,50MB"
	}
	if settings.Logging.Keep == "" {
		settings.Logging.Keep = "none"
	}
	if settings.Cache.TTL <= 0 {
		settings.Cache.TTL = clientDuration(5 * time.Minute)
	}
	if settings.Cache.MaxSize == "" {
		settings.Cache.MaxSize = "100MB"
	}
	if settings.Server.APIVersion != "v1" && settings.Server.APIVersion != "v2" {
		settings.Server.APIVersion = "v1"
	}
	if settings.Server.Timeout <= 0 {
		settings.Server.Timeout = clientDuration(30 * time.Second)
	}
	if settings.Server.Retry < 0 {
		settings.Server.Retry = 3
	}
	if settings.Server.RetryDelay <= 0 {
		settings.Server.RetryDelay = clientDuration(time.Second)
	}
	if settings.Update.CheckInterval == "" {
		settings.Update.CheckInterval = "per_invocation"
	}
	if settings.Output.Format == "" {
		settings.Output.Format = "table"
	}
	if settings.Output.Color == "" {
		settings.Output.Color = "auto"
	}
	return settings, nil
}

func clientThemeMode(settings *clientConfig) string {
	if settings == nil {
		return "auto"
	}
	if mode := strings.TrimSpace(settings.Theme.Mode); mode != "" {
		return mode
	}
	if mode := strings.TrimSpace(settings.TUI.Theme); mode != "" {
		return mode
	}
	return "auto"
}

func clientTUIThemeMode(settings *clientConfig) string {
	if settings == nil {
		return "dark"
	}
	if mode := strings.TrimSpace(settings.TUI.Theme); mode != "" {
		return mode
	}
	return "dark"
}

func validClientThemeMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto", "dark", "light":
		return true
	default:
		return false
	}
}

func saveConfigAt(path string, settings *clientConfig) (returnErr error) {
	if path == "" {
		return errors.New("user configuration directory is unavailable")
	}
	managedPath, err := clientConfigPathIsManaged(path)
	if err != nil {
		return fmt.Errorf("resolve CLI configuration path: %w", err)
	}
	if !managedPath {
		return errors.New("external CLI configuration is read-only")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := secureClientDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
			return fmt.Errorf("secure CLI configuration directory permissions: %w", err)
		}
	}
	data, err := yaml.Marshal(settings)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".cli.yml-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) && returnErr == nil {
			returnErr = fmt.Errorf("remove temporary CLI configuration: %w", err)
		}
	}()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := secureClientFile(temporaryPath); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func readClientToken(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("token file must be a regular file")
	}
	if err := secureExistingClientFile(path); err != nil {
		return "", fmt.Errorf("secure token file ACL: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0600); err != nil {
			return "", fmt.Errorf("secure token file permissions: %w", err)
		}
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(contents))
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return "", errors.New("token file is empty or contains multiple lines")
	}
	return token, nil
}

func printCommandHelp(output io.Writer, binary, command string) error {
	usage := map[string]string{
		"passphrase": "passphrase [--words N] [--separator TEXT] [--capitalize[=BOOL]]",
		"random":     "random [--count N]",
		"words":      "words",
		"list":       "list",
		"count":      "count",
		"stats":      "stats",
		"letter":     "letter LETTER",
		"length":     "length N",
		"search":     "search QUERY [--limit N] [--mode prefix|contains]",
		"dice":       "dice CODE",
	}
	line, ok := usage[command]
	if !ok {
		return printHelp(output, binary)
	}
	_, err := fmt.Fprintf(output, "%s: %s [--config FILE] [--server URL] [--token TOKEN] %s\n\n", i18n.Translate(clientLanguage, "cli.help_usage"), binary, line)
	if err != nil {
		return fmt.Errorf("write command help: %w", err)
	}
	return nil
}

func printHelp(output io.Writer, binary string) error {
	write := func(key, values string) error {
		_, err := fmt.Fprintf(output, "  %-43s %s\n", values, i18n.Translate(clientLanguage, key))
		return err
	}
	if _, err := fmt.Fprintf(output, "%s\n\n%s:\n", i18n.TranslateFormat(clientLanguage, "cli.help_title", map[string]string{"binary": binary, "version": Version}), i18n.Translate(clientLanguage, "cli.help_usage")); err != nil {
		return fmt.Errorf("write help: %w", err)
	}
	serverHelp := "[--server URL]"
	if strings.TrimSpace(OfficialSite) != "" {
		serverHelp = "[--server URL (default " + strings.TrimSpace(OfficialSite) + ")]"
	}
	entries := [][2]string{
		{"help_server", serverHelp}, {"help_token", "[--token TOKEN]"}, {"help_token_file", "[--token-file FILE]"},
		{"help_config", "[--config NAME]"}, {"help_debug", "[--debug[=BOOL]]"}, {"help_color", "[--color auto|on|off]"},
		{"help_output", "[--output table|json|plain]"}, {"help_lang", "[--lang CODE]"},
		{"help_help", "-h, --help"}, {"help_version", "-v, --version"},
		{"help_passphrase", "passphrase [--words N] [--separator TEXT] [--capitalize=false]"},
		{"help_random", "random [--count N]"}, {"help_words", "words | list"}, {"help_count", "count"}, {"help_stats", "stats"},
		{"help_letter", "letter LETTER"}, {"help_length", "length N"}, {"help_search", "search QUERY [--limit N] [--mode prefix|contains]"}, {"help_dice", "dice CODE"},
	}
	for _, entry := range entries {
		if err := write("cli."+entry[0], entry[1]); err != nil {
			return fmt.Errorf("write help: %w", err)
		}
	}
	if _, err := fmt.Fprintf(output, "\n%s:\n", i18n.Translate(clientLanguage, "cli.help_shell")); err != nil {
		return fmt.Errorf("write help: %w", err)
	}
	for _, entry := range [][2]string{{"help_update", "--update check|yes"}, {"help_shell_option", "--shell completions|init [SHELL]"}} {
		if err := write("cli."+entry[0], entry[1]); err != nil {
			return fmt.Errorf("write help: %w", err)
		}
	}
	if _, err := fmt.Fprintf(output, "\n%s\n", i18n.Translate(clientLanguage, "cli.help_no_args")); err != nil {
		return fmt.Errorf("write help: %w", err)
	}
	return nil
}
