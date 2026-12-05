package main

import (
	"fmt"
	"strconv"
	"unicode/utf8"

	"github.com/apimgr/wordList/src/config"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type parsedClientArgs struct {
	command         string
	args            []string
	server          string
	serverSet       bool
	token           string
	tokenSet        bool
	serverEnv       string
	tokenEnv        string
	genericTokenEnv string
	tokenFile       string
	config          string
	lang            string
	color           string
	output          string
	debug           bool
	debugSet        bool
	update          string
	searchOptions   []string
	limitSet        bool
	modeSet         bool
	wordsSet        bool
	separatorSet    bool
	capitalizeSet   bool
	countSet        bool
	shell           string
	help            bool
	version         bool
	passphraseArgs  []string
	countArgs       []string
	updateCompleted string
}

var clientCommandNames = []string{"passphrase", "random", "words", "list", "count", "stats", "letter", "length", "search", "dice"}

func parseClientArgs(arguments []string, binaryName string) (parsedClientArgs, error) {
	parsed := parsedClientArgs{}
	root := &cobra.Command{
		Use:                binaryName,
		Args:               cobra.ArbitraryArgs,
		SilenceErrors:      true,
		SilenceUsage:       true,
		DisableSuggestions: true,
	}
	var tokenFileFlag, configFlag, updateCompletedFlag string
	var languageFlag, colorFlag, outputFlag, updateFlag string
	var debugFlag, shellFlag, capitalizeFlag string
	var searchLimit, searchMode string
	var passphraseWords, remoteCount int
	helpFlag := false
	versionFlag := false
	flags := root.PersistentFlags()
	flags.String("server", "", "Server URL")
	flags.String("token", "", "API token")
	flags.StringVar(&tokenFileFlag, "token-file", "", "Read API token from a file")
	flags.StringVar(&configFlag, "config", "", "CLI configuration profile or path")
	flags.StringVar(&languageFlag, "lang", "", "Language for output")
	flags.StringVar(&colorFlag, "color", "", "Color output: auto, on, or off")
	flags.StringVar(&outputFlag, "output", "", "Output format: table, json, or plain")
	flags.StringVar(&debugFlag, "debug", "", "Enable or disable debug logging")
	flags.Lookup("debug").NoOptDefVal = "true"
	flags.StringVar(&updateFlag, "update", "", "Check or install a CLI update")
	flags.StringVar(&updateCompletedFlag, "_update-completed", "", "")
	_ = flags.MarkHidden("_update-completed")
	flags.StringVar(&searchLimit, "limit", "", "Maximum number of search results")
	flags.StringVar(&searchMode, "mode", "", "Search mode: prefix or contains")
	flags.IntVar(&passphraseWords, "words", 6, "Number of words in a passphrase")
	flags.String("separator", "-", "Passphrase word separator")
	flags.StringVar(&capitalizeFlag, "capitalize", "", "Capitalize passphrase words")
	flags.Lookup("capitalize").NoOptDefVal = "true"
	flags.IntVar(&remoteCount, "count", 6, "Number of random results")
	flags.StringVar(&shellFlag, "shell", "", "Shell operation: completions or init")
	flags.Lookup("shell").NoOptDefVal = "help"
	flags.BoolVarP(&helpFlag, "help", "h", false, "Show help")
	flags.BoolVarP(&versionFlag, "version", "v", false, "Show version")
	flags.SetInterspersed(true)

	for _, name := range clientCommandNames {
		root.AddCommand(&cobra.Command{Use: name, Args: cobra.ArbitraryArgs, SilenceErrors: true, SilenceUsage: true})
	}
	command, commandArgs, err := root.Find(arguments)
	if err != nil {
		return parsed, err
	}
	if err := command.ParseFlags(commandArgs); err != nil {
		return parsed, err
	}
	settings := viper.New()
	if err := settings.BindPFlags(command.Flags()); err != nil {
		return parsed, fmt.Errorf("bind CLI flags: %w", err)
	}
	if err := settings.BindEnv("server", "WORDLIST_SERVER_PRIMARY"); err != nil {
		return parsed, fmt.Errorf("bind server environment variable: %w", err)
	}
	if err := settings.BindEnv("token", "WORDLIST_TOKEN"); err != nil {
		return parsed, fmt.Errorf("bind token environment variable: %w", err)
	}
	if err := settings.BindEnv("generic_token", "TOKEN"); err != nil {
		return parsed, fmt.Errorf("bind generic token environment variable: %w", err)
	}
	parsed.command = ""
	if command != root {
		parsed.command = command.Name()
	}
	parsed.args = command.Flags().Args()
	parsed.serverSet = command.Flags().Lookup("server").Changed
	if parsed.serverSet {
		parsed.server = settings.GetString("server")
	} else {
		parsed.serverEnv = settings.GetString("server")
	}
	parsed.tokenSet = command.Flags().Lookup("token").Changed
	if parsed.tokenSet {
		parsed.token = settings.GetString("token")
	} else {
		parsed.tokenEnv = settings.GetString("token")
		parsed.genericTokenEnv = settings.GetString("generic_token")
		if parsed.tokenEnv != "" {
			parsed.genericTokenEnv = ""
		}
	}
	parsed.tokenFile, parsed.config = tokenFileFlag, configFlag
	parsed.lang, parsed.color, parsed.output = languageFlag, colorFlag, outputFlag
	parsed.update, parsed.shell = updateFlag, shellFlag
	parsed.updateCompleted = updateCompletedFlag
	parsed.help, parsed.version = helpFlag, versionFlag
	if flags := command.Flags(); flags.Lookup("debug").Changed {
		parsed.debug, err = parseClientBool(debugFlag)
		if err != nil {
			return parsed, fmt.Errorf("invalid --debug value: %w", err)
		}
		parsed.debugSet = true
	}
	parsed.limitSet = command.Flags().Lookup("limit").Changed
	if parsed.limitSet {
		parsed.searchOptions = append(parsed.searchOptions, "--limit="+searchLimit)
	}
	parsed.modeSet = command.Flags().Lookup("mode").Changed
	if parsed.modeSet {
		parsed.searchOptions = append(parsed.searchOptions, "--mode="+searchMode)
	}
	parsed.wordsSet = command.Flags().Lookup("words").Changed
	if parsed.wordsSet {
		parsed.passphraseArgs = append(parsed.passphraseArgs, fmt.Sprintf("--words=%d", passphraseWords))
	}
	parsed.separatorSet = command.Flags().Lookup("separator").Changed
	if parsed.separatorSet {
		parsed.passphraseArgs = append(parsed.passphraseArgs, "--separator="+flags.Lookup("separator").Value.String())
	}
	parsed.capitalizeSet = command.Flags().Lookup("capitalize").Changed
	if parsed.capitalizeSet {
		parsed.passphraseArgs = append(parsed.passphraseArgs, "--capitalize="+capitalizeFlag)
	}
	parsed.countSet = command.Flags().Lookup("count").Changed
	if parsed.countSet {
		parsed.countArgs = append(parsed.countArgs, fmt.Sprintf("--count=%d", remoteCount))
	}
	return parsed, nil
}

func applyClientFlagDefaults(parsed *parsedClientArgs, command string, defaults map[string]any) error {
	if parsed == nil || len(defaults) == 0 {
		return nil
	}
	if command == "passphrase" {
		if value, ok, err := clientDefaultString(defaults, "words"); err != nil {
			return err
		} else if ok && !parsed.wordsSet {
			count, err := strconv.Atoi(value)
			if err != nil || count < 1 || count > 20 {
				return fmt.Errorf("defaults.words must be an integer from 1 to 20")
			}
			parsed.passphraseArgs = append(parsed.passphraseArgs, fmt.Sprintf("--words=%d", count))
		}
		if value, ok, err := clientDefaultString(defaults, "separator"); err != nil {
			return err
		} else if ok && !parsed.separatorSet {
			if utf8.RuneCountInString(value) > 8 {
				return fmt.Errorf("defaults.separator must be at most 8 characters")
			}
			parsed.passphraseArgs = append(parsed.passphraseArgs, "--separator="+value)
		}
		if value, ok, err := clientDefaultString(defaults, "capitalize"); err != nil {
			return err
		} else if ok && !parsed.capitalizeSet {
			capitalize, err := parseClientBool(value)
			if err != nil {
				return fmt.Errorf("defaults.capitalize: %w", err)
			}
			parsed.passphraseArgs = append(parsed.passphraseArgs, fmt.Sprintf("--capitalize=%t", capitalize))
		}
	}
	if command == "random" {
		if value, ok, err := clientDefaultString(defaults, "count"); err != nil {
			return err
		} else if ok && !parsed.countSet {
			count, err := strconv.Atoi(value)
			if err != nil || count < 1 || count > 100 {
				return fmt.Errorf("defaults.count must be an integer from 1 to 100")
			}
			parsed.countArgs = append(parsed.countArgs, fmt.Sprintf("--count=%d", count))
		}
	}
	if command == "search" || (command == "" && len(parsed.args) > 0) {
		if value, ok, err := clientDefaultString(defaults, "limit"); err != nil {
			return err
		} else if ok && !parsed.limitSet {
			limit, err := strconv.Atoi(value)
			if err != nil || limit < 1 || limit > 1000 {
				return fmt.Errorf("defaults.limit must be an integer from 1 to 1000")
			}
			parsed.searchOptions = append(parsed.searchOptions, "--limit="+value)
		}
		if value, ok, err := clientDefaultString(defaults, "mode"); err != nil {
			return err
		} else if ok && !parsed.modeSet {
			if value != "prefix" && value != "contains" {
				return fmt.Errorf("defaults.mode must be prefix or contains")
			}
			parsed.searchOptions = append(parsed.searchOptions, "--mode="+value)
		}
	}
	return nil
}

func clientDefaultString(defaults map[string]any, key string) (string, bool, error) {
	value, ok := defaults[key]
	if !ok {
		return "", false, nil
	}
	if value == nil {
		return "", true, fmt.Errorf("defaults.%s must not be null", key)
	}
	return fmt.Sprint(value), true, nil
}

func clientFlagDefaults(configured map[string]any) map[string]any {
	defaults := make(map[string]any, len(configured))
	for key, value := range configured {
		defaults[key] = value
	}
	return defaults
}

func defaultsFromSettings(settings *clientConfig) map[string]any {
	if settings == nil {
		return nil
	}
	return settings.Defaults
}

type clientInteractiveDefaults struct {
	words      int
	separator  string
	capitalize bool
	count      int
	limit      int
	mode       string
}

func resolveClientInteractiveDefaults(configured map[string]any) (clientInteractiveDefaults, error) {
	defaults := clientInteractiveDefaults{words: 6, separator: "-", capitalize: true, count: 6, mode: "prefix"}
	values := clientFlagDefaults(configured)
	if value, ok, err := clientDefaultString(values, "words"); err != nil {
		return defaults, err
	} else if ok {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil || parsed < 1 || parsed > 20 {
			return defaults, fmt.Errorf("defaults.words must be an integer from 1 to 20")
		}
		defaults.words = parsed
	}
	if value, ok, err := clientDefaultString(values, "separator"); err != nil {
		return defaults, err
	} else if ok {
		if len(value) > 8 {
			return defaults, fmt.Errorf("defaults.separator must be at most 8 characters")
		}
		defaults.separator = value
	}
	if value, ok, err := clientDefaultString(values, "capitalize"); err != nil {
		return defaults, err
	} else if ok {
		parsed, parseErr := parseClientBool(value)
		if parseErr != nil {
			return defaults, fmt.Errorf("defaults.capitalize: %w", parseErr)
		}
		defaults.capitalize = parsed
	}
	if value, ok, err := clientDefaultString(values, "count"); err != nil {
		return defaults, err
	} else if ok {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil || parsed < 1 || parsed > 100 {
			return defaults, fmt.Errorf("defaults.count must be an integer from 1 to 100")
		}
		defaults.count = parsed
	}
	if value, ok, err := clientDefaultString(values, "limit"); err != nil {
		return defaults, err
	} else if ok {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil || parsed < 1 || parsed > 1000 {
			return defaults, fmt.Errorf("defaults.limit must be an integer from 1 to 1000")
		}
		defaults.limit = parsed
	}
	if value, ok, err := clientDefaultString(values, "mode"); err != nil {
		return defaults, err
	} else if ok {
		if value != "prefix" && value != "contains" {
			return defaults, fmt.Errorf("defaults.mode must be prefix or contains")
		}
		defaults.mode = value
	}
	return defaults, nil
}

func parseClientBool(value string) (bool, error) {
	return config.ParseBool(value, false)
}
