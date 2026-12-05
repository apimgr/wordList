package main

import (
	"reflect"
	"testing"
)

func TestParseClientArgsParsesPersistentFlagsAroundCommands(t *testing.T) {
	parsed, err := parseClientArgs([]string{"--server", "https://api.example.test", "list", "--output=json", "--lang=fr"}, "wordList-cli")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.server != "https://api.example.test" || parsed.command != "list" || parsed.output != "json" || parsed.lang != "fr" {
		t.Fatalf("parsed args = %#v", parsed)
	}
}

func TestParseClientArgsPreservesImplicitSearchArguments(t *testing.T) {
	parsed, err := parseClientArgs([]string{"--server=https://api.example.test", "golang", "tutorials"}, "wordList-cli")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.command != "" || !reflect.DeepEqual(parsed.args, []string{"golang", "tutorials"}) {
		t.Fatalf("parsed command/args = %q %#v", parsed.command, parsed.args)
	}
}

func TestParseClientArgsCollectsSearchOptions(t *testing.T) {
	parsed, err := parseClientArgs([]string{"search", "green", "tea", "--limit", "12", "--mode=contains"}, "wordList-cli")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.command != "search" || !reflect.DeepEqual(parsed.args, []string{"green", "tea"}) || !reflect.DeepEqual(parsed.searchOptions, []string{"--limit=12", "--mode=contains"}) {
		t.Fatalf("parsed search = %#v", parsed)
	}
}

func TestParseClientArgsCollectsCommandOptions(t *testing.T) {
	parsed, err := parseClientArgs([]string{"passphrase", "--words=4", "--separator=_", "--capitalize=false"}, "wordList-cli")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.command != "passphrase" || !reflect.DeepEqual(parsed.passphraseArgs, []string{"--words=4", "--separator=_", "--capitalize=false"}) {
		t.Fatalf("parsed passphrase = %#v", parsed)
	}
	parsed, err = parseClientArgs([]string{"random", "--count=12"}, "wordList-cli")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.command != "random" || !reflect.DeepEqual(parsed.countArgs, []string{"--count=12"}) {
		t.Fatalf("parsed random = %#v", parsed)
	}
}

func TestParseClientArgsHandlesHelpVersionAndBooleanDebug(t *testing.T) {
	parsed, err := parseClientArgs([]string{"search", "--help"}, "wordList-cli")
	if err != nil || !parsed.help || parsed.command != "search" {
		t.Fatalf("help parse = %#v, %v", parsed, err)
	}
	parsed, err = parseClientArgs([]string{"--version"}, "wordList-cli")
	if err != nil || !parsed.version {
		t.Fatalf("version parse = %#v, %v", parsed, err)
	}
	parsed, err = parseClientArgs([]string{"--debug=false", "stats"}, "wordList-cli")
	if err != nil || !parsed.debugSet || parsed.debug {
		t.Fatalf("debug parse = %#v, %v", parsed, err)
	}
}

func TestParseClientArgsUsesViperEnvironmentValuesBelowFlags(t *testing.T) {
	t.Setenv("WORDLIST_SERVER_PRIMARY", "https://environment.example.test")
	t.Setenv("WORDLIST_TOKEN", "environment-token")
	t.Setenv("TOKEN", "generic-token")
	parsed, err := parseClientArgs([]string{"list"}, "wordList-cli")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.server != "" || parsed.token != "" || parsed.serverEnv != "https://environment.example.test" || parsed.tokenEnv != "environment-token" || parsed.genericTokenEnv != "" {
		t.Fatalf("environment values = %#v", parsed)
	}
	t.Setenv("WORDLIST_TOKEN", "")
	parsed, err = parseClientArgs([]string{"list"}, "wordList-cli")
	if err != nil || parsed.tokenEnv != "" || parsed.genericTokenEnv != "generic-token" {
		t.Fatalf("generic TOKEN fallback = %#v, %v", parsed, err)
	}
	parsed, err = parseClientArgs([]string{"--server=https://flag.example.test", "--token=flag-token", "list"}, "wordList-cli")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.server != "https://flag.example.test" || parsed.token != "flag-token" || parsed.serverEnv != "" || parsed.tokenEnv != "" || parsed.genericTokenEnv != "" {
		t.Fatalf("flag values = %#v", parsed)
	}
}

func TestParseClientArgsPreservesExplicitEmptyConnectionFlags(t *testing.T) {
	parsed, err := parseClientArgs([]string{"--server=", "--token=", "list"}, "wordList-cli")
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.serverSet || parsed.server != "" || !parsed.tokenSet || parsed.token != "" {
		t.Fatalf("explicit empty connection flags = %#v", parsed)
	}
}

func TestApplyClientFlagDefaults(t *testing.T) {
	parsed := parsedClientArgs{}
	defaults := map[string]any{"words": 8, "separator": "_", "capitalize": true}
	if err := applyClientFlagDefaults(&parsed, "passphrase", defaults); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed.passphraseArgs, []string{"--words=8", "--separator=_", "--capitalize=true"}) {
		t.Fatalf("configured passphrase defaults = %#v", parsed.passphraseArgs)
	}
	parsed, err := parseClientArgs([]string{"passphrase", "--words=4"}, "wordList-cli")
	if err != nil {
		t.Fatal(err)
	}
	if err := applyClientFlagDefaults(&parsed, "passphrase", defaults); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed.passphraseArgs, []string{"--words=4", "--separator=_", "--capitalize=true"}) {
		t.Fatalf("explicit flag did not override configured default: %#v", parsed.passphraseArgs)
	}
	search := parsedClientArgs{args: []string{"green tea"}}
	if err := applyClientFlagDefaults(&search, "", map[string]any{"limit": 20, "mode": "contains"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(search.searchOptions, []string{"--limit=20", "--mode=contains"}) {
		t.Fatalf("configured search defaults = %#v", search.searchOptions)
	}
}

func TestApplyClientFlagDefaultsRejectsInvalidValues(t *testing.T) {
	for _, test := range []struct {
		name     string
		command  string
		defaults map[string]any
	}{
		{name: "passphrase count", command: "passphrase", defaults: map[string]any{"words": 0}},
		{name: "search mode", command: "search", defaults: map[string]any{"mode": "suffix"}},
		{name: "random count", command: "random", defaults: map[string]any{"count": 101}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := applyClientFlagDefaults(&parsedClientArgs{args: []string{"term"}}, test.command, test.defaults); err == nil {
				t.Fatal("expected invalid configured default to be rejected")
			}
		})
	}
}

func TestClientFlagDefaultsIgnoreUnlistedEnvironment(t *testing.T) {
	t.Setenv("WORDLIST_WORDS", "9")
	defaults := clientFlagDefaults(map[string]any{"words": 6})
	if got, ok, err := clientDefaultString(defaults, "words"); err != nil || !ok || got != "6" {
		t.Fatalf("configured default = %q, %v, %v", got, ok, err)
	}
	parsed, err := parseClientArgs([]string{"passphrase", "--words=4"}, "wordList-cli")
	if err != nil {
		t.Fatal(err)
	}
	if err := applyClientFlagDefaults(&parsed, "passphrase", defaults); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed.passphraseArgs, []string{"--words=4"}) {
		t.Fatalf("explicit flag did not override environment default: %#v", parsed.passphraseArgs)
	}
}

func TestResolveClientInteractiveDefaults(t *testing.T) {
	defaults, err := resolveClientInteractiveDefaults(map[string]any{
		"words": 7, "separator": "-", "capitalize": true, "count": 5, "limit": 10, "mode": "prefix",
	})
	if err != nil {
		t.Fatal(err)
	}
	if defaults.words != 7 || defaults.separator != "-" || !defaults.capitalize || defaults.count != 5 || defaults.limit != 10 || defaults.mode != "prefix" {
		t.Fatalf("interactive defaults = %#v", defaults)
	}
	for _, invalid := range []map[string]any{{"words": 0}, {"separator": "ééééééééé"}, {"count": 101}, {"limit": 1001}, {"mode": "suffix"}} {
		if _, err := resolveClientInteractiveDefaults(invalid); err == nil {
			t.Errorf("resolveClientInteractiveDefaults(%#v) accepted invalid values", invalid)
		}
	}
}
