package shell

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

var completions = []string{
	"--help", "-h", "--version", "-v", "--status", "--shell", "--mode", "--config", "--data",
	"--cache", "--log", "--backup", "--pid", "--address", "--port", "--baseurl", "--service",
	"--daemon", "--debug", "--i2p", "--color", "--lang", "--maintenance", "--update",
	"completions", "init", "production", "development", "debug", "start", "restart", "stop", "reload",
	"--install", "--uninstall", "--disable", "check", "yes", "branch", "stable", "beta", "devel",
	"backup", "restore", "mode", "setup", "pgp", "security", "secret", "token", "data", "compliance", "scheduler", "email", "tor",
}

// Detect returns the shell name from SHELL, defaulting to bash.
func Detect(shellPath string) string {
	if shellPath == "" {
		return "bash"
	}
	parts := strings.Fields(shellPath)
	if len(parts) > 0 {
		shellPath = parts[len(parts)-1]
	}
	shellPath = strings.ReplaceAll(shellPath, `\`, "/")
	name := filepath.Base(shellPath)
	name = strings.TrimSuffix(name, ".exe")
	if name == "env" {
		return "bash"
	}
	return strings.ToLower(name)
}

// Init returns the eval-ready command for the named binary and shell.
func Init(shellName, binaryName string) (string, error) {
	if shellName == "" {
		shellName = "bash"
	}
	command := shellQuote(binaryName)
	switch shellName {
	case "bash", "zsh":
		return fmt.Sprintf("source <(%s --shell completions %s)\n", command, shellName), nil
	case "fish":
		return fmt.Sprintf("%s --shell completions fish | source\n", command), nil
	case "sh", "dash", "ksh":
		return fmt.Sprintf("# %s: %s has no programmable completion, nothing to load\n", binaryName, shellName), nil
	case "powershell", "pwsh":
		return fmt.Sprintf("Invoke-Expression (& %s --shell completions powershell)\n", command), nil
	default:
		return "", fmt.Errorf("unsupported shell %q", shellName)
	}
}

// Completions generates a completion script for the named binary and shell.
func Completions(shellName, binaryName string) (string, error) {
	if shellName == "" {
		shellName = "bash"
	}
	name := shellQuote(binaryName)
	baseName := filepath.Base(binaryName)
	options := append([]string(nil), completions...)
	if strings.Contains(baseName, "-cli") {
		options = []string{
			"--help", "-h", "--version", "-v", "--shell", "--server", "--token", "--token-file", "--config", "--debug",
			"--color", "--lang", "--output", "--update", "--limit", "--mode", "--words", "--separator", "--capitalize", "--count",
			"auto", "yes", "no", "true", "false", "on", "off", "enable", "enabled", "disable", "disabled", "none",
			"table", "json", "plain", "check", "completions", "init", "help", "bash", "zsh", "fish", "powershell", "pwsh", "sh", "dash", "ksh",
			"prefix", "contains", "passphrase", "random", "words", "list", "count", "stats", "letter", "length", "search", "dice",
		}
	}
	if shellName == "sh" || shellName == "dash" || shellName == "ksh" {
		return "", fmt.Errorf("shell %q has no programmable completion", shellName)
	}
	words := strings.Join(options, " ")
	switch shellName {
	case "bash":
		return fmt.Sprintf("_%s_complete() {\n  COMPREPLY=( $(compgen -W %s -- \"${COMP_WORDS[COMP_CWORD]}\") )\n}\ncomplete -F _%s_complete -- %s\n", functionName(binaryName), shellQuote(words), functionName(binaryName), name), nil
	case "zsh":
		fn := functionName(binaryName)
		return fmt.Sprintf("#compdef %s\n_%s() {\n  _arguments '*:option:((%s))'\n}\ncompdef _%s %s\n", name, fn, strings.ReplaceAll(words, " ", " "), fn, name), nil
	case "fish":
		var result strings.Builder
		for _, completion := range options {
			fmt.Fprintf(&result, "complete -c %s -f -a %s\n", name, shellQuote(completion))
		}
		return result.String(), nil
	case "sh", "dash":
		items := make([]string, len(options))
		for i, completion := range options {
			items[i] = shellQuote(completion)
		}
		return fmt.Sprintf("%s_completion() {\n  printf '%%s\\n' %s\n}\n", functionName(binaryName), strings.Join(items, " ")), nil
	case "ksh":
		fn := functionName(binaryName)
		items := make([]string, len(options))
		for i, completion := range options {
			items[i] = shellQuote(completion)
		}
		return fmt.Sprintf("_%s_completion() { COMPREPLY=( %s ); }\ncompctl -K _%s_completion %s\n", fn, strings.Join(items, " "), fn, name), nil
	case "powershell", "pwsh":
		return fmt.Sprintf("Register-ArgumentCompleter -CommandName %s -ScriptBlock { param($wordToComplete) @(%s) | Where-Object { $_ -like \"$wordToComplete*\" } }\n", name, powershellWords(options)), nil
	default:
		return "", fmt.Errorf("unsupported shell %q", shellName)
	}
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func functionName(binaryName string) string {
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
			return r
		}
		return '_'
	}, filepath.Base(binaryName))
	if name == "" || name[0] >= '0' && name[0] <= '9' {
		name = "_" + name
	}
	return name
}

func powershellWords(values []string) string {
	quoted := make([]string, len(values))
	for i, value := range values {
		quoted[i] = strconv.Quote(value)
	}
	return strings.Join(quoted, ", ")
}

// Help returns the shell integration usage text.
func Help(binaryName string) string {
	return fmt.Sprintf("Shell integration for %s:\n\n  completions [SHELL]   Print completion script\n                        Auto-detects shell if SHELL omitted\n                        Supported: bash, zsh, fish, powershell, pwsh\n\n  init [SHELL]          Print shell init command for eval\n                        Auto-detects shell if SHELL omitted\n                        sh, dash, and ksh return a harmless no-op comment\n", binaryName)
}
