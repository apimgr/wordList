package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/apimgr/wordList/src/common/i18n"
)

func localizeClientError(language string, err error) string {
	if err == nil {
		return ""
	}
	var apiError clientAPIError
	if errors.As(err, &apiError) {
		return apiError.Error()
	}
	original := err.Error()
	message := strings.ToLower(original)
	key := "cli.err_runtime_failure"
	args := map[string]string{}
	switch {
	case strings.Contains(message, "server url must be"):
		key = "cli.err_invalid_server"
	case strings.Contains(message, "token file does not contain a valid api token"):
		key = "cli.err_tokenfile_invalid"
	case strings.Contains(message, "token file is empty or contains multiple lines"):
		key = "cli.err_tokenfile_multiline"
	case strings.Contains(message, "token file must be a regular file"):
		key = "cli.err_token_regular"
	case strings.Contains(message, "read token file"):
		key = "cli.err_tokenfile_read"
	case strings.Contains(message, "cli configuration must be a regular file"):
		key = "cli.err_config_regular"
	case strings.Contains(message, "duration must be a scalar string"):
		key = "cli.err_config_duration"
	case strings.Contains(message, "api token was rejected"):
		key = "cli.error_auth"
	case strings.Contains(message, "api token has an invalid format") || strings.Contains(message, "api token format is invalid"):
		key = "cli.err_invalid_token"
	case strings.Contains(message, "output.format must be") || strings.Contains(message, "--output must be"):
		key = "cli.err_output_format"
	case strings.Contains(message, "output.color must be") || strings.Contains(message, "--color must be"):
		key = "cli.err_output_color"
	case strings.Contains(message, "output.pager must be"):
		key = "cli.err_output_pager"
	case strings.Contains(message, "invalid --debug value"):
		key = "cli.err_debug_boolean"
	case strings.Contains(message, "search option requires a value"):
		key = "cli.err_search_option_value"
	case strings.Contains(message, "requires a value"):
		key = "cli.err_flag_value"
		args["option"] = firstErrorWord(original)
	case strings.Contains(message, "load cli configuration"):
		key = "cli.err_config_load"
	case strings.Contains(message, "save cli configuration") || strings.Contains(message, "save default server"):
		key = "cli.err_setup_save_failed"
	case strings.Contains(message, "usage: --shell"):
		key = "cli.err_shell_usage"
	case strings.Contains(message, "shell help does not accept additional arguments"):
		key = "cli.err_shell_extra_args"
	case strings.Contains(message, "unknown shell command"):
		key = "cli.err_unknown_shell_command"
		args["command"] = quotedErrorArgument(original)
	case strings.Contains(message, "--update requires check or yes"):
		key = "cli.err_update_mode"
	case strings.Contains(message, "limit must be between 1 and 1000"):
		key = "cli.err_search_limit"
	case strings.Contains(message, "mode must be prefix or contains"):
		key = "cli.err_search_mode"
	case strings.Contains(message, "search query is required"):
		key = "cli.err_search_required"
	case strings.Contains(message, "words must be 1-20") || strings.Contains(message, "passphrase length must be a number"):
		key = "cli.err_passphrase_range"
	case strings.Contains(message, "count must be between 1 and 100"):
		key = "cli.err_random_range"
	case strings.Contains(message, "usage: wordlist-cli count"):
		key = "cli.err_command_count"
	case strings.Contains(message, "usage: wordlist-cli letter"):
		key = "cli.err_command_letter"
	case strings.Contains(message, "usage: wordlist-cli length"):
		key = "cli.err_command_length"
	case strings.Contains(message, "usage: wordlist-cli dice"):
		key = "cli.err_command_dice"
	case strings.Contains(message, "usage: wordlist-cli [search]"):
		key = "cli.err_command_search"
	case strings.Contains(message, "unknown option") || strings.Contains(message, "unknown search option"):
		key = "cli.err_unknown_option"
		args["option"] = quotedErrorArgument(original)
	case strings.Contains(message, "requires --server") || strings.Contains(message, "requires a configured server"):
		key = "cli.err_no_server_command"
		args["command"] = firstErrorWord(original)
	case strings.Contains(message, "no server configured"):
		key = "cli.err_setup_no_server"
	case strings.Contains(message, "read server url") || strings.Contains(message, "read api token"):
		key = "cli.err_setup_input"
	case strings.Contains(message, "save server setting") || strings.Contains(message, "save token setting"):
		key = "cli.err_setup_write"
	case strings.Contains(message, "answer must be yes or no"):
		key = "cli.err_setup_yes_no"
	case strings.Contains(message, "server did not return a json data envelope"):
		key = "cli.err_api_json_envelope"
	case strings.Contains(message, "server returned invalid json data"):
		key = "cli.err_api_json_data"
	case strings.Contains(message, "server returned inconsistent table rows"):
		key = "cli.err_api_table_rows"
	case strings.Contains(message, "server did not return valid json"):
		key = "cli.err_api_json_response"
	case strings.Contains(message, "autodiscover request failed") || strings.Contains(message, "decode autodiscover response"):
		key = "cli.err_autodiscover"
	case strings.Contains(message, "update download returned"):
		key = "cli.err_update_status"
		args["status"] = statusAfter(original)
	case strings.Contains(message, "server discovery returned") || strings.Contains(message, "token check returned") || strings.Contains(message, "server returned"):
		key = "cli.err_api_status"
		args["status"] = statusAfter(original)
	case strings.Contains(message, "cannot connect to server at"):
		key = "cli.err_api_connection"
		args["server"] = extractServer(original)
	case strings.Contains(message, "cannot connect to server"):
		key = "cli.error_connection"
	case strings.Contains(message, "autodiscover returned"):
		key = "cli.err_api_status"
		args["status"] = statusAfter(original)
	case strings.Contains(message, "read server response"):
		key = "cli.err_api_response_read"
	case strings.Contains(message, "gui_unavailable") && strings.Contains(message, "remote"):
		key = "cli.err_gui_requires_tui"
	case strings.Contains(message, "gui_unavailable"):
		key = "cli.err_gui_unavailable"
	case strings.Contains(message, "tui mode requires an interactive terminal"):
		key = "cli.err_tui_terminal"
	case strings.Contains(message, "tui mode is disabled"):
		key = "cli.err_tui_disabled"
	case strings.Contains(message, "display.mode must be"):
		key = "cli.err_display_mode"
	case strings.Contains(message, "a command is required") || strings.Contains(message, "interactive display mode requires a terminal"):
		key = "cli.err_command_required"
	case strings.Contains(message, "client update requires server.primary"):
		key = "cli.err_update_requires_server"
	case strings.Contains(message, "invalid client version"):
		key = "cli.err_update_invalid_version"
	case strings.Contains(message, "invalid minimum cli version"):
		key = "cli.err_update_invalid_minimum"
	case strings.Contains(message, "usage: wordlist-cli --update"):
		key = "cli.err_update_usage"
	case strings.Contains(message, "publishes no matching client binary"):
		key = "cli.err_update_missing_binary"
		args["minimum"] = wordAfter(original, "requires")
	case strings.Contains(message, "too old"):
		key = "cli.err_update_too_old"
		args["minimum"] = wordAfter(original, "requires")
		args["binary"] = filepath.Base(os.Args[0])
	case strings.Contains(message, "updates require an https") || strings.Contains(message, "redirects must use https"):
		key = "cli.err_update_https"
	case strings.Contains(message, "invalid client checksum"):
		key = "cli.err_update_checksum"
	case strings.Contains(message, "checksum does not match"):
		key = "cli.err_update_checksum_mismatch"
	case strings.Contains(message, "download update") || strings.Contains(message, "update download returned"):
		key = "cli.err_update_download"
	case strings.Contains(message, "permission to update"):
		key = "cli.err_update_permission"
		args["path"] = wordAfter(original, "update")
	case strings.Contains(message, "setup was cancelled"):
		key = "cli.err_setup_cancelled"
	case strings.Contains(message, "home directory is unavailable"):
		key = "cli.err_home_unavailable"
	case strings.Contains(message, "windows user config and data directories are unavailable"):
		key = "cli.err_windows_dirs_unavailable"
	case strings.Contains(message, "user configuration directory is unavailable") || strings.Contains(message, "user directory is unavailable"):
		key = "cli.err_user_dirs_unavailable"
	case strings.Contains(message, "word list unavailable"):
		key = "cli.err_word_list_unavailable"
	case strings.Contains(message, "secure random generation unavailable"):
		key = "cli.err_random_source_unavailable"
	case strings.Contains(message, "unsupported cli command"):
		key = "cli.error_command_unknown"
	case strings.Contains(message, "unsupported shell"):
		key = "cli.error_unsupported_shell"
		args["shell"] = lastErrorArgument(original)
	case strings.Contains(message, "no programmable completion"):
		key = "cli.error_no_completion_shell"
		args["shell"] = errorWordAt(original, 1)
	case strings.Contains(message, "invalid") || strings.Contains(message, "must be") || strings.Contains(message, "requires a value") || strings.Contains(message, "usage:"):
		key = "cli.error_invalid"
	case strings.Contains(message, "connect") || strings.Contains(message, "server returned") || strings.Contains(message, "autodiscover"):
		key = "cli.error_connection"
	case strings.Contains(message, "token") || strings.Contains(message, "authentication") || strings.Contains(message, "unauthorized"):
		key = "cli.error_auth"
	case strings.Contains(message, "configuration") || strings.Contains(message, "config") || strings.Contains(message, "directory"):
		key = "cli.error_config"
	default:
		switch exitCode(err) {
		case 2:
			key = "cli.error_usage"
		case 65:
			key = "cli.error_invalid"
		case 66:
			key = "cli.error_not_found"
		case 69:
			key = "cli.error_connection"
		case 77:
			key = "cli.error_auth"
		case 78:
			key = "cli.error_config"
		}
	}
	return i18n.TranslateFormat(language, key, args)
}

func firstErrorWord(message string) string {
	parts := strings.Fields(message)
	if len(parts) == 0 {
		return ""
	}
	return strings.Trim(parts[0], ":")
}

func lastErrorArgument(message string) string {
	parts := strings.Fields(message)
	if len(parts) == 0 {
		return ""
	}
	return strings.Trim(parts[len(parts)-1], "\"'.,:")
}

func errorWordAt(message string, index int) string {
	parts := strings.Fields(message)
	if index < 0 || index >= len(parts) {
		return ""
	}
	return strings.Trim(parts[index], "\"'.,:")
}

func quotedErrorArgument(message string) string {
	start := strings.IndexAny(message, "\"'")
	if start < 0 {
		return lastErrorArgument(message)
	}
	quote := message[start]
	end := strings.IndexByte(message[start+1:], quote)
	if end < 0 {
		return lastErrorArgument(message)
	}
	return message[start+1 : start+1+end]
}

func wordAfter(message, marker string) string {
	parts := strings.Fields(message)
	for index, part := range parts {
		if strings.Trim(part, ":,;—") == marker && index+1 < len(parts) {
			return strings.Trim(parts[index+1], ",;—")
		}
	}
	return ""
}

func extractServer(message string) string {
	const marker = "server at "
	index := strings.Index(strings.ToLower(message), marker)
	if index < 0 {
		return ""
	}
	value := strings.Fields(message[index+len(marker):])
	if len(value) == 0 {
		return ""
	}
	return strings.Trim(value[0], ",;:")
}

func statusAfter(message string) string {
	const marker = "returned "
	index := strings.Index(strings.ToLower(message), marker)
	if index < 0 {
		return ""
	}
	return strings.TrimSpace(strings.TrimRight(message[index+len(marker):], ".;"))
}
