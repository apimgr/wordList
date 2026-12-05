# CLI reference

## Server binary

The server starts in the foreground by default. Its current top-level options include:

```sh
wordList [--config DIR] [--data DIR] [--cache DIR] [--log DIR] [--backup DIR]
         [--pid FILE] [--address ADDR] [--port PORT] [--baseurl PATH]
         [--mode MODE] [--daemon] [--debug] [--color auto|on|off]
wordList --status
wordList --service --install
wordList --service start|stop|restart|reload
wordList --service --disable
wordList --service --uninstall
```

Server `--help`, `--service --help`, and `--maintenance --help` use the selected locale. Runtime server commands resolve language from `--lang`, `server.i18n.default_language`, `LC_ALL`, `LANG`, then English. Bootstrap help runs before configuration loads and resolves `--lang`, `LC_ALL`, `LANG`, then English. Use `--status` to inspect server health; `status` is not a `--service` subcommand.

The startup banner reports the application version and mode, active Tor and I2P addresses, each resolved clearnet listening URL, and the localized startup time. It adapts to terminal width, uses a plain layout for logs and non-interactive output, and is written as one console message. When the server generates its operator token on first startup, the banner prints it once after the banner; later starts print no token line. The masked token appears only in the admin panel and `--maintenance token` output. SMTP relay credentials and addresses are not shown.

The server and interactive client use the shared responsive banner renderer. The client prints its actual executable name, version, and configured server URL only when its TUI or GUI starts; one-shot commands print only their result. The TUI header repeats those same client lines. Both banners use the same four width layouts, plain-output rules, wrapping, box behavior, resize handling, and single-write console lock.

The service installer uses the detected system service manager when elevated. A non-elevated Linux install uses systemd --user, macOS uses a LaunchAgent, and Windows uses a Task Scheduler logon task. Linux with OpenRC, runit, s6, or SysVinit and BSD have no per-user service manager; the command prints the `--daemon` and administrator options without failing. `--service --uninstall` asks for confirmation before removing the service registration, configured data and configuration directories, cache, logs, backups, PID file, and any system service account created by the application; the binary remains installed. Actions on an installed system service check for an interactive supported elevation method and ask before re-executing with administrator privileges. Windows UAC is used only when an interactive desktop is available; without a console, a localized desktop dialog asks for consent. If Windows UAC fails in an interactive console, the command separately asks whether to try `runas`, then asks for the target account; Windows handles the credential prompt directly. If no method is available, the command reports that administrator access is required. Application containers stay in the foreground and do not create PID files.

Maintenance commands include backups, restore, update operations, server-mode changes, token administration, data export/deletion, and compliance reporting:

```sh
wordList --maintenance backup [FILENAME] [--include-ssl] [--include-data]
wordList --maintenance backup test [FILE]
wordList --maintenance email test [--to ADDRESS] [--dry-run]
wordList --maintenance restore FILE
wordList --maintenance update [check|yes|rollback|branch {stable,beta,devel}]
wordList --maintenance mode {production|development|debug}
wordList --maintenance setup
wordList --maintenance tor status|validate|restart|regenerate|vanity|import-keys
wordList --maintenance pgp generate|rotate|publish|export|import|delete
wordList --maintenance secret rotate {installation_secret|encryption_key}
wordList --maintenance security list [--status STATUS]
wordList --maintenance security show TRACKING_ID
wordList --maintenance security export TRACKING_ID [--output FILE]
wordList --maintenance security update TRACKING_ID [--status STATUS] [--comment TEXT] [--disclosure-date DATE] [--severity LEVEL]
wordList --maintenance token list
wordList --maintenance token revoke PREFIX [--yes]
wordList --maintenance data export --owner PREFIX [--output FILE]
wordList --maintenance data delete --owner PREFIX [--yes]
wordList --maintenance compliance report
wordList --maintenance scheduler list
wordList --maintenance scheduler show TASK_ID
wordList --maintenance scheduler run TASK_ID
wordList --maintenance scheduler enable TASK_ID
wordList --maintenance scheduler disable TASK_ID
wordList --maintenance scheduler history TASK_ID
wordList --update [check|yes|rollback|branch {stable,beta,devel}]
```

Token administration and data-subject commands require root or the configured operator token. `token list` displays eight-character token prefixes and metadata only; it never prints token values. Revoking a linked token requires typing its prefix, while revoking a primary token deletes its owner and all linked tokens. `--yes` skips these typed confirmations for scripts. Data export accepts a token prefix shown by `token list`, writes a new owner-only JSON file by default, and includes only owner metadata, token metadata, and the owner's resources. WordList stores no owner-owned resources or generated passphrases. Use `--output -` to write the export JSON to standard output. Data deletion removes the owner and tokens transactionally; this project has no resource rows to delete or anonymize. The compliance report contains effective standards and retention settings, aggregate counts, compliance event counts from the last 30 days, the latest full backup time, and active audit-chain integrity without personal data.

Scheduler list, detail, history, and state changes require root or the configured
server token. The list shows each task's human-readable name, status, schedule,
last-run timestamp and duration, next run, and enabled state. Running, enabling,
and disabling tasks use the same authorization and are recorded in the audit log.
A manual run uses the server's registered task implementation, configured timeout,
and persisted lock and history. Enable and disable update the file that supplies the task setting;
a running server applies the change when configuration reloads.

On Unix, `wordList --update yes` can update a system install from an elevated process or a user install when the running executable is a regular non-symlink file owned by the effective user and its directory is owner-writable. It never escalates privileges. Windows server updates require an elevated process. Scheduled system updates stage a checksum-verified binary, preserve the current executable beside it, and wait for the replacement server to pass local readiness within 60 seconds. Windows services consume a one-time update-attempt marker from the protected pending record because the Service Control Manager does not inherit the updater's environment. A later elevated start finalizes a ready replacement or restores the previous executable when readiness was not recorded. Manual rollback remains available with `wordList --update rollback` and the same privilege and installation-path access.

Server update help, progress, status, and validation messages use the resolved server language. Selection follows `--lang`, `server.i18n.default_language`, `LC_ALL`, `LANG`, then English. The `--maintenance update` alias uses the same messages and update behavior.

Restore requires root, a first-run empty database, or the service user's operator token, and always requires typed confirmation. Encrypted restore and verification read the password without echoing it; passwords are never accepted as command-line arguments.

Changing the server mode requires root or the service user's operator token. The command updates only `server.mode` in `server.yml`, preserves other node settings, and requires a service restart to take effect. Root changes print a warning because development diagnostics can expose additional information.

Security report maintenance requires root or the `wordList` service user with the operator token. `list` and `show` print metadata only. `export` writes the encrypted report payload to a new mode-`0600` file; use `--output -` to write it to standard output.

Tor status and validation work offline and print JSON. Restart, regeneration, vanity search, and key import use the running server's loopback-only control endpoints. Key replacement operations prompt before proceeding; `--yes` confirms them without prompting. See the [Tor guide](tor.md) for command options, key validation, and vanity search behavior.

The email test command requires root or operator-token authorization. Use `--dry-run` to validate and preview all embedded or custom templates without sending; invalid overrides are reported and make the command exit with status 65. A real test requires a ready SMTP relay and uses `server.notifications.email.reply_to` as its default recipient; pass `--to` to override it. Test sends are recorded in the audit log.

`security update` changes report status, researcher-safe comment, expected disclosure date, or severity. Statuses advance through `received`, `triaged`, `confirmed`, `patching`, and `disclosed`, or can move to `wont_fix`; a closed status cannot be reopened.

`wordList-cli` can generate a passphrase locally or use a configured WordList server for supported API commands.

```sh
wordList-cli passphrase [--words 6] [--separator -] [--capitalize=false]
wordList-cli --config staging --server https://example.test random --count 6
wordList-cli --server https://example.test words
wordList-cli --server https://example.test count
wordList-cli --server https://example.test stats
wordList-cli --server https://example.test letter a
wordList-cli --server https://example.test length 5
wordList-cli --server https://example.test list
wordList-cli --server https://example.test search QUERY
wordList-cli --server https://example.test --limit 20 green words
wordList-cli --server https://example.test dice CODE
wordList-cli --update check
wordList-cli --update yes
```

For the WordList search API, bare arguments are joined into a query. Search
options may appear before or after the terms: `--limit` accepts values from 1
to 1000, and `--mode` accepts `prefix` or `contains`.

| Option | Default | Description |
|---|---|---|
| `--words` | `6` | Number of words, from 1 to 20 |
| `--separator` | `-` | Separator, up to eight characters |
| `--capitalize` | `true` | Capitalize words; set `false` to preserve lowercase |
| `--server URL` | Checked `OfficialSite`, when embedded | Server URL; every candidate must pass `/api/autodiscover` for `wordList` |
| `--token TOKEN` | CLI config | Optional Bearer token |
| `--token-file FILE` | CLI config | Read a token from a user controlled file |
| `--lang CODE` | CLI config | Select a supported client language; unsupported codes fall back to English |
| `--output table|json|plain` | `table` | Format remote responses as readable tables/lists, indented JSON, or server plain text |
| `--color auto|on|off` | `auto` | ANSI color on a TTY; `NO_COLOR` always disables color and emoji, while `on` can enable color under `TERM=dumb` |
| `--debug[=BOOL]` | `false` | Append request method, redacted URL, attempt, and status to the private CLI log |
| `--update check|yes` | — | Check for a published client update or download, verify, replace, and restart with it |
| `--config FILE` | `cli.yml` | Select a YAML config by name, path, or path with `.yml`/`.yaml` extension |
| `--help`, `-h` | — | Show usage |
| `--version`, `-v` | — | Show version |
| `--shell completions [SHELL]` | shell from `$SHELL` | Print built-in completion definitions |
| `--shell init [SHELL]` | shell from `$SHELL` | Print a command to load completions in the current shell |

Both binaries print a parseable first version line, followed by build time formatted in the selected language and configured timezone, Go version, and target OS/architecture. When the CLI has a configured or explicitly selected server, `--version` also queries `/api/autodiscover` and prints the server URL, version, and major-version compatibility; an unavailable server leaves the local version output intact. The version command does not add color.

With no command, the client checks server candidates in this order: `--server`, `WORDLIST_SERVER_PRIMARY`, `DOMAIN` with optional `PORT`, `server.primary` in the selected config, then embedded `OfficialSite`. Each candidate must return `ok: true` and `data.name: "wordList"` from `/api/autodiscover`; explicitly supplied flag or environment candidates fail immediately when invalid, while configured and default candidates are skipped. `DOMAIN` may be a host or full URL; a host uses HTTPS, except `PORT=80` uses HTTP, and `DOMAIN`/`PORT` are never saved. When no candidate passes, an interactive CLI opens the setup wizard; non-interactive use exits with setup instructions and the URLs tried. Setup checks the same discovery identity before saving. If a token is supplied, it validates it with `/api/{api_version}/server/auth/check` and displays the returned token kind. The TUI confirms the connection before saving; the inline and GUI flows follow their save setting. It then opens the interactive Bubble Tea TUI in a terminal or the native GUI on a local display when built with the `gui` tag. `display.mode` accepts `auto`, `tui`, or `gui`; `tui.enabled` enables or disables the TUI. The default static CLI has no GUI dependencies. `make build` and `make release` also produce separate GUI-tagged desktop artifacts for Linux, macOS, and Windows (amd64 and arm64); these artifacts require the platform's dynamic loader and graphics runtime. The GUI provides a separate screen for each client command, including configurable prefix or contains search with an optional result limit.

The TUI and GUI command screens follow the CLI command order and include server statistics. Interactive passphrase, random, and search controls honor the same configured defaults as command mode. `stats` reads `/api/v1/stats`; `count` reads `/api/v1/count.txt` and requires a configured server in interactive modes. The optional native GUI uses logical-DIP initial and minimum window sizes; gogpu applies native monitor scaling to those dimensions, avoiding manual double-scaling. The dashboard adapts to physical display width with one column in compact windows and up to four columns on wide displays. Text follows the native user font scale, and command screens remain vertically scrollable so controls stay reachable in compact windows. GUI text fields expose accessible labels as well as localized placeholders; server API error messages remain intact in GUI dialogs, and dismissing an error restores focus to the control that opened it. The toolkit currently provides widget accessibility metadata but not native screen-reader adapters on all platforms; use CLI commands with `--output plain` for line-oriented screen-reader output. The full-screen TUI redraws the terminal and is not the screen-reader path. `tui.mouse` controls mouse event capture. `tui.unicode` enables Unicode borders only when the terminal is a TTY, `TERM` is not `dumb`, and Unix locale encoding or the Windows console output code page indicates UTF-8. `theme.mode` accepts `auto`, `dark`, or `light`; auto follows the native GUI system appearance and falls back to the dark default for TUI and CLI output. Existing `tui.theme` settings remain a fallback when `theme.mode` is omitted.

The CLI creates its user-scoped config, data, cache, and log directories on startup with mode `0700` on Unix. It creates `cli.log` with mode `0600`; credentials stay in `cli.yml`, also mode `0600`. Unix paths honor `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, and `XDG_STATE_HOME`; Windows uses `%APPDATA%` and `%LOCALAPPDATA%`. `--config staging` selects `staging.yml` (or an existing `staging.yaml`) under the config directory; absolute and `~/` paths are also supported. Server selection follows the checked candidate order above. A valid `--server` is saved only when the selected config has no valid primary URL; candidates from the environment and `OfficialSite` are not saved. Authentication priority is `--token`, `WORDLIST_TOKEN`, `TOKEN`, `auth.token`, then `--token-file` or `auth.token_file`. Environment tokens are never saved to `cli.yml`. A `--token` value is saved only after the selected server confirms it with HTTP 200 from `/api/{api_version}/server/auth/check`; an existing nonempty token is replaced only after that check returns HTTP 401 for it and HTTP 200 for the supplied token. An indeterminate check leaves the config unchanged, while the supplied token may still be used for the current command. Valid owner tokens use the `own_` prefix and 32 alphanumeric characters. Missing configuration is initialized with mode `0600` defaults. Client environment overrides are `WORDLIST_SERVER_PRIMARY`, `DOMAIN`, `PORT`, `WORDLIST_SERVER_TIMEOUT`, `WORDLIST_TOKEN`, `TOKEN`, `WORDLIST_OUTPUT_FORMAT`, `WORDLIST_OUTPUT_COLOR`, `WORDLIST_OUTPUT_EMOJI`, and `WORDLIST_DEBUG`; no other `WORDLIST_*` variable is mapped to a setting. `WORDLIST_SERVER_TIMEOUT` accepts a positive Go duration such as `30s`. Output settings live under `output.format`, `output.color`, `output.emoji`, `output.pager`, `output.quiet`, and `output.verbose`; the `WORDLIST_OUTPUT_EMOJI` variable may override `output.emoji`, while quiet and verbose are configured in `cli.yml` only. `NO_COLOR` disables all ANSI color and emoji even if flags or config request them. `output.color` accepts `auto` or any project boolean value; on a TTY, `on` enables ANSI color under `TERM=dumb` unless `NO_COLOR` is set, and `off` disables it. `output.pager` accepts `auto`, `always`, or `never`; long remote output uses `$PAGER` (default `less`) on an interactive terminal. `WORDLIST_DEBUG` overrides `debug`. `update.auto` is configured in `cli.yml`; when enabled, the client silently updates only in non-interactive runs, while interactive runs prompt unless `--update yes` is specified. Remote `table` and `json` output negotiate JSON, while `plain` requests server text. Public word-list responses are cached without credentials according to `cache.enabled`, `cache.ttl`, and `cache.max_size`; generated random results and passphrases are never cached. HTTPS is used when the configured server uses HTTPS.

`--color=on` forces ANSI color on a TTY, including under `TERM=dumb`, but never overrides a non-empty `NO_COLOR`; pipes and files remain plain. `--color=off` disables ANSI color. `auto` follows terminal detection. `--color` also accepts any truthy or falsey value from the project's Boolean Handling rules. `TERM=dumb` disables interactive GUI and TUI modes; command execution remains available, and first-run setup uses its inline prompts.

`logging.level` filters debug, info, warn, and error records. `logging.file` selects the log path; `logging.rotate` supports time and size policies such as `weekly,50MB`; and `logging.keep` accepts a file count, a duration such as `7d` or `4w`, `none`, or `forever`. Language selection follows `--lang`, `defaults.lang` in `cli.yml`, `LC_ALL`, `LANG`, then English. The client sends the selected language in `Accept-Language` on API requests, and `--help`, errors, update status, and setup prompts use the embedded locale files. Unsupported languages fall back to English.

The `server` config supports `api_version` (default `v1`), `timeout` (default `30s`), `retry` (default `3` retries), and `retry_delay` (default `1s`). `update.auto` defaults to false, with `check_interval: per_invocation`; the client follows the update channel served by the selected server and has no client-side channel setting. The client reads `/api/autodiscover` on startup when connected to a server and on `--update check`; it enforces `cli_min_version` before making further requests and verifies a downloaded binary against the published SHA-256 before staging an atomic replacement. The server must publish the current platform in `cli_versions` and serve `/api/{api_version}/cli/binaries/wordList-cli-{os}-{arch}` for updates to be available. The client retries transport failures, HTTP 408/429, and server errors; it uses the configured API version for versioned requests.

`defaults.lang` sets the language fallback (`auto` uses the system locale); `defaults.words`, `defaults.separator`, and `defaults.capitalize` set the defaults for `passphrase`; `defaults.count` sets the `random` result count; and `defaults.limit` and `defaults.mode` set search defaults for both `search` and bare-query search. No environment variables are mapped to command defaults; explicit command-line values have highest priority. Supported ranges are 1–20 words, up to 8 separator characters, 1–100 random results, and 1–1000 search results; search mode is `prefix` or `contains`. Language resolution follows `--lang`, `defaults.lang`, `LC_ALL`, `LANG`, then English.

The client accepts the project's stable SemVer, timestamped beta, and seven-character devel commit version formats. If the server's published client binary is below `cli_min_version`, the client refuses the update and reports that the server must publish a sufficiently new binary. Before downloading an update, the client verifies that its executable is a regular non-symlink file and that its installation directory is writable; it reports the executable path when replacement is not permitted. Windows process-restart failures are reported instead of being silently ignored.

Errors are written to standard error and use the documented exit codes: `0` success, `1` general error, `2` usage error, `65` invalid input, `66` resource not found, `69` connection error, `77` authentication or permission error, and `78` configuration error. In a non-interactive environment, starting without a command exits with usage code `2`; use `--help` to print usage.

Both binaries provide programmable completions for Bash, Zsh, Fish, and PowerShell. CLI completion candidates include its implemented commands, flags, shell names, and fixed flag values; they do not advertise unsupported quiet/verbose flags. `sh`, `dash`, and `ksh` support only the harmless `--shell init` no-op; requesting completions for those shells exits with usage code `2`. For example, load them for the current Bash session with `eval "$(wordList-cli --shell init bash)"`.
