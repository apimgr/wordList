# WordList

[![CI](https://github.com/apimgr/wordList/actions/workflows/ci.yml/badge.svg)](https://github.com/apimgr/wordList/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/apimgr/wordList)](https://github.com/apimgr/wordList/releases)
[![License](https://img.shields.io/github/license/apimgr/wordList)](LICENSE.md)
[![Documentation](https://readthedocs.org/projects/apimgr-wordlist/badge/?version=latest)](https://apimgr-wordlist.readthedocs.io/en/latest/)

## About

WordList serves the EFF Large Wordlist for Diceware passphrase generation. The Go server embeds all 7,776 words and provides a versioned REST API, GraphQL endpoint, server-rendered web interface, and companion `wordList-cli` binary.

## Features

- Generate cryptographically secure passphrases with `crypto/rand` (six words by default, one to 20 words).
- Look up dice codes, retrieve random words, search and browse the list, and read word-list statistics.
- Use the responsive web interface without an account, install it on supported devices, and open public pages offline.
- Generate passphrases from the homepage and view the result directly on the page.
- Call JSON or plain-text REST endpoints, or the GraphQL endpoint.
- Explore REST endpoints in the locally hosted Swagger UI and run GraphQL queries in GraphiQL; both follow the site theme.
- Connect MCP clients to the stateless Streamable HTTP endpoint using an owner bearer token.
- Host a Tor onion service when Tor is installed; enable Tor-routed outbound requests separately.
- Run an I2P eepsite, enabled by default in application containers and opt-in elsewhere.
- Use local ip-location-db country data with optional deny or allow country policy; updates run weekly and missing data fails open.
- Generate passphrases locally or from a configured server with `wordList-cli`.
- Run without runtime word-list downloads; the EFF data is embedded in the server binary.

## Production

### Release binaries

Download the server (`wordList`) and optional client (`wordList-cli`) for your operating system and CPU architecture from [GitHub Releases](https://github.com/apimgr/wordList/releases). Each release includes Linux, macOS, Windows, and FreeBSD builds for AMD64 and ARM64. Windows files end in `.exe`.

| Platform | Server artifact | Client artifact |
|---|---|---|
| Linux AMD64 | `wordList-linux-amd64` | `wordList-cli-linux-amd64` |
| Linux ARM64 | `wordList-linux-arm64` | `wordList-cli-linux-arm64` |
| macOS Intel | `wordList-darwin-amd64` | `wordList-cli-darwin-amd64` |
| macOS Apple Silicon | `wordList-darwin-arm64` | `wordList-cli-darwin-arm64` |
| Windows AMD64 | `wordList-windows-amd64.exe` | `wordList-cli-windows-amd64.exe` |
| Windows ARM64 | `wordList-windows-arm64.exe` | `wordList-cli-windows-arm64.exe` |
| FreeBSD AMD64 | `wordList-freebsd-amd64` | `wordList-cli-freebsd-amd64` |
| FreeBSD ARM64 | `wordList-freebsd-arm64` | `wordList-cli-freebsd-arm64` |

Verify downloaded files against the release's `sha256.txt` or `sha512.txt` before installing. On Unix, install the selected files in a directory on `PATH` and make them executable with `chmod 755`. On Windows, place the `.exe` files in a directory on `PATH`. The server creates its configuration on first start; see the configuration section below.

### Docker Compose

Review the port and persistent volume locations in `docker/docker-compose.yml`, then start the service:

```sh
docker compose -f docker/docker-compose.yml up -d
```

The default host mapping is `172.17.0.1:64580`; change it to suit the host network. The Compose service mounts configuration and application data and checks `/api/v1/server/healthz`.

The server includes service management commands for supported operating systems. Use `wordList --service --install` to install, enable, and start the service. A non-elevated Linux install uses systemd --user, macOS uses a LaunchAgent, and Windows uses a Task Scheduler logon task. Linux with OpenRC, runit, s6, or SysVinit and BSD have no per-user service manager; the command prints the `--daemon` and administrator options without failing. Unix system services use `/etc` and `/var`; Windows system services use `%ProgramData%`; user services keep data under the current user's configuration and data directories. Use `wordList --service start`, `stop`, `restart`, or `reload` to manage it; use `wordList --status` to inspect server health. Actions on an installed system service ask before attempting supported interactive elevation. Windows UAC requires an interactive desktop and uses a localized consent dialog without a console; after a UAC failure in an interactive console, the command separately asks whether to try `runas` and then prompts for the target account while Windows handles credentials. If elevation is unavailable, the command explains that administrator access is required. Use `wordList --service --disable` to stop and disable automatic startup. `--service --uninstall` prompts before removing the service registration, configured data and configuration directories, cache, logs, backups, PID file, and any system service account created by the application; the binary remains installed.

On the server host, operators can use `wordList --maintenance token list` to inspect owner-token prefixes and metadata without revealing credentials, then `wordList --maintenance data export --owner PREFIX` to create a mode-0600 JSON export or `wordList --maintenance data delete --owner PREFIX` to remove that owner and its tokens. Both primary-token revocation and data deletion require typed confirmation unless `--yes` is supplied. `wordList --maintenance compliance report` prints aggregate compliance settings, counts, recent event totals, latest backup time, and audit-chain status. These commands require root or the configured operator token; see the [CLI guide](docs/cli.md) for options and output details.

## Client

The companion client can generate locally or call a configured server:

```sh
wordList-cli passphrase --words 8
wordList-cli passphrase --words 6 --separator ' ' --capitalize=false
wordList-cli --server https://example.test stats
```

Use `wordList-cli --help` for available commands. Remote calls accept `--server` and `--token`; configure the primary server with `WORDLIST_SERVER_PRIMARY` or the client configuration file. Pass `--capitalize=false` to keep generated words lowercase. Do not place an operator token in a shared or automated client configuration.

The optional native GUI artifact follows the operating system's light/dark appearance, uses logical-DIP window dimensions with native monitor scaling, and provides scrollable, resizable screens. Its command dashboard uses one column in compact windows and up to four columns on wide displays; text respects the native user font scale. Error dialogs return keyboard focus to the control that opened them. Its toolkit exposes widget labels but does not yet provide native screen-reader adapters on every supported desktop platform; use CLI commands with `--output plain` for screen-reader output. See the [CLI guide](docs/cli.md) for setup, configuration, completions, and update behavior.

## Configuration

On first start, the server creates `server.yml` and a restricted `secrets.yml` in the platform-specific configuration directory. The generated operator token is printed once after the startup banner; later starts print no token line. The masked token appears only in the admin panel and `--maintenance token` output. If an existing `secrets.yml` cannot be parsed, it is left unchanged, secrets are unavailable, and health reports `secrets_unreadable` until the file is repaired. There is no web-based server configuration interface.

| Setting | Default | Purpose |
|---|---|---|
| `server.address` | `[::]` | Dual-stack listen address |
| `server.port` | random `64000`–`64999` (`80` in an application container) | Listen port; `PORT` overrides it |
| `server.baseurl` | `/` | Optional URL path prefix |
| `server.url_detection.*` | learning enabled | Learn wildcard domains from trusted proxy headers with live CORS updates |
| `server.mode` | `production` | Application mode |
| `server.update.branch` | `stable` | Scheduled release channel (`stable`, `beta`, or `devel`) |
| `server.update.auto_install` | `false` | Stage eligible releases for elevated non-Windows services |
| `server.update.defer_days` | `0` | Minimum release age before scheduled update checks notify or stage it |
| `server.scheduler.timezone` | `America/New_York` | Timezone for built-in scheduled tasks |
| `server.scheduler.tasks.update_check.schedule` | `0 6 * * *` | Daily eligible release check; operator notification is once per version |
| `server.scheduler.tasks.{task}.timeout` | `1h` | Maximum scheduled or manual task run duration |
| `server.geoip.deny_countries` / `allow_countries` | `[]` / `[]` | Optional ISO alpha-2 country policy; GeoIP is always active, `allow_countries` takes precedence, and IP allowlist entries bypass country policy |
| `server.geoip.unknown_behavior` / `tor_behavior` | `allow` / `allow` | Keep unknown-location and detected Tor requests allowed unless explicitly set to `deny` |
| `server.geoip.presets` | `{}` | Operator-authored reusable country-code lists; never applied automatically |
| `server.geoip.content_restrictions` | `{}` | Empty-by-default country, unknown, or Tor restrictions for declared stable content IDs |
| `server.security.allowlist` / `blocked_ips` | `[]` / `[]` | IP addresses or CIDRs allowed to bypass IP policy, and static client blocks |
| `server.security.blocklists.enabled` | `true` | Master switch for FireHOL and configured HTTPS IP/domain sources; when enabled, missing sources load at startup and refresh daily |
| `server.metrics.enabled` | `true` | Enable internal authenticated Prometheus, Grafana, and Loki monitoring endpoints |
| `server.healthz.root.enabled` | `false` | Optional direct `/healthz` alias for `/server/healthz` |
| `server.rate_limit.read.requests` / `write.requests` / `health.requests` | `120` / `10` / `120` per minute | Always-on per-client request limits; counters persist in the configured database |
| `server.rate_limit.auth_failures` | `5` per IP, `20` per existing token prefix, `1000` global per 15 minutes | Failed credentials only spend prefix/global budgets; a valid token remains accepted |
| `server.tokens.max_linked` | `25` | Active linked-token limit per owner |
| `server.tokens.cookie_max_age` | `1y` | Sliding owner-cookie lifetime |
| `server.tokens.idle_purge_days` | `0` | Idle owner purge delay; zero disables it |
| `server.i18n.default_language` | `en` | Default locale for pages and operator notices; security-report emails use the request locale stored with the report |

The server reads `server.yml` and optional overrides from byte-wise sorted `server.d/*.yml` and `server.d/*.yaml` drop-ins. Any setting may be placed in either location from its configuration directory. In containers, `CONFIG_DIR` and `DATA_DIR` select configuration and data locations. In development mode, `DOMAIN=localhost` remains an allowed origin but is skipped when choosing the FQDN; resolution continues with the next valid domain or source. See the [configuration guide](docs/configuration.md) for current settings and the [database guide](docs/database.md) for SQLite, libSQL, PostgreSQL, MySQL/MariaDB, MSSQL, and local SQLite mirrors for remote databases.

When Tor is installed, the server can host a v3 onion service. Tor status and key maintenance are available through local CLI commands; see the [Tor guide](docs/tor.md).

The server can also host an I2P eepsite through a dedicated `i2pd` process or
an existing SAM bridge. It is enabled by default in application containers
and opt-in elsewhere; see the [I2P guide](docs/i2p.md).

## API

The canonical REST API base is `/api/v1` by default; set `server.api_version: v2` to serve `/api/v2` instead. Public word-list and passphrase routes do not require a token. The primary owner token has `global` scope; linked tokens use immutable `read` or `read-write` scope (default `read-write`). Owner-token management routes require the primary bearer token; browser cookies are ignored by API routes. See the [API guide](docs/api.md) for token scope details.

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/homepage` | Return the validated homepage data rendered at `/` |
| `GET /api/v1/passphrase[/{count}]` | Generate a secure passphrase |
| `GET /api/v1/random[/{count}]` | Return random words |
| `GET /api/v1/search/{query}` | Search by prefix or substring |
| `GET /api/v1/words` | Browse the word list with pagination |
| `GET /api/v1/dice/{code}` | Resolve a dice code |
| `GET /api/v1/letters[/{letter}]` | List starting letters or matching words |
| `GET /api/v1/lengths/{length}` | List words of a selected length |
| `GET /api/v1/stats`, `/count` | Read word-list statistics |
| `GET /api/v1/server/healthz` | Read service health; database or word-list failures return `503` with public-safe check values |
| `GET /healthz` | Optional same-handler health alias when `server.healthz.root.enabled` is true |
| `GET /api/v1/server/auth/check` | Validate a bearer token and return its kind without echoing the token |
| `GET /api/autodiscover` | Discover the current API version, configured and trusted-proxy-learned public origins, minimum CLI version, and opt-in onion/I2P addresses; Tor and I2P requests receive no public origins and only their matching exposed address |
| `GET /api/v1/server/swagger` | Retrieve the OpenAPI document |
| `GET /api/v1/server/help/mcp` | Read request-resolved MCP connection details and the live tool list |
| `GET, POST /api/v1/server/graphql` | Run a read-only GraphQL query |
| `POST /api/v1/server/mcp` | Use explicitly eligible, non-sensitive API reads as authenticated MCP tools |
| `POST /api/v1/server/preferences/tokens/primary` | Issue an owner token |

Append `.txt` to the supported word-list and passphrase routes for plain-text responses. Passphrase endpoints accept `separator` (up to eight characters) and `capitalize=false`. JSON errors use the documented `ok`, `error`, and `message` fields.

```sh
export SERVER_URL='https://your-public-host.example'
curl -q -LSsf "$SERVER_URL/api/v1/passphrase/8"
curl -q -LSsf "$SERVER_URL/api/v1/dice/11111"
curl -q -LSsf "$SERVER_URL/api/v1/words?page=1&limit=100"
```

The GraphQL endpoint is `/api/v1/server/graphql`; its generated schema maps each eligible public OpenAPI GET operation to a read-only query field. Authenticated, internal, binary, document, transport, stateful, personalized, cookie-writing, and redirect-only reads are excluded. The schema supports introspection and applies query-size, field-count, and nesting-depth limits. Consult the [API guide](docs/api.md) for details and examples.

The MCP endpoint is `/api/v1/server/mcp` (also `/api/mcp` and `/mcp`). It requires a bearer token and MCP protocol version `2026-07-28`. Create a linked token for each MCP client. Its tools are marked in the shared OpenAPI route definitions; sensitive passphrase generation, contact submission, token management, and preference operations are excluded. See the [API guide](docs/api.md) for connection details.

## Other

The browser interface includes passphrase generation, search, About and Help pages, the configured privacy policy and DPO contact, terms, contact and security pages, preferences, and owner-token management. Forms use native HTML behavior without JavaScript, and text-oriented browsers receive a dedicated no-script layout. Non-interactive HTTP tools such as curl receive readable text for frontend pages by default; an explicit HTML request keeps the HTML page. The first-visit consent banner works without JavaScript; when data sales are enabled, the privacy page offers a CSRF-protected CCPA opt-out. Privacy-policy deployment facts and consent copy are configured under `server.privacy`. Optional analytics providers are configured under `server.tracking` and load only after analytics consent; tracking is omitted for text-browser, Tor, and I2P requests, and generated provider code is served from `/server/tracking.js`. See the [configuration guide](docs/configuration.md). Onion responses use `server.tor.contact_email` when configured and never fall back to clearnet contact addresses. Confirmed abuse, DMCA, and privacy submissions are emailed when SMTP is ready. Confirmed security reports are encrypted at rest; when SMTP is ready, the configured security recipient receives the encrypted report and an empty security recipient falls back to a summary-only admin email.

The embedded locale set includes English, Spanish, French, German, Italian, and Arabic. Arabic uses right-to-left layout. See the [translation guide](docs/translating.md).

The word data is the [EFF Large Wordlist](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt).

## Development

Development instructions are for contributors.

Go builds and tests run in the `casjaysdev/go:latest` container through the Makefile. Docker is required.

```sh
make help
make build
make test
make test LIBSQL_TESTS=1
make release
make docker
make clean
./tests/e2e.sh
```

The Makefile exposes only the six project targets specified in AI.md. `make build` creates debug binaries for the host and configured platform matrix in `$PROJECT_TMP_DIR/go/bin`; `make test` runs Go, shell, and vulnerability checks, Go tests with coverage enforcement, and basic binary/API checks; `make test LIBSQL_TESTS=1` also checks remote-driver persistence against a disposable local sqld container; `make release` creates production binaries and checksums in `$PROJECT_TMP_DIR/go/release`; and `make docker` builds and loads the host-platform image locally, then verifies its command set and Tor health without publishing it. Run `./tests/e2e.sh` on demand for the isolated SSR, no-JavaScript, and browser flows. Read [Development](docs/development.md) before contributing.

## Disclaimer

This software is provided "as is" without warranty of any kind. Use it at your own risk.

- **No warranty:** The authors are not responsible for damages, data loss, or other issues arising from use of this software.
- **No professional advice:** This software does not provide legal, financial, medical, or other professional advice.
- **Third-party services:** The terms of connected external services apply separately.
- **Security:** No software can be guaranteed free of vulnerabilities.
- **Production use:** Evaluate the software and its configuration before deploying it in production.

By using this software, you acknowledge that you have read and understood this disclaimer.

## License

See [LICENSE.md](LICENSE.md) for the project license. The EFF word-list source has its own attribution and licensing terms.
