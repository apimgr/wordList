# Configuration

## Files

`{config_dir}` defaults to `~/.config/apimgr/wordList` for a regular Unix user (or `$XDG_CONFIG_HOME/apimgr/wordList` when set), `/etc/apimgr/wordList` for an elevated Linux process, `/usr/local/etc/apimgr/wordList` for an elevated BSD process, `~/Library/Application Support/apimgr/wordList` for a regular macOS user, `/Library/Application Support/apimgr/wordList` for an elevated macOS process, `%APPDATA%\apimgr\wordList` for a Windows user, `%ProgramData%\apimgr\wordList\config` for an elevated Windows process, and `/config/wordList` in the application container. `CONFIG_DIR` or `--config` selects another directory.

| Path | Purpose |
|---|---|
| `{config_dir}/server.yml` | Base configuration; created on first run. |
| `{config_dir}/server.d/*.yml` and `*.yaml` | Optional overrides in byte-wise filename order. Only regular files are loaded. Hidden files, backups (`*.bak`, `*~`, `*.orig`), other extensions, and subdirectories are ignored; symlinks are followed only when their target remains inside `server.d/`. |
| `{config_dir}/secrets.yml` | One credentials file. |

A fresh installation creates `server.yml` and `secrets.yml`; it does not create drop-ins. Any setting may be stored in `server.yml` or a drop-in. Maps merge recursively; scalar and list values replace the lower layer. `server.yml`, `secrets.yml`, and drop-ins use mode `0600`; `server.d/` uses `0700`. Safe existing read-only files are used with a warning; group/world-writable files that cannot be secured are refused. The server creates an `adm_` operator token in `secrets.yml` on first run and prints it once to the startup console. An unreadable secrets file is preserved, secrets remain unavailable, operator authentication fails closed, and health reports `secrets_unreadable` until repair and reload or restart. No web-based configuration interface is provided.

## Precedence

The effective order, lowest to highest, is built-in defaults → `server.yml` → `server.d/` files in byte-wise filename order → `secrets.yml` → every-start environment variables → command-line flags. A higher layer replaces a lower value for the same key. For example, if `server.yml` sets `server.port: 8080`, `server.d/20-network.yml` sets `server.port: 8081`, and `PORT=8082`, the effective port is `8082`; a `--port 8083` flag wins over all three.

## Application mode and debug

Mode precedence is `--mode` → `MODE` → `server.mode` → `production`. The supported modes are `production`, `development`, and `debug` (`prod`, `dev`, and `devel` are accepted shortcuts). An invalid environment or file value is ignored with a warning, and the next lower source applies.

Debug is independent of mode. Its precedence is `--debug` → non-empty `DEBUG` → the mode default → `false`. Selecting `debug` mode defaults the debug flag to enabled; `DEBUG=false` or `--debug=false` disables it. An empty `DEBUG` is treated as unset. Debug endpoints require the operator bearer token, and errors never include stack traces in HTTP responses.

## Boolean values

Configuration booleans accept these case-insensitive values:

| True | False |
|---|---|
| `1`, `y`, `t`, `yes`, `true`, `on`, `ok`, `enable`, `enabled`, `yep`, `yup`, `yeah`, `aye`, `si`, `oui`, `da`, `hai`, `affirmative`, `accept`, `allow`, `grant`, `sure`, `totally` | `0`, `n`, `f`, `no`, `false`, `off`, `disable`, `disabled`, `nope`, `nah`, `nay`, `nein`, `non`, `niet`, `iie`, `lie`, `negative`, `reject`, `block`, `revoke`, `deny`, `never`, `noway` |

An empty value uses the next lower configuration layer. An invalid configuration value produces one warning and is ignored. Invalid boolean values in API or form requests are validation errors.

## Missing, empty and invalid values

A missing or `null` value does not set a key. An empty or invalid value falls through to the next lower layer unless the key's definition below explicitly assigns meaning to empty. Invalid values produce one warning naming the file, line, and key. Malformed files contribute no values at startup; on reload, their last good values remain active.

| Key | Meaning of an explicit empty value |
|---|---|
| Optional string settings documented with an empty default, including branding text, SEO metadata, optional URLs, contact addresses, and credentials | Clear the value in that layer; a lower layer supplies it if present, otherwise the feature or optional value is unset. |
| `server.security.allowlist`, `server.security.blocked_ips`, GeoIP policy lists, and optional source lists | An empty list contributes no entries; lower-layer list values are replaced according to the list merge rule. |
| `server.geoip.content_restrictions` and other optional maps | An empty map contributes no entries; lower-layer map values are merged by key. |
| `server.ssl.letsencrypt.domains` | An empty list derives the certificate names from the resolved FQDN followed by publicly resolvable comma-separated `DOMAIN` values. An explicit list replaces that derived list; changes apply at the next issuance or renewal without a restart. |
| `server.logs.audit.group` | Empty means no group is selected. |
| `server.geoip.allow_countries` / `server.geoip.deny_countries` | Empty means there is no exclusive allowlist / no country is denied. |
| `server.tor.contact_email` | Empty means no contact email is published and does not fall back to clearnet configuration. |
| `server.cache.url` | Empty selects the individual `server.cache.host`, `port`, `username`, `password`, and `db` settings. |
| `server.pages.help.content` | Empty selects the built-in help content. |
| `server.branding.logo` / `server.branding.favicon` | Empty selects the embedded default image. |
| `server.branding.canonical_url` | Empty derives the canonical URL from the request origin. |
| `server.update.cli_min_version` | Empty disables the CLI minimum-version requirement. |

## Where changes are saved

A server-generated change, first-run value, or supported CLI change is written to the file currently supplying that key. If only the built-in default supplies it, the server writes to `server.yml`. Credentials are written to `secrets.yml`. The update changes only the selected key, preserving neighboring values, comments, and key order, and replaces the file atomically. A read-only source is refused with an error naming the file. Settings are never split or moved between configuration files; only credentials belong in `secrets.yml`.

## Environment variables

The server has no generic `{PROJECT_NAME}_SECTION_KEY` setting mapping. The environment interface is limited to the tables below. Init-only variables are read only on the first run to seed configuration, then ignored.

### Every start

| Variable | Effect |
|---|---|
| `NO_COLOR`, `TERM` | Control terminal color and interactive mode behavior. |
| `DOMAIN` | Comma-separated public hostnames for URL and host resolution. |
| `PORT`, `LISTEN`, `MODE`, `DEBUG`, `PID_FILE`, `TZ` | Listener, run mode, debug setting, PID path, and timezone. Matching command-line flags take precedence. |
| `CONFIG_DIR`, `DATA_DIR`, `LOG_DIR`, `DATABASE_DIR`, `BACKUP_DIR`, `CACHE_DIR` | Directory locations; matching directory flags take precedence where supported. |

### First run only

| Variable | Seeds |
|---|---|
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | `server.branding.title` and `server.branding.tagline`. |
| `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN`, `DATABASE_DRIVER`, `DATABASE_URL` | First-run database connection settings. `DATABASE_URL` takes precedence; `DATABASE_DRIVER` is a deprecated alias of `DB_TYPE`. Separate settings seed SQLite/libSQL or PostgreSQL, MySQL/MariaDB, and MSSQL connection URLs. `DB_TOKEN` seeds the libSQL token in `secrets.yml`. |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD`, `CACHE_URL` | First-run cache settings. `CACHE_URL` takes precedence; passwords are stored in `secrets.yml`. |
| `I2P_ENABLED` | `server.i2p.enabled`; the `--i2p` flag remains a per-invocation override. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | SMTP settings in the effective configuration file. |
| `SMTP_PASSWORD` | `server.notifications.email.smtp.password` in `secrets.yml`. |

Command-scoped variables are documented with their commands: backup password variables are read only by restore and backup verification; `WORDLIST_OUTPUT_COLOR` and `WORDLIST_OUTPUT_EMOJI` control terminal output for their respective binaries. The client-specific environment list is in the [CLI reference](cli.md).

## Upgrading

When `yaml.d/` exists and `server.d/` does not, startup renames the old directory once. If both exist, `server.d/` wins; on a read-only config directory, the old directory is read in place. Legacy configuration keys are renamed in place in the file where they occur, with a `.bak` copy before modification. Existing comments, ordering, and unrelated settings are preserved.

## Reference

| YAML key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.port` | string | random `64000`–`64999` (`80` in an application container) | Yes | Listen port
| `server.address` | string | `[::]` | Yes | Dual-stack listen address
| `server.pidfile` | boolean | `true` | Yes | Write a PID file outside application containers; `--pid` selects its path
| `server.daemonize` | boolean | `false` | Yes | Detach manual starts; service managers and application containers always keep the server in the foreground
| `server.fqdn` | string | empty | No | First-run detected hostname recorded for operator reference; URL construction does not use it
| `server.baseurl` | string | `/` | No | Optional path prefix for deployments mounted below a host root
| `server.url_detection.learning` | boolean | `true` | No | Learn public domain patterns from trusted proxy headers
| `server.url_detection.min_samples` | integer | `3` | No | Observations required before inferring a wildcard domain
| `server.url_detection.sample_window` | duration | `5m` | No | Observation window for domain learning
| `server.url_detection.log_changes` | boolean | `true` | No | Log inferred domain-pattern changes without request data
| `server.url_detection.live_reload` | boolean | `true` | No | Apply learned domains and CORS origins without restart
| `server.trusted_proxies.additional` | string | empty | No | Additional proxy IPs, CIDRs, or DNS names allowed to supply forwarded headers; DNS names refresh every five minutes
| `server.trusted_proxies.client_ip_header` | string | `auto` | No | Trusted-proxy client address header; auto resolves a right-to-left proxy chain
| `server.mode` | string | `production` | No | Application mode; `--maintenance mode` writes this setting to `server.yml`
| `server.api_version` | string | `v1` | No | Canonical API prefix; accepts `v1` or `v2`
| `server.branding.title` | string | `wordList` | No | Public application title
| `server.branding.tagline` | string | empty | No | Optional public application tagline
| `server.branding.description` | string | empty | No | Optional public description; SEO falls back to the tagline and page lead
| `server.branding.logo` | string | empty | No | Local asset, `data:` image, or HTTPS source for the public logo; invalid images use the embedded default
| `server.branding.favicon` | string | empty | No | Local asset, `data:` image, or HTTPS source for generated icon sizes; invalid images use the embedded default
| `server.seo.keywords` | string | empty | No | Comma-separated keywords emitted on public pages
| `server.seo.author` | string | empty | No | Author metadata
| `server.seo.canonical` | string | empty | No | HTTPS origin and optional base path for canonical page URLs
| `server.seo.title_separator` | string | ` - ` | No | Separator between application title and tagline in the document title; maximum eight characters
| `server.seo.noindex` | boolean | `false` | No | Mark every route `noindex,nofollow`; public route indexing otherwise fails closed
| `server.seo.opengraph.enabled` | boolean | `true` | No | Emit OpenGraph metadata
| `server.seo.opengraph.type` | string | `website` | No | OpenGraph object type
| `server.seo.opengraph.site_name` | string | empty | No | OpenGraph site name; falls back to the application title
| `server.seo.twitter.enabled` | boolean | `true` | No | Emit Twitter card metadata
| `server.seo.twitter.card` | string | `summary_large_image` | No | Twitter card layout
| `server.seo.twitter.creator` | string | empty | No | Twitter creator account
| `server.seo.meta_tags` | map | empty | No | Up to 20 extra validated `name` metadata entries
| `server.seo.verification.google` | string | empty | No | Google site verification token
| `server.seo.verification.bing` | string | empty | No | Bing site verification token
| `server.seo.verification.yandex` | string | empty | No | Yandex site verification token
| `server.seo.verification.baidu` | string | empty | No | Baidu site verification token
| `server.seo.verification.pinterest` | string | empty | No | Pinterest site verification token
| `server.seo.verification.facebook` | string | empty | No | Facebook domain verification token
| `server.seo.verification.custom` | list | `[]` | No | Additional validated verification metadata entries
| `server.seo.sitemap.max_urls` | integer | `50000` | No | Maximum URLs emitted in one sitemap response
| `server.seo.sitemap.include_images` | boolean | `false` | No | Include image URLs when public resources have image metadata
| `server.seo.feed.max_items` | integer | `50` | No | Maximum public entries per feed (range 1–200)
| `server.seo.feed.title` | string | application title | No | Optional Atom/RSS channel title
| `web.ui.theme` | string | `dark` | No | Default visitor theme (`dark`, `light`, or `auto`)
| `web.ui.accent` | string | empty | No | Optional accessible `#RRGGBB` accent, emitted with theme-specific contrast adjustments in generated runtime CSS
| `server.notifications.webui.position` | string | `top-right` | No | Toast corner (`top-right`, `top-left`, `bottom-right`, or `bottom-left`)
| `server.notifications.webui.duration` | integer | `3` | No | Success/info and warning toast timeouts; zero keeps that toast visible until dismissed
| `server.notifications.webui.warning_duration` | integer | `5` seconds | No | Success/info and warning toast timeouts; zero keeps that toast visible until dismissed
| `server.update.branch` | string | `stable` | No | Release channel for server update checks (`stable`, `beta`, or `devel`)
| `server.update.auto_install` | boolean | `false` | No | Whether the scheduled update task stages eligible releases
| `server.update.defer_days` | integer | `0` | No | Days an update must be published before scheduled checks consider it
| `server.update.cli_min_version` | string | empty | No | Minimum CLI version accepted by server autodiscovery
| `server.backup.retention.max_backups` | integer | `1` | No | Daily full backups to retain; valid range is 1–365
| `server.backup.retention.keep_weekly` | integer | `0` | No | Full backups from Sundays to retain after yearly and monthly slots; zero disables weekly retention
| `server.backup.retention.keep_monthly` | integer | `0` | No | Full backups from the first of each month to retain after yearly slots; each full backup fills one priority category only
| `server.backup.retention.keep_yearly` | integer | `0` | No | Full backups from January 1 to retain first; zero disables yearly retention
| `server.backup.retention.max_total_size` | string | `10%` | No | Optional hard cap for backup storage
| `server.backup.disk_threshold` | integer | `90` | No | Maximum backup-volume usage percentage before scheduled backup is skipped
| `server.restore.max_archive_size` | string | `1G` | No | Maximum compressed archive size accepted by restore and verification
| `server.restore.max_expanded_size` | string | `4G` | No | Maximum combined expanded archive size
| `server.restore.max_files` | integer | `10000` | No | Maximum number of files in a restored archive
| `server.restore.max_file_size` | string | `512M` | No | Maximum size of an individual restored file
| `server.restore.max_ratio` | integer | `100` | No | Maximum expanded-to-compressed ratio
| `server.scheduler.timezone` | string | `America/New_York` | No | IANA timezone for scheduled task times
| `server.scheduler.catch_up_window` | duration | `1h` | No | Maximum age of a missed scheduled run that is replayed at startup
| `server.scheduler.tasks.{task}.timeout` | duration | `1h` | No | Maximum duration of a scheduled or CLI task run; the persisted lock lease is at least 10 minutes and otherwise twice this value
| `server.scheduler.tasks.health_probe.schedule` | string | `@every 30s` | No | Refresh cached core health probes; this task cannot be disabled
| `server.scheduler.tasks.healthcheck_self.schedule` | string | `@every 5m` | No | Run the end-to-end self-health check; this task cannot be disabled
| `server.scheduler.tasks.database_check.schedule` | string | `@every 1m` | No | Probe the database read and write handles using bounded read-only queries
| `server.scheduler.tasks.public_ip_refresh.schedule` | string | `@every 12h` | No | Cache interface-derived public IPv6 and IPv4 fallback addresses at startup and on this schedule
| `server.scheduler.tasks.public_ip_refresh.enabled` | boolean | `true` | No | Cache interface-derived public IPv6 and IPv4 fallback addresses at startup and on this schedule
| `server.scheduler.tasks.ip_block_cleanup.schedule` | string | `@every 1m` | No | Expire temporary IP blocks and rotate logs; both tasks cannot be disabled, and log rotation uses UTC
| `server.scheduler.tasks.log_rotation.schedule` | string | `0 0 * * *` | No | Expire temporary IP blocks and rotate logs; both tasks cannot be disabled, and log rotation uses UTC
| `server.scheduler.tasks.ssl_renewal.schedule` | string | `0 3 * * *` | No | Required certificate, security-data, token, and keyserver maintenance tasks; these tasks cannot be disabled
| `server.scheduler.tasks.security_cleanup.schedule` | string | `30 3 * * *` | No | Required certificate, security-data, token, and keyserver maintenance tasks; these tasks cannot be disabled
| `server.scheduler.tasks.token_cleanup.schedule` | string | `@every 15m` | No | Required certificate, security-data, token, and keyserver maintenance tasks; these tasks cannot be disabled
| `server.scheduler.tasks.keyserver_retry.schedule` | string | `@every 15m` | No | Required certificate, security-data, token, and keyserver maintenance tasks; these tasks cannot be disabled
| `server.scheduler.tasks.tor_health.schedule` | string | `@every 10m` | No | Check and recover enabled Tor and I2P services; each task is registered only when its service is active and cannot then be disabled
| `server.scheduler.tasks.i2p_health.schedule` | string | `@every 10m` | No | Check and recover enabled Tor and I2P services; each task is registered only when its service is active and cannot then be disabled
| `server.database.driver` | string | `sqlite` | Yes | Database driver; accepts SQLite, libSQL/Turso, PostgreSQL, MySQL/MariaDB, and MSSQL aliases
| `server.database.url` | string | empty | Yes | Optional SQLite path or supported remote database connection URL; the URL scheme selects the driver
| `server.database.token` | string | empty | Yes | Separate libSQL auth token, stored in `secrets.yml`
| `server.database.cache.path` | string | `{data_dir}/db/cache.db` | Yes | Owner-only SQLite cache file path
| `server.database.cache.sync_interval` | duration | `30s` | Yes | Background full reconciliation interval for cached tables
| `server.database.cache.max_age` | duration | `1h` | Yes | Maximum cache age while remote is reachable; older tables are read remotely
| `server.cache.type` | string | `memory` | Yes | Optional shared cache type: `none`, `memory`, `valkey`, or `redis`; memory is the default and never stores rate-limit counters
| `server.cache.url` | string | empty | Yes | Optional `valkey://`, `valkeys://`, `redis://`, `rediss://`, or absolute local `unix://` socket URL (`unix:///run/valkey/valkey.sock?db=0`); credentials are stored in `secrets.yml`, and the URL scheme selects the cache type. Unix sockets use the Valkey-compatible protocol without TLS
| `server.cache.host` | string | `localhost` | Depends on key | Individual connection settings used only when `server.cache.url` is empty. A Unix socket host uses `unix:///absolute/path`; username, password, and database index remain separate fields, the port is unused, and TLS is disabled for the socket. Passwords belong in `secrets.yml` or an environment reference
| `server.cache.port` | integer | `6379` | Depends on key | Individual connection settings used only when `server.cache.url` is empty; passwords belong in `secrets.yml` or an environment reference
| `server.cache.username` | string | empty | Depends on key | Individual connection settings used only when `server.cache.url` is empty; passwords belong in `secrets.yml` or an environment reference
| `server.cache.password` | string | empty | Depends on key | Individual connection settings used only when `server.cache.url` is empty; passwords belong in `secrets.yml` or an environment reference
| `server.cache.db` | integer | `0` | Depends on key | Individual connection settings used only when `server.cache.url` is empty; passwords belong in `secrets.yml` or an environment reference
| `server.cache.tls` | boolean | `false` | Depends on key | Enable TLS for field-based connections and control server-certificate verification
| `server.cache.tls_skip_verify` | boolean | `true` | Depends on key | Enable TLS for field-based connections and control server-certificate verification
| `server.cache.tls_ca` | string | empty | Depends on key | Optional CA and client certificate files inside `{config_dir}/ssl/`; include them in backups
| `server.cache.tls_cert` | string | empty | Depends on key | Optional CA and client certificate files inside `{config_dir}/ssl/`; include them in backups
| `server.cache.tls_key` | string | empty | Depends on key | Optional CA and client certificate files inside `{config_dir}/ssl/`; include them in backups
| `server.cache.pool_size` | integer | `10` | Depends on key | External cache connection-pool sizing and operation timeout
| `server.cache.min_idle` | integer | `2` | Depends on key | External cache connection-pool sizing and operation timeout
| `server.cache.timeout` | duration | `5s` | Depends on key | External cache connection-pool sizing and operation timeout
| `server.cache.prefix` | string | `wordList:` | Depends on key | Prefix shared-cache keys; rate-limit counters retain at least two configured windows
| `server.cache.ttl` | duration | `1h` | Depends on key | Prefix shared-cache keys; rate-limit counters retain at least two configured windows
| `server.ssl.enabled` | boolean | `false` | Yes | Enable the HTTPS listener
| `server.ssl.cert` | string | empty | Yes | Optional manual certificate and private-key paths; empty enables automatic certificate discovery
| `server.ssl.key` | string | empty | Yes | Optional manual certificate and private-key paths; empty enables automatic certificate discovery
| `server.ssl.min_version` | string | `TLS1.2` | Yes | Minimum TLS protocol version (`TLS1.2` or `TLS1.3`)
| `server.ssl.letsencrypt.enabled` | boolean | `false` | No | Enable managed ACME certificate issuance and renewal
| `server.ssl.letsencrypt.email` | string | empty | No | Contact address registered with the ACME account
| `server.ssl.letsencrypt.challenge` | string | `http-01` | No | ACME challenge (`http-01`, `tls-alpn-01`, or `dns-01`)
| `server.ssl.letsencrypt.staging` | boolean | `false` | No | Use the ACME staging endpoint
| `server.ssl.letsencrypt.domains` | list | `[]` | No | Certificate names in primary-first order; empty derives the resolved FQDN plus publicly resolvable `DOMAIN` values
| `server.ssl.letsencrypt.dns_provider` | string | empty | No | Lego DNS provider name for `dns-01`
| `server.ssl.letsencrypt.dns_credentials` | map | `{}` | No | DNS provider credentials, stored in `secrets.yml`
| `server.scheduler.tasks.notification_queue.schedule` | string | `@every 1m` | No | Process bounded batches of durable admin webhook deliveries and retries
| `server.scheduler.tasks.update_check.schedule` | string | `0 6 * * *` | No | Check the configured release channel daily; notify operators once per eligible version
| `server.notifications.database_error.enabled` | boolean | `true` | No | Enable alerts after consecutive failed database probes
| `server.notifications.database_error.failures` | integer | `3` | No | Consecutive failed probes before the first database alert
| `server.notifications.database_error.repeat` | duration | `24h` | No | Minimum interval between repeated alerts while probes continue to fail
| `server.scheduler.tasks.disk_check.schedule` | string | `@every 5m` | No | Check the data, log, and backup filesystems once per volume and notify on low space
| `server.notifications.disk_low.enabled` | boolean | `true` | No | Enable low disk checks, warning logs, and ready-relay email delivery together
| `server.notifications.disk_low.threshold_percent` | integer | `85` | No | Used-space percentage that triggers a low-disk notification
| `server.notifications.disk_low.repeat` | duration | `24h` | No | Minimum interval between repeated warnings for a volume that remains above threshold
| `server.notifications.email.events.update_available` | boolean | `false` | No | Send the optional new-release notification to the configured server admin
| `server.notifications.email.events.scheduler_error` | boolean | `true` | No | Email terminal task failures without a dedicated backup or SSL renewal notification
| `server.notifications.email.events.backup_failed` | boolean | `true` | No | Send the dedicated backup failure email and suppress a duplicate scheduler alert
| `server.notifications.email.events.startup` | boolean | `false` | No | Send optional lifecycle messages
| `server.notifications.email.events.shutdown` | boolean | `false` | No | Send optional lifecycle messages
| `server.notifications.email.events.backup_complete` | boolean | `false` | No | Send an optional successful backup message
| `server.notifications.email.events.ssl_expiring` | boolean | `true` | No | Email urgent certificate-expiry warnings at 7, 3, and 1 days; 30- and 14-day warnings are log-only
| `server.notifications.email.events.ssl_renewed` | boolean | `false` | No | Email urgent certificate-expiry warnings at 7, 3, and 1 days; 30- and 14-day warnings are log-only
| `server.notifications.email.events.ssl_renewal_failed` | boolean | `true` | No | Email urgent certificate-expiry warnings at 7, 3, and 1 days; 30- and 14-day warnings are log-only
| `server.notifications.email.events.security_alert` | boolean | `true` | No | Send security alert messages to the server admin
| `server.notifications.email.events.ip_blocked` | boolean | `false` | No | Send an IP-block message through the `security_alert` template; rate-limit hits never send email
| `server.notifications.email.events.update_installed` | boolean | `true` | No | Control update lifecycle messages
| `server.notifications.email.events.update_failed` | boolean | `true` | No | Control update lifecycle messages
| `server.notifications.email.events.update_staged` | boolean | `true` | No | Control update lifecycle messages
| `server.security.reports.retention_days` | integer | `365` | No | Days to retain closed security reports; the daily `security_cleanup` task purges older closed reports and cannot be disabled
| `server.security.allowlist` | list | `[]` | No | IP addresses or CIDRs that bypass configured IP blocks, rate limits, and GeoIP country policy; authentication remains required
| `server.security.blocked_ips` | list | `[]` | No | Static IP addresses or CIDRs denied before rate limiting; an overlapping allowlist entry wins; an optional description is recorded as the permanent block reason
| `server.security.abuse_detection.request_flood.multiplier` | integer | `10` | No | Requests beyond this multiple of the endpoint-class or global limit trigger per-IP flood detection
| `server.security.abuse_detection.request_flood.window` | duration | `60s` | No | Sliding window for per-IP flood counts, including requests already rejected with 429
| `server.security.abuse_detection.request_flood.block_duration` | duration | `1h` | No | Duration of an automatic temporary IP block after a request flood
| `server.security.abuse_detection.auto_block_ip` | boolean | `true` | No | Enable temporary IP blocks and operator security-alert emails
| `server.security.abuse_detection.auto_alert` | boolean | `true` | No | Enable temporary IP blocks and operator security-alert emails
| `server.debug.pprof` | boolean | `true` | No | Enable pprof and runtime diagnostic routes while the explicit debug flag is on; operator-token authentication still applies
| `server.debug.runtime_endpoints` | boolean | `true` | No | Enable pprof and runtime diagnostic routes while the explicit debug flag is on; operator-token authentication still applies
| `server.debug.log_queries` | boolean | `true` | No | Emit SQL query and cache hit/miss diagnostics only while debug is on; bound SQL values are never logged
| `server.debug.log_cache` | boolean | `true` | No | Emit SQL query and cache hit/miss diagnostics only while debug is on; bound SQL values are never logged
| `server.debug.log_bodies` | boolean | `false` | No | Optional debug request/response body-shape logging; structured values are redacted, and unstructured bodies are omitted as `[redacted]`
| `server.debug.max_body_log_size` | string | `10KB` | No | Optional debug request/response body-shape logging; structured values are redacted, and unstructured bodies are omitted as `[redacted]`
| `server.debug.block_profile_rate` | integer | `1` | No | Go runtime profiling rates applied only while debug is on; zero disables the corresponding profile
| `server.debug.mutex_profile_fraction` | integer | `1` | No | Go runtime profiling rates applied only while debug is on; zero disables the corresponding profile
| `server.security.blocklists.enabled` | boolean | `true` | No | Master switch for every source, including FireHOL; when disabled, no sources are downloaded, matched, or reported. When enabled, fetch missing copies at startup and refresh daily when automatic updates are enabled
| `server.security.blocklists.auto_update` | boolean | `true` | No | Master switch for every source, including FireHOL; when disabled, no sources are downloaded, matched, or reported. When enabled, fetch missing copies at startup and refresh daily when automatic updates are enabled
| `server.security.blocklists.action` | string | `reject` | No | Respond with 403 or silently drop blocked requests (`drop`)
| `server.security.blocklists.reject_message` | string | translated forbidden | No | Optional rejection copy and blocked-request event logging
| `server.security.blocklists.log_blocked` | boolean | `true` | No | Optional rejection copy and blocked-request event logging
| `server.security.blocklists.extra_sources` | list | `[]` | No | Additional HTTPS IP or domain sources; `id`, `type`, `url`, `format` (`auto`, `plain`, `cidr`, `hosts`), and `enabled` fields
| `server.scheduler.tasks.blocklist_update.schedule` | string | `0 4 * * *` | No | Daily blocklist update at 04:00 in the configured scheduler timezone
| `server.geoip.deny_countries` | list | `[]` | No | Optional ISO alpha-2 country policy; GeoIP lookups are always active, a non-empty allow list takes precedence, and lookup failures fail open
| `server.geoip.allow_countries` | list | `[]` | No | Optional ISO alpha-2 country policy; GeoIP lookups are always active, a non-empty allow list takes precedence, and lookup failures fail open
| `server.geoip.unknown_behavior` | string | `allow` | No | Allow unknown-location and Tor requests by default, even with an allow list; operators may explicitly set either to `deny`
| `server.geoip.tor_behavior` | string | `allow` | No | Allow unknown-location and Tor requests by default, even with an allow list; operators may explicitly set either to `deny`
| `server.geoip.presets` | map | `{}` | No | Named operator-authored country lists for manual reuse; presets are never enforced automatically
| `server.geoip.content_restrictions` | map | `{}` | No | Optional deny map from country codes or `UNKNOWN`/`TOR` to stable public word IDs (`word:{dice_code}`); restrictions filter word APIs, GraphQL, MCP, search, and generation before visitor choices, and fail open when lookup data is unavailable
| `server.scheduler.tasks.geoip_update.schedule` | string | `0 3 * * 0` | No | Weekly GeoIP database update at 03:00 Sunday in the configured scheduler timezone

GeoIP downloads, status behavior, and dataset attribution are documented in the [GeoIP guide](geoip.md).
Blocklist source formats, freshness, and matching policy are documented in the [blocklists guide](blocklists.md).
SQLite and remote database setup, URL credential handling, mirror behavior, and offline maintenance are documented in the [database guide](database.md).
With `server.cache.type: memory` (the default), owner-token lookup results use an in-process cache keyed by SHA-256 token hash for 30 seconds. `none` disables owner-token lookup caching. Valkey/Redis shares these lookups across instances when configured; token mutations invalidate the owner's cached lookups. Rate-limit counters use Valkey/Redis when configured. If the external cache becomes unavailable, rate limits switch to an in-process fallback seeded from the latest SQLite snapshot; counters flush every 30 seconds and on shutdown, and `/server/healthz` reports `features.cache.fallback` while the cache check remains `ok`. Token `last_used_at` and owner `last_seen_at` activity is buffered in memory, flushed every 30 seconds and on shutdown, and flushed before idle-owner purge. Cache connection changes require a service restart.

The runtime cache also stores only the blocklist summary at `security:blocklist` for up to one hour and GeoIP file metadata at `geoip:info` for up to seven days. Startup and each successful dataset refresh replace these entries; rule contents and MMDB data are never cached as summary values.

Rendered HTML is always `no-store` and carries the running build ETag. Static assets use a `?v=` build stamp: matching URLs are immutable for one year, while missing or stale stamps revalidate. A stale build cookie on a successful top-level navigation requests a `Clear-Site-Data` purge of cache and storage; it never clears cookies.

### Internal metrics

`server.metrics` enables authenticated Prometheus, Grafana, and Loki delivery-status endpoints. Their generated bearer tokens are stored under `server.metrics.auth.tokens` in `secrets.yml`; they are never included in configuration or health responses. Prometheus scrapes are available at `/server/metrics` and the default `/metrics` alias. Keep all metrics paths restricted to monitoring networks.

| YAML key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.metrics.enabled` | boolean | `true` | No | Enable metrics endpoints
| `server.metrics.root.enabled` | boolean | `true` | No | Mount the root `/metrics` aliases
| `server.metrics.auth.allow_unauthenticated` | boolean | `false` | No | Skip token checks on all metrics routes; use only on firewalled networks
| `server.metrics.auth.tokens.prometheus` | string | generated | No | Separate bearer tokens, stored in `secrets.yml`
| `server.metrics.auth.tokens.grafana` | string | generated | No | Separate bearer tokens, stored in `secrets.yml`
| `server.metrics.include_system` | boolean | `true` | No | Include system and Go runtime metric groups
| `server.metrics.include_runtime` | boolean | `true` | No | Include system and Go runtime metric groups
| `server.metrics.duration_buckets` | list | built-in histogram buckets | No | HTTP duration histogram boundaries in seconds
| `server.metrics.size_buckets` | list | built-in histogram buckets | No | HTTP body-size histogram boundaries in bytes
| `server.pages.help.content` | string | empty Markdown | No | Help content shown on `/server/help`; accepts one shared string or a language map that falls back from the request language to `default`, then to built-in help text
| `server.scheduler.tasks.backup_daily.enabled` | boolean | `true` | No | Enable the daily full and cumulative incremental backup task
| `server.scheduler.tasks.backup_hourly.enabled` | boolean | `false` | No | Enable hourly incremental backups
| `server.scheduler.tasks.{task}.retry_on_fail` | boolean | `false` | No | Retry a failed task up to three times with exponential delay
| `server.scheduler.tasks.{task}.retry_delay` | duration | `5m` | No | Delay before the first retry; later delays double
| `server.healthz.root.enabled` | boolean | `false` | No | Mount `/healthz` as a direct alias of `/server/healthz` for integration compatibility
| `server.rate_limit.read.requests` | integer | `120` | No | Read requests per minute per IP or valid bearer token
| `server.rate_limit.read.window` | duration | `60` seconds | No | Sliding read-request window
| `server.rate_limit.write.requests` | integer | `10` | No | Write requests per minute per IP or valid bearer token
| `server.rate_limit.write.window` | duration | `60` seconds | No | Sliding write-request window
| `server.rate_limit.health.requests` | integer | `120` | No | Health/status requests per minute per IP or valid bearer token
| `server.rate_limit.health.window` | duration | `60` seconds | No | Sliding health-request window
| `server.rate_limit.global_burst` | integer | `240` | No | Absolute per-client ceiling across all endpoint classes, persisted in SQLite
| `server.rate_limit.strict.requests` | integer | `10` | No | Token issue, reveal, rotate, restore, and revoke attempts per sliding window
| `server.rate_limit.strict.window` | duration | `900` seconds | No | Strict token-action window, persisted across restarts
| `server.rate_limit.auth_failures.requests` | integer | `5` | No | Failed bearer-authentication attempts per client in a sliding window
| `server.rate_limit.auth_failures.window` | duration | `900` seconds | No | Failed-authentication lockout window
| `server.rate_limit.auth_failures.prefix_requests` | integer | `20` | No | Failed comparisons against one existing owner-token prefix (first 8 characters) across all IPs; valid tokens are not blocked
| `server.rate_limit.auth_failures.global_requests` | integer | `1000` | No | Failed bearer-authentication attempts server-wide; valid tokens are not blocked
| `web.reports.rate_limit_per_minute` | integer | `60` | No | Browser reports per IP in the weighted 60-second sliding window, shared across report routes
| `web.reports.rate_limit_per_ip_burst` | integer | `10` | No | Browser reports per IP in the weighted 10-second sliding window, applied together with the minute limit
| `server.logs.audit.enabled` | boolean | `true` | No | Enable append-only JSON Lines audit log
| `server.logs.audit.filename` | string | `audit.log` | No | Audit file name under the configured log directory
| `server.logs.audit.rotate` | string | `daily` | No | Rotation cadence; daily rotation runs at midnight UTC
| `server.logs.audit.keep` | string | `none` | No | Retain no closed audit files by default; supported retention values include `Nd`, `Nw`, `Nm`, and `forever`
| `server.logs.audit.compress` | boolean | `false` | No | Gzip retained rotated audit files
| `server.logs.audit.group` | string | empty | No | Existing system-mode group allowed to read the audit log; the log directory becomes group-traversable. Ignored in user mode
| `server.logs.audit.events.configuration` | boolean | `true` | No | Record configuration-change audit events
| `server.logs.audit.events.security` | boolean | `true` | No | Record security audit events
| `server.logs.audit.events.backup` | boolean | `true` | No | Record backup audit events
| `server.logs.audit.events.server` | boolean | `true` | No | Record server lifecycle audit events
| `server.logs.audit.include_user_agent` | boolean | `true` | No | Include sanitized request user-agent data
| `server.logs.level` | string | mode-derived | No | Global threshold: `debug`, `info`, `warn`, or `error`; development/debug modes default to debug and other modes to info
| `server.logs.defaults.rotate` | string | `weekly,50MB` | No | Rotation policy inherited by log kinds without an override; evaluates time and size triggers in UTC
| `server.logs.defaults.keep` | string | `none` | No | Retention inherited by log kinds without an override
| `server.logs.defaults.custom` | string | empty | No | Custom format string inherited by log kinds that select `custom`
| `server.i18n.default_language` | string | `en` | No | Default language for WebUI, operator notifications, and server status/service-management output; security-report acknowledgments and later researcher status emails use the supported locale stored with the report, falling back to English when unavailable
| `server.i18n.available_languages` | list | `en, es, fr, de, it, ar` | No | Enabled embedded locales; all six required languages must remain enabled
| `server.tokens.max_linked` | integer | `25` | No | Maximum active linked tokens per owner
| `server.tokens.cookie_max_age` | duration | `1y` | No | Sliding owner-cookie lifetime
| `server.tokens.idle_purge_days` | integer | `0` | No | Idle owner purge delay; zero disables purge. The built-in cleanup task runs every 15 minutes
| `server.logs.access.format` | string | `apache` | No | HTTP access-log format: `apache`, `nginx`, `json`, or `custom`
| `server.logs.access.custom` | string | empty | No | Custom access-log format string; an empty value falls back to Apache when `custom` is selected
| `server.logs.server.filename` | string | `server.log` | No | Application event log; supports `text` and JSON Lines (`json`)
| `server.logs.server.format` | string | `text` | No | Application event log; supports `text` and JSON Lines (`json`)
| `server.logs.error.filename` | string | `error.log` | No | Error and higher-severity application records; supports `text` and JSON Lines (`json`)
| `server.logs.error.format` | string | `text` | No | Error and higher-severity application records; supports `text` and JSON Lines (`json`)
| `server.logs.security.filename` | string | `security.log` | No | Security event log; supports `fail2ban`, `syslog`, `cef`, `json`, and `text`
| `server.logs.security.format` | string | `fail2ban` | No | Security event log; supports `fail2ban`, `syslog`, `cef`, `json`, and `text`
| `server.logs.debug.enabled` | boolean | `false` | No | Enable the development troubleshooting log; debug records are written only when enabled
| `server.logs.debug.filename` | string | `debug.log` | No | Optional debug log; supports `text` and JSON Lines (`json`)
| `server.logs.debug.format` | string | `text` | No | Optional debug log; supports `text` and JSON Lines (`json`)
| `server.logs.remote.loki.enabled` | boolean | `false` | No | Enable asynchronous Loki delivery; requires a push URL ending in `/loki/api/v1/push`
| `server.logs.remote.loki.push_url` | string | empty | No | Full Loki push URL; URL credentials are rejected, and HTTPS is recommended
| `server.logs.remote.loki.tenant_id` | string | empty | No | Optional Loki tenant sent in `X-Scope-OrgID`
| `server.logs.remote.loki.auth.type` | string | `none` | No | Loki authentication: `none`, `bearer`, or `basic`; credential values belong in `secrets.yml`
| `server.logs.remote.loki.labels` | map | service and environment | No | Static low-cardinality labels only; the application adds the bounded `level` label
| `server.logs.remote.loki.batch_size` | integer | `1000` | No | Maximum entries per JSON push batch
| `server.logs.remote.loki.flush_interval` | duration | `1s` | No | Batch flush interval, bounded from 100 ms to one minute
| `server.logs.remote.loki.queue_capacity` | integer | `10000` | No | Bounded per-sink queue; full queues drop newest events and increment `wordlist_remote_log_dropped_total`
| `server.logs.remote.loki.include_debug` | boolean | `false` | No | Explicitly opt in to remote debug records
| `server.logs.remote.syslog.enabled` | boolean | `false` | No | Enable RFC 5424 remote syslog delivery
| `server.logs.remote.syslog.address` | string | empty | No | Collector hostname or `host:port`; defaults are UDP/TCP 514 and TLS 6514
| `server.logs.remote.syslog.transport` | string | `udp` | No | Transport: `udp`, `tcp`, or `tls`; TCP uses RFC 6587 octet counting
| `server.logs.remote.syslog.app_name` | string | `wordList` | No | RFC 5424 application name
| `server.logs.remote.syslog.facility` | string | `user` | No | RFC 5424 facility name (`kern` through `ftp`, or `local0` through `local7`)
| `server.logs.remote.syslog.queue_capacity` | integer | `10000` | No | Bounded per-sink queue; full queues drop newest events
| `server.logs.remote.syslog.include_debug` | boolean | `false` | No | Explicitly opt in to remote debug records
| `server.logs.remote.syslog.tls.verify_peer` | boolean | `true` | No | Verify collector certificate and hostname; TLS requires version 1.2 or newer
| `server.logs.remote.syslog.tls.ca_file` | string | empty | No | Optional CA PEM file relative to `{config_dir}/ssl/`
| `server.logs.remote.syslog.tls.client_cert_file` | string | empty | No | Optional mutual-TLS identity relative to `{config_dir}/ssl/`; client key mode must be `0600`
| `server.logs.remote.syslog.tls.client_key_file` | string | empty | No | Optional mutual-TLS identity relative to `{config_dir}/ssl/`; client key mode must be `0600`
| `server.contact.dpo.name` | string | empty | No | Optional DPO name shown on `/server/dpo`
| `server.contact.dpo.email` | string | empty | No | DPO email; falls back to `server.contact.general.email`
| `server.contact.admin.email` | string | empty | No | Private operator mailbox; never shown on public pages
| `server.contact.abuse.email` | string | empty | No | Public abuse-report address; falls back to the general address
| `server.contact.general.email` | string | empty | No | Public DPO fallback address; not shown if unset
| `server.contact.admin.webhooks` | map | `{}` | No | Operator event transport URLs; HTTPS destinations have generated signing secrets in `secrets.yml`
| `server.contact.security.webhooks` | map | `{}` | No | Security summary transport URLs; falls back to admin transports
| `server.contact.abuse.webhooks` | map | `{}` | No | Abuse and DMCA summary transport URLs; falls back through general to admin
| `server.contact.general.webhooks` | map | `{}` | No | General and privacy summary transport URLs; falls back to admin
| `server.notifications.email.smtp.host` | string | empty | No | SMTP relay hostname; empty triggers first-run/reload relay autodetection unless `SMTP_HOST` is set
| `server.notifications.email.smtp.port` | integer | `587` | No | SMTP relay port; `465` uses implicit TLS in `auto` mode
| `server.notifications.email.smtp.username` | string | empty | No | Optional SMTP authentication username
| `server.notifications.email.smtp.tls` | string | `auto` | No | SMTP encryption mode: `auto`, `starttls`, `tls`, or `none`
| `server.notifications.email.from.name` | string | app title | No | Display name for outbound mail
| `server.notifications.email.from.email` | string | empty | No | Sender address for outbound mail
| `server.notifications.email.reply_to` | string | empty | No | Reply address and default test-email recipient
| `server.privacy.data.sold` | boolean | `false` | No | Whether the privacy page reports that data may be sold or shared
| `server.privacy.data.stored_on_server` | boolean | `true` | No | Whether submitted data is stored on this server
| `server.privacy.data.sharing` | list | built-in entries | No | Conditions and data types that may be shared
| `server.privacy.retention.period` | string | built-in policy | No | Configurable retention statement displayed on the privacy page
| `server.privacy.cookies.essential.enabled` | boolean | `true` | No | Mark essential cookies as active in the privacy description
| `server.privacy.cookies.essential.description` | string | built-in | No | Essential-cookie description shown on the privacy page
| `server.privacy.cookies.preferences.enabled` | boolean | `true` | No | Mark preference cookies as active in the privacy description
| `server.privacy.cookies.preferences.description` | string | built-in | No | Preference-cookie description shown on the privacy page
| `server.privacy.cookies.analytics.enabled` | boolean | `true` | No | Mark analytics cookies as active in the privacy description
| `server.privacy.cookies.analytics.description` | string | built-in | No | Analytics-cookie description shown on the privacy page
| `server.privacy.cookies.analytics.description_suffix_not_sold` | string | built-in | No | Additional analytics disclosure when data is not sold
| `server.privacy.cookies.analytics.description_suffix_sold` | string | built-in | No | Additional analytics disclosure when data may be sold
| `server.privacy.third_party.services` | string | empty | No | Third-party services and policy links displayed on the privacy page
| `server.privacy.consent.show_until_acknowledged` | boolean | `true` | No | Show the server-rendered consent banner until the visitor makes a choice
| `server.privacy.consent.message` | string | built-in notice | No | Consent banner copy for the not-sold and sold states
| `server.privacy.consent.message_if_sold` | string | built-in notice | No | Consent banner copy for the not-sold and sold states
| `server.privacy.consent.policy.text` | string | Privacy Policy | No | Policy link label shown in the consent banner
| `server.privacy.consent.policy.url` | string | `/server/privacy` | No | Policy URL shown in the consent banner
| `server.privacy.consent.policy.version` | string | `1` | No | Policy version stored with consent records
| `server.privacy.consent.buttons.decline` | string | Decline | No | Consent decline button label
| `server.privacy.consent.buttons.accept` | string | I Agree | No | Consent acceptance button label
| `server.privacy.consent.show_preferences` | boolean | `true` | No | Whether the granular cookie preferences control is offered
| `server.privacy.consent.preferences_text` | string | Manage Preferences | No | Whether the granular cookie preferences control is offered
| `server.tracking.type` | string | empty (disabled) | No | Analytics provider: `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, or `cloudflare`
| `server.tracking.id` | string | empty | No | Provider site ID, domain, or beacon token; format depends on provider
| `server.tracking.url` | string | empty | No | Provider URL for self-hosted services; required for Matomo, Piwik, OWA, and Umami; optional for Fathom and Plausible
| `web.ui.theme` | string | `dark` | No | Initial display theme through `server.branding.content` in `server.yml` or a `server.d/` drop-in
| `web.robots.allow` | string | `/`, `/api/v1` | No | Robots allow paths
| `web.robots.deny` | string | empty | No | Robots disallow paths
| `server.contact.security.email` | string | `security@wordlist.apimgr.us` | No | Optional secondary security contact in `security.txt`
| `web.security.report_url` | string | `https://github.com/apimgr/wordList/security/advisories/new` | No | Primary private vulnerability reporting URL listed first in `security.txt`
| `web.security.keyservers` | string | `keys.openpgp.org` | No | Keyserver hosts that receive generated or rotated public keys; an empty list disables publishing
| `web.security.expires` | string | `{1year}` | No | RFC 9116 `Expires` value; `{1year}` renews one year from each response, or configure a future RFC3339 timestamp
| `web.security.policy` | string | empty | No | Optional Markdown disclosure policy; empty uses the built-in policy page
| `cli.binary_download.dir` | string | `{data_dir}/cli` | No | Operator-provisioned CLI release files served to CLI updaters
| `cli.binary_download.require_auth` | boolean | `false` | No | Require a valid bearer token before serving CLI release binaries
| `server.cors.allowed_origins` | string | `*` | No | Allowed CORS origins
| `server.csrf.enabled` | boolean | `true` | No | Enable signed double-submit tokens for mutating frontend forms; backend and compatibility APIs never use CSRF
| `server.csrf.secure` | string | `auto` | No | Set the CSRF cookie's Secure attribute automatically from the request scheme, or force `true`/`false`
| `server.csrf.exempt_paths` | list | `[]` | No | Frontend-only glob paths exempt from CSRF validation; `/api/**` paths are not allowed
| CSRF validation failure | HTTP `403` | Returns `CSRF_FAILED` with a generic message and records the endpoint/reason without logging tokens |

The About page can be extended, the built-in Privacy Policy can be extended, and the Terms of Service can be replaced through `server.branding.content` in `server.yml` or a `server.d/` drop-in. Extensions are sanitized before rendering. A language map uses the requested language, then `default`; when neither is available, the built-in content remains. Allowed formats are `md` (default), `html`, and `txt`; the About API returns the operator source when configured, while the Terms API returns the configured replacement. Header and footer content use sanitized HTML; header content follows the shared header controls, while non-empty footer content is the first child inside the single site footer. Empty or whitespace-only footer content adds no block and never replaces the built-in footer.

SEO settings are also configured through `server.branding.seo` in `server.yml` or a `server.d/` drop-in. Canonical values must be absolute HTTPS URLs and are combined with each page path. Public pages receive `index,follow`; other routes receive `noindex,nofollow` in both the HTML and `X-Robots-Tag` header. Invalid custom tags and verification values are ignored with a configuration warning.

Branding content expands `{current_year}`, `{project_name}`, `{project_org}`, `{project_version}`, and `{build_datetime}`. `{onion_address}` and `{i2p_address}` currently expand to empty when no published address is available.

```yaml
server:
  branding:
    content:
      privacy:
        format: md
        body:
          default: |
            ## Additional privacy details

            Contact the privacy office for questions about this deployment.
          fr: |
            ## Informations complémentaires

            Contactez le bureau de la vie privée pour toute question.
      terms:
        format: md
        body:
          default: |
            ## Terms for this deployment

            Use of this instance is subject to these additional terms.
```

The MCP help page's project section can be overridden in `server.yml` or a `server.d/` drop-in:

```yaml
server:
  pages:
    help:
      mcp: |
        Use `getDiceByCode` to look up a word from a five-dice code.

        Example prompt: Look up the word for dice code 11111.
```

The Markdown is rendered with raw HTML disabled and sanitized output. Changes to `server.yml`, `secrets.yml`, recognized `.yml` or `.yaml` drop-ins, and the `assets/` directory are watched and reloaded. Invalid values fall back to their defaults; an unparseable configuration file keeps its last good copy. A nonempty malformed `server.token` is preserved, but operator authentication fails closed and health reports `server_token_invalid`; an unparseable `secrets.yml` remains untouched with all its secrets unavailable until repaired. Listener address/port, TLS, database, cache, daemon, PID-file, Tor, and system-mode audit group settings require a restart. Rotate the at-rest key with `wordList --maintenance secret rotate encryption_key` and the installation secret with `wordList --maintenance secret rotate installation_secret`; do not edit either key directly. Stop the server first. Each rotation requires a typed confirmation and, unless run as root, re-entry of the operator token. Encryption-key rotation re-encrypts protected values and keeps the previous key for 30 days; installation-secret rotation re-encrypts the PGP private key and accepts in-flight security IDs and contact proofs for seven days. On startup, legacy `server.security.installation_secret`, `installation_secret_previous`, `installation_secret_previous_expires`, `encryption_key_previous`, and `encryption_key_previous_expires` values are imported into missing `app_secrets` rows. Previous-key expiry fields become `_previous_until`; a plaintext previous AES key is wrapped with the active key. After a successful database import, the legacy fields are removed from their configuration files, with a mode-0600 `.bak` copy made first. Settings not represented by the configuration schema are not available.

Application messages go to `server.log` and stdout; error and higher-severity messages also go to `error.log`. `debug.log` is written only when enabled. These application logs use the configured text or JSON Lines format, global level threshold, and credential redaction. Access requests are written to `access.log` and stdout with successful health checks suppressed. Standard access formats omit query strings; custom query and referer values redact token, password, API key, client secret, and related credential parameters. Security audit events are mirrored to `security.log` using its selected security format, with credentials omitted or redacted from structured fields. Failed decryption records include only the table and row id, never stored content. File records are sanitized to printable ASCII with one event per line. Time rotation uses UTC, size rotation runs as soon as the active file reaches its configured limit, and retention/compression apply to retained archives. SIGUSR1 reopens access, application, and audit files after external rotation; security events open their file for each append.

## Overlay-network configuration

Tor hosting starts automatically when the Tor binary is available. Its hidden-service address is stored in the application data directory and is not published by autodiscovery unless `expose` is enabled. Outbound HTTP requests only use Tor when explicitly requested and `use_network` is enabled; a request for Tor routing fails if the Tor SOCKS service is unavailable.

| YAML key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.tor.binary` | string | auto-detect | Yes | Optional Tor executable path
| `server.tor.expose` | boolean | `false` | Yes | Include the onion address in autodiscovery and health output
| `server.tor.contact_email` | string | empty | Yes | Contact address shown on onion responses; never falls back to clearnet contact addresses
| `server.tor.use_network` | boolean | `false` | Yes | Enable Tor-routed outbound HTTP clients
| `server.tor.max_circuits` | integer | `32` | Yes | Maximum pending client circuits; valid range 1–128
| `server.tor.startup_timeout` | string | `60` seconds | Yes | Wait for Tor control-port startup; valid range 10–300
| `server.tor.circuit_timeout` | string | `60` seconds | Yes | Tor circuit build timeout; valid range 10–300
| `server.tor.bootstrap_timeout` | string | `180` seconds | Yes | Maximum initial network bootstrap wait; valid range 30–600
| `server.tor.safe_logging` | boolean | `true` | Yes | Enable Tor's SafeLogging setting
| `server.tor.max_streams_per_circuit` | integer | `100` | Yes | Maximum hidden-service streams per circuit; valid range 10–500
| `server.tor.close_circuit_on_stream_limit` | boolean | `true` | Yes | Close a circuit when its stream limit is reached
| `server.tor.bandwidth_rate` | string | `1 MB` | Depends on key | Tor bandwidth rate and burst limits
| `server.tor.bandwidth_burst` | string | `2 MB` | Depends on key | Tor bandwidth rate and burst limits
| `server.tor.max_monthly_bandwidth` | string | `100 GB` | Yes | Tor accounting limit, or `unlimited`
| `server.tor.num_intro_points` | integer | `3` | Yes | Hidden-service introduction points; valid range 3–10
| `server.tor.virtual_port` | integer | `80` | Yes | Onion service port exposed to visitors
| `server.i2p.enabled` | string | container-dependent | No | Enable an eepsite; defaults on in containers and off elsewhere
| `server.i2p.expose` | boolean | `false` | No | Include the I2P address in autodiscovery and health output
| `server.i2p.binary` | string | auto-detect | No | Optional dedicated `i2pd` executable path
| `server.i2p.sam_address` | string | `127.0.0.1:7656` | No | External SAM bridge address when a managed `i2pd` binary is unavailable
| `server.i2p.virtual_port` | integer | `80` | No | Eepsite port shown to visitors
| `server.i2p.inbound_length` | integer | `3` | No | Tunnel hop counts; valid range 0–7
| `server.i2p.outbound_length` | integer | `3` | No | Tunnel hop counts; valid range 0–7
| `server.i2p.inbound_quantity` | integer | `5` | No | Parallel tunnel counts; valid range 1–16
| `server.i2p.outbound_quantity` | integer | `5` | No | Parallel tunnel counts; valid range 1–16
| `server.i2p.signature_type` | integer | `7` | No | SAM destination signature type
| `server.i2p.bootstrap_timeout` | string | `300` seconds | No | Maximum I2P destination/tunnel startup wait; valid range 30–600

`I2P_ENABLED` seeds `server.i2p.enabled` on first run only; later changes to that variable are ignored. The `--i2p` / `--i2p=false` flags provide a per-invocation override. Configuration changes follow the restart behavior listed in the settings table.

When I2P is enabled, the built-in `i2p_health` task checks the provider every 10 minutes and queues a restart if an active provider has stopped responding. It is not registered when I2P is disabled.

## Operational details

The environment tables above are the complete server configuration interface. Directory variables are read on every start; database, cache, SMTP, branding, and I2P variables are initialization-only. Do not assume a setting is environment-overridable unless it appears in those tables.

`SMTP_*` variables are init-only: on first run they seed `server.yml`, while `SMTP_PASSWORD` is stored in `secrets.yml` under `server.notifications.email.smtp.password`. Later starts ignore these variables; edit the configuration files to change SMTP settings. When no SMTP host is configured and `SMTP_HOST` is unset, the server probes candidate relays; failure to find one leaves email disabled without preventing startup.

The built-in scheduler creates a daily full backup at 02:00 in `server.scheduler.timezone` and replaces the cumulative daily incremental. Set `server.scheduler.tasks.backup_hourly.enabled: true` to enable hourly incrementals. Retention assigns each full backup to at most one category in this order: yearly (January 1), monthly (the first of the month), weekly (Sunday), then daily (`max_backups`). Incrementals are retained separately and are not counted in those full-backup category limits. Both tasks use the configured backup retention, disk threshold, encryption password, and restore verification limits. Set a task's `retry_on_fail: true` and optional `retry_delay` to retry failures up to three times with exponential backoff. Audit logs record each retention deletion as `backup.deleted` and summarize the deleted files, reason, and remaining count as `backup.retention_cleanup`. `backup.daily_updated` and `backup.hourly_updated` record the count of files changed or deleted since the base backup. A backup skipped for disk pressure records free bytes, used percentage, configured threshold, and the check error. Restore validates the full archive before changing files, uses rollback files to recover previous destinations if installation fails, and preserves the target installation's operator token.

`SMTP_*` variables are init-only: on first run they seed `server.yml`, while `SMTP_PASSWORD` is stored in `secrets.yml` under `server.notifications.email.smtp.password`. Later starts ignore these variables; edit the configuration files to change SMTP settings. A configured relay is checked with EHLO at startup and after supported config reloads. If no host is configured and `SMTP_HOST` is unset, startup probes loopback, Docker bridge, default gateway, FQDN, global IPv4, and the `mail.`/`smtp.` FQDNs on ports 25, 465, and 587. The first relay that completes the TLS-aware SMTP handshake is saved to its effective source file; if none responds, email stays disabled without interrupting startup. Built-in operator notifications use `server.i18n.default_language`; invalid or unavailable languages fall back to English. Custom email templates are sent literally in the language the operator wrote. Security-report acknowledgments to reporters use the language captured from their request. Templates default to embedded messages; valid overrides belong in `{config_dir}/template/email/{name}.txt` and are read when used so edits apply immediately. Maintenance entry notices use `maintenance_entered.txt`, exhausted self-healing notices use `maintenance_exhausted.txt`, and recovery notices use `maintenance_recovered.txt`; all three have localized embedded defaults, and recovery notices honor `server.maintenance.notify.on_exit`. Abuse, DMCA, and privacy contact deliveries have separate `contact_abuse.txt`, `contact_dmca.txt`, and `contact_privacy.txt` templates. Use `wordList --maintenance email test --dry-run` to validate and preview every template without sending, or `wordList --maintenance email test [--to ADDRESS]` to send a test message through a ready relay.

Absolute URLs are built for each request. A valid `DOMAIN` environment variable (a comma-separated host list) constrains untrusted request hosts; otherwise a valid request `Host` can be used. Forwarded host, scheme, and port headers are honored only when the TCP peer is in the built-in trusted private/loopback ranges or `server.trusted_proxies.additional`. For example:

```yaml
server:
  trusted_proxies:
    additional:
      - 203.0.113.10
      - 198.51.100.0/24
      - proxy.example.com
```

Set `DOMAIN=example.com,www.example.com` when the public host should be fixed. The first valid non-localhost entry is the fallback hostname. In development mode, `localhost` remains a valid configured origin but is skipped when resolving the FQDN, so the next valid entry or source is used. URL construction strips the default HTTP and HTTPS ports.

Trusted proxy hosts feed the live domain learner when `server.url_detection.learning` and `live_reload` are enabled (both default to `true`). It keeps a five-minute sample window, requires three observations, and adds an inferred `*.example.com` origin to CORS after subdomains are observed. Configured `DOMAIN` entries are also added to CORS as HTTP and HTTPS origins. A multi-host `DOMAIN` list disables learning; a single entry fixes the base domain while allowing its subdomains to be learned. `server.url_detection.log_changes` controls sanitized pattern-change messages.

For a path-mounted deployment, set `server.baseurl: /wordlist` or send a validated prefix from a trusted proxy. Rendered page links, forms, absolute URLs, and redirects include the prefix; requests arriving with that prefix are routed after it is removed.

The DPO page always links to the privacy policy. On clearnet it displays the configured DPO name and email when present; otherwise it uses the general contact email, then links to the security page if no address is configured. On Tor it hides the configured DPO name and clearnet email and shows only `server.tor.contact_email`, if set. The server does not invent or expose an administrator address.

Runtime assets are served from the configuration `assets/` directory and are reloaded when that directory changes. Secret rotation uses the `--maintenance secret rotate` commands described above and refuses to run while the server is active; listener address and port, TLS, database, cache, daemon, PID-file, and Tor changes require a restart.

The generated operator token is used by protected token-management operations and MCP operator tools. Generated metrics scraper tokens and webhook signing secrets are stored in `secrets.yml` and are never printed. Sensitive maintenance operations have explicit authorization rules: setup is first-run-only or root; restore requires an empty database, root, or the operator token; mode changes require root or the service user's operator token; PGP private-key import/export/delete and installation/encryption-secret rotation require root or the operator token plus typed confirmation; linked-token revocation requires root or the operator token plus confirmation. See `wordList --maintenance --help` for available maintenance commands.

The audit log is the authoritative JSON Lines record and uses a SHA-256 chain with `audit.anchor`; SQLite `audit_log` rows are a best-effort query mirror. Token lifecycle, server startup/shutdown, generated-secret, integrity, strict rate-limit, and configuration reload events are recorded when their category is enabled. Valid reload records contain changed key names only; rejected reload records contain an empty `rejected_keys` list when parsing prevents identifying keys and never include configuration values or file contents. Changes to `server.security.allowlist` also record each added CIDR and optional description or each removed CIDR. Configured UTC time or size rotation preserves the chain anchor, retains archives by count or age, and optionally compresses retained archives. In system mode, an existing `server.logs.audit.group` may read `audit.log`; an unknown or unusable group produces one warning and falls back to private permissions. User mode ignores this setting.

Remote delivery is disabled by default and never replaces local log files. Access, server, error, audit, and security events are queued asynchronously; debug forwarding requires `include_debug: true` on each sink. Each sink has a bounded queue, drops newest events when full, increments `wordlist_remote_log_dropped_total`, and emits rate-limited warnings directly to stderr. Remote failures retry with bounded exponential backoff and do not delay HTTP requests. Credentials and configured secret values are redacted before either remote sink receives a record.

Loki uses JSON push batches and accepts only static `service` and `environment` labels plus the application-generated `level` label. Request IDs, user IDs, IP addresses, and paths are never labels. Bearer and Basic credentials are read only from `secrets.yml`; do not put credentials in `push_url` or `server.yml`. HTTP is suitable only on a trusted network; use HTTPS elsewhere.

Remote syslog emits RFC 5424 messages independent of the local `security.log` format. UDP sends one message per datagram; TCP uses octet-counting framing; TLS uses TCP with peer and hostname verification by default. Optional CA and mutual-TLS files must live under `{config_dir}/ssl/` and are included in configuration backups at their relative paths. In cluster deployments, provision these files on every node; cluster join does not copy syslog transport files or private keys. Plain UDP/TCP provide neither confidentiality nor peer authentication; prefer TLS.

```yaml
server:
  logs:
    remote:
      loki:
        enabled: true
        push_url: https://logs.example.net/loki/api/v1/push
        tenant_id: production
        auth:
          type: bearer
        labels:
          service: wordList
          environment: production
        batch_size: 1000
        flush_interval: 1s
        queue_capacity: 10000
      syslog:
        enabled: true
        address: syslog.example.net
        transport: tls
        app_name: wordList
        facility: user
        tls:
          verify_peer: true
          ca_file: syslog/collector-ca.pem
          client_cert_file: syslog/client.pem
          client_key_file: syslog/client.key
```

Put Loki credentials in the private `{config_dir}/secrets.yml` file:

```yaml
server:
  logs:
    remote:
      loki:
        auth:
          bearer_token: replace-with-the-collector-token
```
