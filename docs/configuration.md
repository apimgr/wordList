# Configuration

Configuration is merged in this order: built-in defaults, `server.yml`, each regular `server.d/*.yml` and `server.d/*.yaml` file in byte-wise filename order, credentials from `secrets.yml`, every-start environment variables, then command-line flags. Any setting may be placed in `server.yml` or a drop-in. Maps merge recursively; scalars and lists replace the prior value. Missing, `null`, empty, and invalid values fall through to the lower layer unless a key explicitly defines empty as meaningful. Invalid values produce a warning naming the file and key. A malformed file is skipped at startup; during reload, its last good values stay active. A fresh install creates only `server.yml` and `secrets.yml`; it does not generate drop-in files. Settings are never split between files. Legacy `yaml.d/` is renamed to `server.d/` when possible; if both exist, `server.d/` wins, and a read-only config directory reads the legacy directory in place. `server.yml`, `secrets.yml`, and drop-ins use mode `0600`; `server.d/` uses `0700`. When a safe existing mode cannot be changed on a read-only mount, it is used with a warning; group/world-writable files that cannot be secured are refused. The server creates `secrets.yml` with an `adm_` operator token on first start and prints that token once to the startup console. If `secrets.yml` cannot be parsed, it is preserved unchanged, secrets remain unavailable, operator authentication fails closed, and health reports `secrets_unreadable`; repair the file to restore secrets on hot reload or restart. No web-based configuration interface is provided. Server command-line options are limited to the flags documented in the [CLI reference](cli.md); there is no generic CLI setting override.

## Current settings

| YAML key | Default | Purpose |
|---|---:|---|
| `server.port` | random `64000`–`64999` (`80` in an application container) | Listen port |
| `server.address` | `[::]` | Dual-stack listen address |
| `server.pidfile` | `true` | Write a PID file outside application containers; `--pid` selects its path |
| `server.daemonize` | `false` | Detach manual starts; service managers and application containers always keep the server in the foreground |
| `server.fqdn` | empty | First-run detected hostname recorded for operator reference; URL construction does not use it |
| `server.baseurl` | `/` | Optional path prefix for deployments mounted below a host root |
| `server.url_detection.learning` | `true` | Learn public domain patterns from trusted proxy headers |
| `server.url_detection.min_samples` | `3` | Observations required before inferring a wildcard domain |
| `server.url_detection.sample_window` | `5m` | Observation window for domain learning |
| `server.url_detection.log_changes` | `true` | Log inferred domain-pattern changes without request data |
| `server.url_detection.live_reload` | `true` | Apply learned domains and CORS origins without restart |
| `server.trusted_proxies.additional` | empty | Additional proxy IPs, CIDRs, or DNS names allowed to supply forwarded headers; DNS names refresh every five minutes |
| `server.trusted_proxies.client_ip_header` | `auto` | Trusted-proxy client address header; auto resolves a right-to-left proxy chain |
| `server.mode` | `production` | Application mode; `--maintenance mode` writes this setting to `server.yml` |
| `server.api_version` | `v1` | Canonical API prefix; accepts `v1` or `v2` |
| `server.branding.title` | `wordList` | Public application title |
| `server.branding.tagline` | empty | Optional public application tagline |
| `server.branding.description` | empty | Optional public description; SEO falls back to the tagline and page lead |
| `server.branding.logo` / `favicon` | empty | Local asset, `data:` image, or HTTPS source for the public logo and generated icon sizes; invalid images use the embedded default |
| `server.seo.keywords` | empty | Comma-separated keywords emitted on public pages |
| `server.seo.author` | empty | Author metadata |
| `server.seo.canonical` | empty | HTTPS origin and optional base path for canonical page URLs |
| `server.seo.title_separator` | ` - ` | Separator between application title and tagline in the document title; maximum eight characters |
| `server.seo.noindex` | `false` | Mark every route `noindex,nofollow`; public route indexing otherwise fails closed |
| `server.seo.opengraph.*` | enabled, `website` | OpenGraph tag group, type, and site name |
| `server.seo.twitter.*` | enabled, `summary_large_image` | Twitter card type and creator; `server.seo.twitter_handle` sets the site attribution |
| `server.seo.meta_tags` | empty | Up to 20 extra validated `name` metadata entries |
| `server.seo.verification.*` | empty | Validated Google, Bing, Yandex, Baidu, Pinterest, Facebook, and custom verification tags |
| `server.seo.sitemap.max_urls` | `50000` | Maximum URLs emitted in one sitemap response |
| `server.seo.sitemap.include_images` | `false` | Include image URLs when public resources have image metadata |
| `server.seo.feed.max_items` | `50` | Maximum public entries per feed (range 1–200) |
| `server.seo.feed.title` | application title | Optional Atom/RSS channel title |
| `web.ui.theme` | `dark` | Default visitor theme (`dark`, `light`, or `auto`) |
| `web.ui.accent` | empty | Optional accessible `#RRGGBB` accent, emitted with theme-specific contrast adjustments in generated runtime CSS |
| `server.notifications.webui.position` | `top-right` | Toast corner (`top-right`, `top-left`, `bottom-right`, or `bottom-left`) |
| `server.notifications.webui.duration` / `warning_duration` | `3` / `5` seconds | Success/info and warning toast timeouts; zero keeps that toast visible until dismissed |
| `server.update.branch` | `stable` | Release channel for server update checks (`stable`, `beta`, or `devel`) |
| `server.update.auto_install` | `false` | Whether the scheduled update task stages eligible releases |
| `server.update.defer_days` | `0` | Days an update must be published before scheduled checks consider it |
| `server.update.cli_min_version` | empty | Minimum CLI version accepted by server autodiscovery |
| `server.backup.retention.max_backups` | `1` | Daily full backups to retain; valid range is 1–365 |
| `server.backup.retention.keep_weekly` | `0` | Full backups from Sundays to retain after yearly and monthly slots; zero disables weekly retention |
| `server.backup.retention.keep_monthly` | `0` | Full backups from the first of each month to retain after yearly slots; each full backup fills one priority category only |
| `server.backup.retention.keep_yearly` | `0` | Full backups from January 1 to retain first; zero disables yearly retention |
| `server.backup.retention.max_total_size` | `10%` | Optional hard cap for backup storage |
| `server.backup.disk_threshold` | `90` | Maximum backup-volume usage percentage before scheduled backup is skipped |
| `server.restore.max_archive_size` | `1G` | Maximum compressed archive size accepted by restore and verification |
| `server.restore.max_expanded_size` | `4G` | Maximum combined expanded archive size |
| `server.restore.max_files` | `10000` | Maximum number of files in a restored archive |
| `server.restore.max_file_size` | `512M` | Maximum size of an individual restored file |
| `server.restore.max_ratio` | `100` | Maximum expanded-to-compressed ratio |
| `server.scheduler.timezone` | `America/New_York` | IANA timezone for scheduled task times |
| `server.scheduler.catch_up_window` | `1h` | Maximum age of a missed scheduled run that is replayed at startup |
| `server.scheduler.tasks.{task}.timeout` | `1h` | Maximum duration of a scheduled or CLI task run; the persisted lock lease is at least 10 minutes and otherwise twice this value |
| `server.scheduler.tasks.health_probe.schedule` | `@every 30s` | Refresh cached core health probes; this task cannot be disabled |
| `server.scheduler.tasks.healthcheck_self.schedule` | `@every 5m` | Run the end-to-end self-health check; this task cannot be disabled |
| `server.scheduler.tasks.database_check.schedule` | `@every 1m` | Probe the database read and write handles using bounded read-only queries |
| `server.scheduler.tasks.public_ip_refresh.schedule` / `.enabled` | `@every 12h` / `true` | Cache interface-derived public IPv6 and IPv4 fallback addresses at startup and on this schedule |
| `server.scheduler.tasks.ip_block_cleanup.schedule` / `log_rotation.schedule` | `@every 1m` / `0 0 * * *` | Expire temporary IP blocks and rotate logs; both tasks cannot be disabled, and log rotation uses UTC |
| `server.scheduler.tasks.ssl_renewal.schedule`, `security_cleanup.schedule`, `token_cleanup.schedule`, `keyserver_retry.schedule` | `0 3 * * *`, `30 3 * * *`, `@every 15m`, `@every 15m` | Required certificate, security-data, token, and keyserver maintenance tasks; these tasks cannot be disabled |
| `server.scheduler.tasks.tor_health.schedule` / `i2p_health.schedule` | `@every 10m` / `@every 10m` | Check and recover enabled Tor and I2P services; each task is registered only when its service is active and cannot then be disabled |
| `server.database.driver` | `sqlite` | Database driver; accepts `sqlite`, `sqlite2`, `sqlite3`, `libsql`, or `turso` |
| `server.database.url` | empty | Optional SQLite file path or remote `libsql://` / `https://` connection URL; the URL scheme selects the driver |
| `server.database.token` | empty | Separate libSQL auth token, stored in `secrets.yml` |
| `server.database.cache.enabled` | `false` | Enable the local SQLite read replica for a remote libSQL database |
| `server.database.cache.path` | `{data_dir}/db/cache.db` | Owner-only SQLite cache file path |
| `server.database.cache.sync_interval` | `30s` | Background full reconciliation interval for cached tables |
| `server.database.cache.offline_mode` | `true` | When enabled, permit eligible cached reads in read-only maintenance while remote libSQL is unavailable |
| `server.database.cache.max_age` | `1h` | Maximum cache age while remote is reachable; older tables are read remotely |
| `server.cache.type` | `memory` | Optional shared cache type: `none`, `memory`, `valkey`, or `redis`; memory is the default and never stores rate-limit counters |
| `server.cache.url` | empty | Optional `valkey://`, `redis://`, or `rediss://` connection URL; credentials are stored in `secrets.yml`, and the URL scheme selects the cache type |
| `server.cache.host` / `port` / `username` / `password` / `db` | `localhost` / `6379` / empty / empty / `0` | Individual connection settings used only when `server.cache.url` is empty; passwords belong in `secrets.yml` or an environment reference |
| `server.cache.tls` / `tls_skip_verify` | `false` / `true` | Enable TLS for field-based connections and control server-certificate verification |
| `server.cache.tls_ca` / `tls_cert` / `tls_key` | empty | Optional CA and client certificate files inside `{config_dir}/ssl/`; include them in backups |
| `server.cache.pool_size` / `min_idle` / `timeout` | `10` / `2` / `5s` | External cache connection-pool sizing and operation timeout |
| `server.cache.prefix` / `ttl` | `wordList:` / `1h` | Prefix shared-cache keys; rate-limit counters retain at least two configured windows |
| `server.scheduler.tasks.notification_queue.schedule` | `@every 1m` | Process bounded batches of durable admin webhook deliveries and retries |
| `server.scheduler.tasks.update_check.schedule` | `0 6 * * *` | Check the configured release channel daily; notify operators once per eligible version |
| `server.notifications.database_error.enabled` | `true` | Enable alerts after consecutive failed database probes |
| `server.notifications.database_error.failures` | `3` | Consecutive failed probes before the first database alert |
| `server.notifications.database_error.repeat` | `24h` | Minimum interval between repeated alerts while probes continue to fail |
| `server.scheduler.tasks.disk_check.schedule` | `@every 5m` | Check the data, log, and backup filesystems once per volume and notify on low space |
| `server.notifications.disk_low.enabled` | `true` | Enable low disk checks, warning logs, and ready-relay email delivery together |
| `server.notifications.disk_low.threshold_percent` | `85` | Used-space percentage that triggers a low-disk notification |
| `server.notifications.disk_low.repeat` | `24h` | Minimum interval between repeated warnings for a volume that remains above threshold |
| `server.notifications.email.events.update_available` | `false` | Send the optional new-release notification to the configured server admin |
| `server.notifications.email.events.scheduler_error` | `true` | Email terminal task failures without a dedicated backup or SSL renewal notification |
| `server.notifications.email.events.backup_failed` | `true` | Send the dedicated backup failure email and suppress a duplicate scheduler alert |
| `server.notifications.email.events.startup` / `shutdown` | `false` | Send optional lifecycle messages |
| `server.notifications.email.events.backup_complete` | `false` | Send an optional successful backup message |
| `server.notifications.email.events.ssl_expiring` / `ssl_renewed` / `ssl_renewal_failed` | `true` / `false` / `true` | Email urgent certificate-expiry warnings at 7, 3, and 1 days; 30- and 14-day warnings are log-only |
| `server.notifications.email.events.security_alert` | `true` | Send security alert messages to the server admin |
| `server.notifications.email.events.ip_blocked` | `false` | Send an IP-block message through the `security_alert` template; rate-limit hits never send email |
| `server.notifications.email.events.update_installed` / `update_failed` / `update_staged` | `true` | Control update lifecycle messages |
| `server.security.reports.retention_days` | `365` | Days to retain closed security reports; the daily `security_cleanup` task purges older closed reports and cannot be disabled |
| `server.security.allowlist` | `[]` | IP addresses or CIDRs that bypass configured IP blocks, rate limits, and GeoIP country policy; authentication remains required |
| `server.security.blocked_ips` | `[]` | Static IP addresses or CIDRs denied before rate limiting; an overlapping allowlist entry wins; an optional description is recorded as the permanent block reason |
| `server.security.abuse_detection.request_flood.multiplier` | `10` | Requests beyond this multiple of the endpoint-class or global limit trigger per-IP flood detection |
| `server.security.abuse_detection.request_flood.window` | `60s` | Sliding window for per-IP flood counts, including requests already rejected with 429 |
| `server.security.abuse_detection.request_flood.block_duration` | `1h` | Duration of an automatic temporary IP block after a request flood |
| `server.security.abuse_detection.auto_block_ip` / `auto_alert` | `true` / `true` | Enable temporary IP blocks and operator security-alert emails |
| `server.rate_limit.read` / `health` | `120` requests / `60s` | Persistent sliding-window limit per normalized IP or authenticated token |
| `server.rate_limit.write` | `10` requests / `60s` | Persistent sliding-window limit per normalized IP or authenticated token |
| `server.rate_limit.global_burst` | `240` requests / `60s` | Additional persistent ceiling across endpoint classes per normalized IP or authenticated token |
| `server.rate_limit.strict` | `10` requests / `900s` | Persistent limit for sensitive token-management actions; every attempt counts |
| `server.rate_limit.auth_failures` | `5` failures / `900s` | Per-IP lockout plus independent existing-token-prefix (`20`) and server-wide (`1000`) invalid-token budgets; the latter budgets never block a valid token |
| `server.debug.pprof` / `runtime_endpoints` | `true` / `true` | Enable pprof and runtime diagnostic routes while the explicit debug flag is on; operator-token authentication still applies |
| `server.debug.log_queries` / `log_cache` | `true` / `true` | Emit SQL query and cache hit/miss diagnostics only while debug is on; bound SQL values are never logged |
| `server.debug.log_bodies` / `max_body_log_size` | `false` / `10KB` | Optional debug request/response body-shape logging; structured values are redacted, and unstructured bodies are omitted as `[redacted]` |
| `server.debug.block_profile_rate` / `mutex_profile_fraction` | `1` / `1` | Go runtime profiling rates applied only while debug is on; zero disables the corresponding profile |
| `server.security.blocklists.enabled` / `auto_update` | `true` / `true` | Master switch for every source, including FireHOL; when disabled, no sources are downloaded, matched, or reported. When enabled, fetch missing copies at startup and refresh daily when automatic updates are enabled |
| `server.security.blocklists.action` | `reject` | Respond with 403 or silently drop blocked requests (`drop`) |
| `server.security.blocklists.reject_message` / `log_blocked` | translated forbidden / `true` | Optional rejection copy and blocked-request event logging |
| `server.security.blocklists.extra_sources` | `[]` | Additional HTTPS IP or domain sources; `id`, `type`, `url`, `format` (`auto`, `plain`, `cidr`, `hosts`), and `enabled` fields |
| `server.scheduler.tasks.blocklist_update.schedule` | `0 4 * * *` | Daily blocklist update at 04:00 in the configured scheduler timezone |
| `server.geoip.deny_countries` / `allow_countries` | `[]` / `[]` | Optional ISO alpha-2 country policy; GeoIP lookups are always active, a non-empty allow list takes precedence, and lookup failures fail open |
| `server.geoip.unknown_behavior` / `tor_behavior` | `allow` / `allow` | Allow unknown-location and Tor requests by default, even with an allow list; operators may explicitly set either to `deny` |
| `server.geoip.presets` | `{}` | Named operator-authored country lists for manual reuse; presets are never enforced automatically |
| `server.geoip.content_restrictions` | `{}` | Optional deny map from country codes or `UNKNOWN`/`TOR` to stable public word IDs (`word:{dice_code}`); restrictions filter word APIs, GraphQL, MCP, search, and generation before visitor choices, and fail open when lookup data is unavailable |
| `server.scheduler.tasks.geoip_update.schedule` | `0 3 * * 0` | Weekly GeoIP database update at 03:00 Sunday in the configured scheduler timezone |

GeoIP downloads, status behavior, and dataset attribution are documented in the [GeoIP guide](geoip.md).
Blocklist source formats, freshness, and matching policy are documented in the [blocklists guide](blocklists.md).
SQLite and remote libSQL setup, URL credential handling, cache behavior, and offline maintenance are documented in the [database guide](database.md).
With `server.cache.type: memory` (the default), owner-token lookup results use an in-process cache keyed by SHA-256 token hash for 30 seconds. `none` disables owner-token lookup caching. Valkey/Redis shares these lookups across instances when configured; token mutations invalidate the owner's cached lookups. Rate-limit counters use Valkey/Redis when configured. If the external cache becomes unavailable, rate limits switch to an in-process fallback seeded from the latest SQLite snapshot; counters flush every 30 seconds and on shutdown, and `/server/healthz` reports `features.cache.fallback` while the cache check remains `ok`. Token `last_used_at` and owner `last_seen_at` activity is buffered in memory, flushed every 30 seconds and on shutdown, and flushed before idle-owner purge. Cache connection changes require a service restart.

The runtime cache also stores only the blocklist summary at `security:blocklist` for up to one hour and GeoIP file metadata at `geoip:info` for up to seven days. Startup and each successful dataset refresh replace these entries; rule contents and MMDB data are never cached as summary values.

Rendered HTML is always `no-store` and carries the running build ETag. Static assets use a `?v=` build stamp: matching URLs are immutable for one year, while missing or stale stamps revalidate. A stale build cookie on a successful top-level navigation requests a `Clear-Site-Data` purge of cache and storage; it never clears cookies.

### Internal metrics

`server.metrics` enables authenticated Prometheus, Grafana, and Loki delivery-status endpoints. Their generated bearer tokens are stored under `server.metrics.auth.tokens` in `secrets.yml`; they are never included in configuration or health responses. Prometheus scrapes are available at `/server/metrics` and the default `/metrics` alias. Keep all metrics paths restricted to monitoring networks.

| YAML key | Default | Purpose |
|---|---:|---|
| `server.metrics.enabled` | `true` | Enable metrics endpoints |
| `server.metrics.root.enabled` | `true` | Mount the root `/metrics` aliases |
| `server.metrics.auth.allow_unauthenticated` | `false` | Skip token checks on all metrics routes; use only on firewalled networks |
| `server.metrics.auth.tokens.prometheus` / `grafana` | generated | Separate bearer tokens, stored in `secrets.yml` |
| `server.metrics.include_system` / `include_runtime` | `true` / `true` | Include system and Go runtime metric groups |
| `server.metrics.duration_buckets` | built-in histogram buckets | HTTP duration histogram boundaries in seconds |
| `server.metrics.size_buckets` | built-in histogram buckets | HTTP body-size histogram boundaries in bytes |
| `server.pages.help.content` | empty Markdown | Help content shown on `/server/help`; accepts one shared string or a language map that falls back from the request language to `default`, then to built-in help text |
| `server.scheduler.tasks.backup_daily.enabled` | `true` | Enable the daily full and cumulative incremental backup task |
| `server.scheduler.tasks.backup_hourly.enabled` | `false` | Enable hourly incremental backups |
| `server.scheduler.tasks.{task}.retry_on_fail` | `false` | Retry a failed task up to three times with exponential delay |
| `server.scheduler.tasks.{task}.retry_delay` | `5m` | Delay before the first retry; later delays double |
| `server.healthz.root.enabled` | `false` | Mount `/healthz` as a direct alias of `/server/healthz` for integration compatibility |
| `server.rate_limit.read.requests` | `120` | Read requests per minute per IP or valid bearer token |
| `server.rate_limit.read.window` | `60` seconds | Sliding read-request window |
| `server.rate_limit.write.requests` | `10` | Write requests per minute per IP or valid bearer token |
| `server.rate_limit.write.window` | `60` seconds | Sliding write-request window |
| `server.rate_limit.health.requests` | `120` | Health/status requests per minute per IP or valid bearer token |
| `server.rate_limit.health.window` | `60` seconds | Sliding health-request window |
| `server.rate_limit.global_burst` | `240` | Absolute per-client ceiling across all endpoint classes, persisted in SQLite |
| `server.rate_limit.strict.requests` | `10` | Token issue, reveal, rotate, restore, and revoke attempts per sliding window |
| `server.rate_limit.strict.window` | `900` seconds | Strict token-action window, persisted across restarts |
| `server.rate_limit.auth_failures.requests` | `5` | Failed bearer-authentication attempts per client in a sliding window |
| `server.rate_limit.auth_failures.window` | `900` seconds | Failed-authentication lockout window |
| `server.rate_limit.auth_failures.prefix_requests` | `20` | Failed comparisons against one existing owner-token prefix (first 8 characters) across all IPs; valid tokens are not blocked |
| `server.rate_limit.auth_failures.global_requests` | `1000` | Failed bearer-authentication attempts server-wide; valid tokens are not blocked |
| `web.reports.rate_limit_per_minute` | `60` | Browser reports per IP in the weighted 60-second sliding window, shared across report routes |
| `web.reports.rate_limit_per_ip_burst` | `10` | Browser reports per IP in the weighted 10-second sliding window, applied together with the minute limit |
| `server.logs.audit.enabled` | `true` | Enable append-only JSON Lines audit log |
| `server.logs.audit.filename` | `audit.log` | Audit file name under the configured log directory |
| `server.logs.audit.rotate` | `daily` | Rotation cadence; daily rotation runs at midnight UTC |
| `server.logs.audit.keep` | `none` | Retain no closed audit files by default; supported retention values include `Nd`, `Nw`, `Nm`, and `forever` |
| `server.logs.audit.compress` | `false` | Gzip retained rotated audit files |
| `server.logs.audit.group` | empty | Existing system-mode group allowed to read the audit log; the log directory becomes group-traversable. Ignored in user mode |
| `server.logs.audit.events.*` | `true` | Enable configuration, security, backup, and server event categories |
| `server.logs.audit.include_user_agent` | `true` | Include sanitized request user-agent data |
| `server.logs.level` | mode-derived | Global threshold: `debug`, `info`, `warn`, or `error`; development/debug modes default to debug and other modes to info |
| `server.logs.defaults.rotate` | `weekly,50MB` | Rotation policy inherited by log kinds without an override; evaluates time and size triggers in UTC |
| `server.logs.defaults.keep` | `none` | Retention inherited by log kinds without an override |
| `server.logs.defaults.custom` | empty | Custom format string inherited by log kinds that select `custom` |
| `server.i18n.default_language` | `en` | Default language for WebUI, operator notifications, and server status/service-management output; security-report acknowledgments and later researcher status emails use the supported locale stored with the report, falling back to English when unavailable |
| `server.i18n.available_languages` | `en, es, fr, de, it, ar` | Enabled embedded locales; all six required languages must remain enabled |
| `server.tokens.max_linked` | `25` | Maximum active linked tokens per owner |
| `server.tokens.cookie_max_age` | `1y` | Sliding owner-cookie lifetime |
| `server.tokens.idle_purge_days` | `0` | Idle owner purge delay; zero disables purge. The built-in cleanup task runs every 15 minutes |
| `server.logs.access.format` | `apache` | HTTP access-log format: `apache`, `nginx`, `json`, or `custom` |
| `server.logs.access.custom` | empty | Custom access-log format string; an empty value falls back to Apache when `custom` is selected |
| `server.logs.server.filename` / `format` | `server.log` / `text` | Application event log; supports `text` and JSON Lines (`json`) |
| `server.logs.error.filename` / `format` | `error.log` / `text` | Error and higher-severity application records; supports `text` and JSON Lines (`json`) |
| `server.logs.security.filename` / `format` | `security.log` / `fail2ban` | Security event log; supports `fail2ban`, `syslog`, `cef`, `json`, and `text` |
| `server.logs.debug.enabled` | `false` | Enable the development troubleshooting log; debug records are written only when enabled |
| `server.logs.debug.filename` / `format` | `debug.log` / `text` | Optional debug log; supports `text` and JSON Lines (`json`) |
| `server.logs.remote.loki.enabled` | `false` | Enable asynchronous Loki delivery; requires a push URL ending in `/loki/api/v1/push` |
| `server.logs.remote.loki.push_url` | empty | Full Loki push URL; URL credentials are rejected, and HTTPS is recommended |
| `server.logs.remote.loki.tenant_id` | empty | Optional Loki tenant sent in `X-Scope-OrgID` |
| `server.logs.remote.loki.auth.type` | `none` | Loki authentication: `none`, `bearer`, or `basic`; credential values belong in `secrets.yml` |
| `server.logs.remote.loki.labels` | service and environment | Static low-cardinality labels only; the application adds the bounded `level` label |
| `server.logs.remote.loki.batch_size` | `1000` | Maximum entries per JSON push batch |
| `server.logs.remote.loki.flush_interval` | `1s` | Batch flush interval, bounded from 100 ms to one minute |
| `server.logs.remote.loki.queue_capacity` | `10000` | Bounded per-sink queue; full queues drop newest events and increment `wordlist_remote_log_dropped_total` |
| `server.logs.remote.loki.include_debug` | `false` | Explicitly opt in to remote debug records |
| `server.logs.remote.syslog.enabled` | `false` | Enable RFC 5424 remote syslog delivery |
| `server.logs.remote.syslog.address` | empty | Collector hostname or `host:port`; defaults are UDP/TCP 514 and TLS 6514 |
| `server.logs.remote.syslog.transport` | `udp` | Transport: `udp`, `tcp`, or `tls`; TCP uses RFC 6587 octet counting |
| `server.logs.remote.syslog.app_name` | `wordList` | RFC 5424 application name |
| `server.logs.remote.syslog.facility` | `user` | RFC 5424 facility name (`kern` through `ftp`, or `local0` through `local7`) |
| `server.logs.remote.syslog.queue_capacity` | `10000` | Bounded per-sink queue; full queues drop newest events |
| `server.logs.remote.syslog.include_debug` | `false` | Explicitly opt in to remote debug records |
| `server.logs.remote.syslog.tls.verify_peer` | `true` | Verify collector certificate and hostname; TLS requires version 1.2 or newer |
| `server.logs.remote.syslog.tls.ca_file` | empty | Optional CA PEM file relative to `{config_dir}/ssl/` |
| `server.logs.remote.syslog.tls.client_cert_file` / `client_key_file` | empty | Optional mutual-TLS identity relative to `{config_dir}/ssl/`; client key mode must be `0600` |
| `server.contact.dpo.name` | empty | Optional DPO name shown on `/server/dpo` |
| `server.contact.dpo.email` | empty | DPO email; falls back to `server.contact.general.email` |
| `server.contact.admin.email` | empty | Private operator mailbox; never shown on public pages |
| `server.contact.abuse.email` | empty | Public abuse-report address; falls back to the general address |
| `server.contact.general.email` | empty | Public DPO fallback address; not shown if unset |
| `server.contact.admin.webhooks.*` | empty | Operator event transports; configured HTTPS destinations have generated signing secrets in `secrets.yml` |
| `server.contact.security.webhooks.*` | empty | Security summary transports; falls back to admin transports |
| `server.contact.abuse.webhooks.*` | empty | Abuse and DMCA summary transports; falls back through general to admin |
| `server.contact.general.webhooks.*` | empty | General and privacy summary transports; falls back to admin |
| `server.notifications.email.smtp.host` | empty | SMTP relay hostname; empty triggers first-run/reload relay autodetection unless `SMTP_HOST` is set |
| `server.notifications.email.smtp.port` | `587` | SMTP relay port; `465` uses implicit TLS in `auto` mode |
| `server.notifications.email.smtp.username` | empty | Optional SMTP authentication username |
| `server.notifications.email.smtp.tls` | `auto` | SMTP encryption mode: `auto`, `starttls`, `tls`, or `none` |
| `server.notifications.email.from.name` | app title | Display name for outbound mail |
| `server.notifications.email.from.email` | empty | Sender address for outbound mail |
| `server.notifications.email.reply_to` | empty | Reply address and default test-email recipient |
| `server.privacy.data.sold` | `false` | Whether the privacy page reports that data may be sold or shared |
| `server.privacy.data.stored_on_server` | `true` | Whether submitted data is stored on this server |
| `server.privacy.data.sharing` | analytics, email, user initiated | Conditions and data types that may be shared |
| `server.privacy.retention.period` | built-in policy | Configurable retention statement displayed on the privacy page |
| `server.privacy.cookies.*` | essential, preferences, analytics | Cookie descriptions displayed on the privacy page |
| `server.privacy.third_party.services` | empty | Third-party services and policy links displayed on the privacy page |
| `server.privacy.consent.show_until_acknowledged` | `true` | Show the server-rendered consent banner until the visitor makes a choice |
| `server.privacy.consent.message` / `message_if_sold` | built-in notice | Consent banner copy for the not-sold and sold states |
| `server.privacy.consent.policy.*` | Privacy Policy, `/server/privacy`, version `1` | Policy link shown in the consent banner |
| `server.privacy.consent.buttons.*` | Decline / I Agree | Consent banner button labels |
| `server.privacy.consent.show_preferences` / `preferences_text` | `true` / Manage Preferences | Whether the granular cookie preferences control is offered |
| `server.tracking.type` | empty (disabled) | Analytics provider: `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, or `cloudflare` |
| `server.tracking.id` | empty | Provider site ID, domain, or beacon token; format depends on provider |
| `server.tracking.url` | empty | Provider URL for self-hosted services; required for Matomo, Piwik, OWA, and Umami; optional for Fathom and Plausible |
| `web.ui.theme` | `dark` | Initial display theme through `server.branding.content` in `server.yml` or a `server.d/` drop-in |
| `web.robots.allow` | `/`, `/api/v1` | Robots allow paths |
| `web.robots.deny` | empty | Robots disallow paths |
| `server.contact.security.email` | `security@wordlist.apimgr.us` | Optional secondary security contact in `security.txt` |
| `web.security.report_url` | `https://github.com/apimgr/wordList/security/advisories/new` | Primary private vulnerability reporting URL listed first in `security.txt` |
| `web.security.keyservers` | `keys.openpgp.org` | Keyserver hosts that receive generated or rotated public keys; an empty list disables publishing |
| `web.security.expires` | `{1year}` | RFC 9116 `Expires` value; `{1year}` renews one year from each response, or configure a future RFC3339 timestamp |
| `web.security.policy` | empty | Optional Markdown disclosure policy; empty uses the built-in policy page |
| `cli.binary_download.dir` | `{data_dir}/cli` | Operator-provisioned CLI release files served to CLI updaters |
| `cli.binary_download.require_auth` | `false` | Require a valid bearer token before serving CLI release binaries |
| `server.cors.allowed_origins` | `*` | Allowed CORS origins |
| `server.csrf.enabled` | `true` | Enable signed double-submit tokens for mutating frontend forms; backend and compatibility APIs never use CSRF |
| `server.csrf.secure` | `auto` | Set the CSRF cookie's Secure attribute automatically from the request scheme, or force `true`/`false` |
| `server.csrf.exempt_paths` | `[]` | Frontend-only glob paths exempt from CSRF validation; `/api/**` paths are not allowed |
| CSRF validation failure | HTTP `403` | Returns `CSRF_FAILED` with a generic message and records the endpoint/reason without logging tokens |

The About page can be extended, the built-in Privacy Policy can be extended, and the Terms of Service can be replaced through `server.branding.content` in `server.yml` or a `server.d/` drop-in. Extensions are sanitized before rendering. A language map uses the requested language, then `default`; when neither is available, the built-in content remains. Allowed formats are `md` (default), `html`, and `txt`; the About API returns the operator source when configured, while the Terms API returns the configured replacement.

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

| YAML key | Default | Purpose |
|---|---:|---|
| `server.tor.binary` | auto-detect | Optional Tor executable path |
| `server.tor.expose` | `false` | Include the onion address in autodiscovery and health output |
| `server.tor.contact_email` | empty | Contact address shown on onion responses; never falls back to clearnet contact addresses |
| `server.tor.use_network` | `false` | Enable Tor-routed outbound HTTP clients |
| `server.tor.max_circuits` | `32` | Maximum pending client circuits; valid range 1–128 |
| `server.tor.startup_timeout` | `60` seconds | Wait for Tor control-port startup; valid range 10–300 |
| `server.tor.circuit_timeout` | `60` seconds | Tor circuit build timeout; valid range 10–300 |
| `server.tor.bootstrap_timeout` | `180` seconds | Maximum initial network bootstrap wait; valid range 30–600 |
| `server.tor.safe_logging` | `true` | Enable Tor's SafeLogging setting |
| `server.tor.max_streams_per_circuit` | `100` | Maximum hidden-service streams per circuit; valid range 10–500 |
| `server.tor.close_circuit_on_stream_limit` | `true` | Close a circuit when its stream limit is reached |
| `server.tor.bandwidth_rate` / `bandwidth_burst` | `1 MB` / `2 MB` | Tor bandwidth rate and burst limits |
| `server.tor.max_monthly_bandwidth` | `100 GB` | Tor accounting limit, or `unlimited` |
| `server.tor.num_intro_points` | `3` | Hidden-service introduction points; valid range 3–10 |
| `server.tor.virtual_port` | `80` | Onion service port exposed to visitors |
| `server.i2p.enabled` | container-dependent | Enable an eepsite; defaults on in containers and off elsewhere |
| `server.i2p.expose` | `false` | Include the I2P address in autodiscovery and health output |
| `server.i2p.binary` | auto-detect | Optional dedicated `i2pd` executable path |
| `server.i2p.sam_address` | `127.0.0.1:7656` | External SAM bridge address when a managed `i2pd` binary is unavailable |
| `server.i2p.virtual_port` | `80` | Eepsite port shown to visitors |
| `server.i2p.inbound_length` / `outbound_length` | `3` / `3` | Tunnel hop counts; valid range 0–7 |
| `server.i2p.inbound_quantity` / `outbound_quantity` | `5` / `5` | Parallel tunnel counts; valid range 1–16 |
| `server.i2p.signature_type` | `7` | SAM destination signature type |
| `server.i2p.bootstrap_timeout` | `300` seconds | Maximum I2P destination/tunnel startup wait; valid range 30–600 |

`I2P_ENABLED` seeds `server.i2p.enabled` on first run only; later changes to that variable are ignored. The `--i2p` / `--i2p=false` flags provide a per-invocation override. Configuration changes follow the restart behavior listed in the settings table.

When I2P is enabled, the built-in `i2p_health` task checks the provider every 10 minutes and queues a restart if an active provider has stopped responding. It is not registered when I2P is disabled.

## Environment variables

The variables below are the complete environment interface. Server settings do not have a generic `{PROJECT_NAME}_{SECTION}_{KEY}` override. Every-start variables override files; command-line flags take precedence where specified. Init-only values seed files on first run and are ignored afterwards.

| Variable | Scope and behavior |
|---|---|
| `NO_COLOR` | Every start; a non-empty value disables ANSI color. |
| `TERM` | Runtime; `TERM=dumb` disables ANSI escapes and forces CLI mode. |
| `DOMAIN` | Runtime; comma-separated public hostnames used for URL and host resolution. |
| `PORT`, `LISTEN`, `MODE`, `DEBUG`, `PID_FILE`, `TZ` | Every start; listener, run mode, debug flag, PID path, and timezone. Matching command-line flags take precedence. |
| `I2P_ENABLED` | First run only; seeds `server.i2p.enabled`. `--i2p` remains a per-invocation flag. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | First run only; seed SMTP settings in `server.yml`. |
| `SMTP_PASSWORD` | First run only; seed `server.notifications.email.smtp.password` in `secrets.yml`. |
| `CONFIG_DIR`, `DATA_DIR`, `LOG_DIR`, `BACKUP_DIR`, `CACHE_DIR`, `DATABASE_DIR` | Directory overrides applied at every startup. The matching `--config`, `--data`, `--log`, `--backup`, or `--cache` flag takes precedence. `DATABASE_DIR` has no CLI flag. |
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | First-run initialization only; seed the branding settings, then are ignored. |
| `DATABASE_DRIVER`, `DATABASE_URL`, `CACHE_URL` | First-run initialization only; seed the database/cache connection. Later environment changes do not replace the saved configuration. Credential-bearing URLs are stored in `secrets.yml`. |

Directory environment variables are read on every start, not from `server.yml`. Database, cache, SMTP, branding, and I2P environment variables are initialization-only. Do not assume a setting is environment-overridable unless it appears in this table.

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

Set `DOMAIN=example.com,www.example.com` when the public host should be fixed. The first valid entry is the fallback hostname. URL construction strips the default HTTP and HTTPS ports.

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
