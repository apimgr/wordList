# Database

The server defaults to a local SQLite database at `{db_dir}/server.db`. Set `DATABASE_DIR` to change the SQLite directory. Configuration remains in `server.yml`, drop-ins, and `secrets.yml`; it is never stored in the database.

Owner-token rows store a SHA-256 lookup hash, an AES-256-GCM encrypted recoverable value, the first 12 token characters for prefix matching, and the final 4 characters for masked lists. Startup backfills legacy short prefixes only after encryption-key rotation recovery and validates each decrypted value against its stored hash before writing the prefix. Token lifecycle audit records contain only an 8-hex-character SHA-256 digest of the stored prefix.

## Driver and URL

`server.database.driver` accepts `sqlite`, `sqlite2`, `sqlite3`, `libsql`, and `turso`. SQLite aliases resolve to the pure Go `modernc.org/sqlite` driver. `libsql` and `turso` use the pure Go, remote-only `libsql-client-go` driver. A configured URL takes precedence over the default SQLite path, and its scheme selects the driver. A URL/driver mismatch logs a warning and follows the URL.

```yaml
server:
  database:
    driver: libsql
    url: libsql://database.example.turso.io
    token: ${TURSO_AUTH_TOKEN}
```

SQLite URLs are file paths or `file:` URLs. Remote libSQL URLs use `libsql://` or `https://`. Keep credentials out of the URL: the driver rejects `authToken`, `auth_token`, `jwt`, and `tls` query parameters. On load, a legacy URL token is moved to `server.database.token` in `secrets.yml` when that key is empty, and the saved URL is cleaned; an existing secrets token wins and the URL token is discarded with a key-only warning. `tls_ca` does not configure libSQL trust; install a private CA in the host's system trust store.

Credential-bearing URLs and `server.database.token` are kept in `secrets.yml`. On first run, `DATABASE_URL` seeds the connection and takes precedence over every separate `DB_*` value. Otherwise `DB_TYPE` and `DB_HOST` seed the supported driver and endpoint; `DATABASE_DRIVER` is a deprecated `DB_TYPE` alias. For libSQL, `DB_TOKEN` seeds `server.database.token` in `secrets.yml`. `DB_PORT`, `DB_NAME`, `DB_USER`, and `DB_PASSWORD` are ignored with a warning because only SQLite and libSQL drivers are supported. First-run environment settings do not replace saved connections later. The server removes migrated credentials from `server.yml` and configuration drop-ins. Connection values are never included in database startup errors or maintenance health details.

## Optional shared cache

`server.cache.type` supports `none`, `memory`, `valkey`, and `redis`. The default is `memory`; it does not persist rate-limit counters across restarts. Set `server.cache.url` to a `valkey://`, `valkeys://`, `redis://`, or `rediss://` URL to connect to a network service. The secure schemes enable TLS automatically. Credential-bearing URLs are stored in `secrets.yml` and are redacted from logs, configuration output, errors, and health responses.

On Unix-like systems, a local Valkey or Redis service can use a socket URL such as `unix:///run/valkey/valkey.sock?db=0`. The socket path must be absolute, `db` is optional and non-negative, and an optional password uses URL userinfo, for example `unix://:password@/run/valkey/valkey.sock`. A Unix socket URL selects the Valkey-compatible protocol, uses no TLS, and is local to the server host. The `unix://` form is not a network transport and does not work on Windows.

If the shared cache is unavailable, the application logs a warning and falls back to its in-process rate-limit cache. On first run, `CACHE_URL` seeds the cache connection and takes precedence over separate `CACHE_*` values. Without it, `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, and `CACHE_USER` seed their matching settings; `CACHE_PASSWORD` is saved to `secrets.yml`. These variables do not replace saved settings later. Use `server.cache.host`, `port`, `username`, `password`, and `db` only when no URL is set. Cache connection changes require a service restart.

## Integrity and foreign-key checks

The built-in `database_check` task checks the active SQLite or remote libSQL database for structural integrity and foreign-key violations. A reported violation puts the database in maintenance mode and rejects writes until a later check confirms recovery. Health endpoints remain available with localized repair guidance. Logs and alerts include the check and a bounded violation count, never row values. Review the database and restore it from a verified backup before returning it to service.

## Optional local cache

For a remote primary, set `server.database.cache.enabled: true` to enable a separate SQLite read replica. The default is disabled. The cache path defaults to `{data_dir}/db/cache.db`; its file is mode `0600` and its directory is mode `0700`. It is opened with SQLite, never through the remote driver.

The cache contains owner, token, scheduler, backup, security report, security thanks, and CAPTCHA tables. It excludes generated secrets, audit data, and per-request counters. A completed synchronization records a UTC `synced_at` and `watermark` for every cached table in `cache_meta`; the local snapshot and metadata commit together. Tables with an `updated_at` column pull rows at or after the previous watermark, upsert those rows, and reconcile deleted keys. Tables without that column are reread in full.

Reads use a fresh cached table first. When its `max_age` expires, reads use the remote database while it is reachable. With `offline_mode: true` (the default), an existing snapshot can serve the eligible public read routes while remote access is down; those requests run against a read-only Store, and writes and features that require remote-only secrets remain unavailable. A cache without a complete successful sync is never served. With `offline_mode: false`, remote failure enters maintenance without cached read fallback.

Writes are committed remotely first. A failed remote write leaves the cache untouched. After a successful remote write, the cache is reconciled; if that update fails, rows that differ from the remote source are deleted from the cache. If that invalidation also fails, the cache is marked dirty and bypassed until a complete synchronization commits.

## Backup and restore

SQLite backups include `server.db`. A libSQL backup exports `app_secrets.json` from the configured remote database but never includes the remote database or the derived SQLite cache. Restore into libSQL applies those secrets only when the remote `app_secrets` table is empty. If the archive contains a SQLite database and the remote data tables are empty, the server seeds them from that file in one transaction. A remote database with existing application data is left intact. The restored SQLite source is staged in a private project temporary directory and removed after restore.
