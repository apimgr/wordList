# Database

The server defaults to a local SQLite database at `{db_dir}/server.db`. Set `DATABASE_DIR` to change the SQLite directory. Configuration remains in `server.yml`, drop-ins, and `secrets.yml`; it is never stored in the database.

Owner-token rows store a SHA-256 lookup hash, an AES-256-GCM encrypted recoverable value, the first 12 token characters for prefix matching, and the final 4 characters for masked lists. Startup backfills legacy short prefixes only after encryption-key rotation recovery and validates each decrypted value against its stored hash before writing the prefix. Token lifecycle audit records contain only an 8-hex-character SHA-256 digest of the stored prefix.

## Driver and URL

`server.database.driver` accepts SQLite (`sqlite`, `sqlite2`, `sqlite3`), libSQL (`libsql`, `turso`), PostgreSQL (`postgres`, `pgsql`, `postgresql`), MySQL/MariaDB (`mysql`, `mariadb`), and MSSQL (`mssql`). The drivers are pure Go. Remote database tables and indexes use the `srv_` prefix. A configured URL takes precedence over the default SQLite path, and its scheme selects the driver. A URL/driver mismatch logs a warning and follows the URL.

```yaml
server:
  database:
    driver: libsql
    url: libsql://database.example.turso.io
    token: ${TURSO_AUTH_TOKEN}
```

SQLite URLs are file paths or `file:` URLs. Remote libSQL URLs use `libsql://` or `https://`. Keep credentials out of the URL: the driver rejects `authToken`, `auth_token`, `jwt`, and `tls` query parameters. On load, a legacy URL token is moved to `server.database.token` in `secrets.yml` when that key is empty, and the saved URL is cleaned; an existing secrets token wins and the URL token is discarded with a key-only warning. `tls_ca` does not configure libSQL trust; install a private CA in the host's system trust store.

PostgreSQL URLs use `postgres://` or `postgresql://`; MySQL/MariaDB use `mysql://` or `mariadb://`; MSSQL uses `sqlserver://` or `mssql://`. PostgreSQL libpq and SQL Server ADO.NET connection strings are also accepted. Driver-specific query options are passed to the driver.

Credential-bearing URLs and `server.database.token` are kept in `secrets.yml`. On first run, `DATABASE_URL` seeds the connection and takes precedence over every separate `DB_*` value. Otherwise `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, and `DB_PASSWORD` seed remote SQL connection URLs; `DATABASE_DRIVER` is a deprecated `DB_TYPE` alias. For libSQL, `DB_TOKEN` seeds `server.database.token` in `secrets.yml`. First-run environment settings do not replace saved connections later. The server removes migrated credentials from `server.yml` and configuration drop-ins. Connection values are never included in database startup errors or maintenance health details.

## Optional shared cache

`server.cache.type` supports `none`, `memory`, `valkey`, and `redis`. The default is `memory`; it does not persist rate-limit counters across restarts. Set `server.cache.url` to a `valkey://`, `valkeys://`, `redis://`, or `rediss://` URL to connect to a network service. The secure schemes enable TLS automatically. Credential-bearing URLs are stored in `secrets.yml` and are redacted from logs, configuration output, errors, and health responses.

On Unix-like systems, a local Valkey or Redis service can use a socket URL such as `unix:///run/valkey/valkey.sock?db=0`. The socket path must be absolute, `db` is optional and non-negative, and an optional password uses URL userinfo, for example `unix://:password@/run/valkey/valkey.sock`. A Unix socket URL selects the Valkey-compatible protocol, uses no TLS, and is local to the server host. The `unix://` form is not a network transport and does not work on Windows.

If the shared cache is unavailable, the application logs a warning and falls back to its in-process rate-limit cache. On first run, `CACHE_URL` seeds the cache connection and takes precedence over separate `CACHE_*` values. Without it, `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, and `CACHE_USER` seed their matching settings; `CACHE_PASSWORD` is saved to `secrets.yml`. These variables do not replace saved settings later. Use `server.cache.host`, `port`, `username`, `password`, and `db` only when no URL is set. Cache connection changes require a service restart.

## Integrity and foreign-key checks

The built-in `database_check` task runs SQLite structural-integrity and foreign-key checks. Remote SQL engines enforce their own storage integrity and foreign-key constraints. A reported SQLite violation puts the database in maintenance mode and rejects writes until a later check confirms recovery. Health endpoints remain available with localized repair guidance. Logs and alerts include the check and a bounded violation count, never row values. Review the database and restore it from a verified backup before returning it to service.

## Local SQLite mirror

Every remote libSQL/Turso, PostgreSQL, MySQL/MariaDB, and MSSQL primary uses a separate SQLite mirror at `{data_dir}/db/cache.db` unless `server.database.cache.path` overrides it. The file is mode `0600`, its directory is mode `0700`, and the mirror is opened with SQLite. There are no `enabled` or `offline_mode` settings; these legacy keys are discarded during config migration. A local SQLite primary does not use a mirror.

The mirror reconciles in the background using `sync_interval` and tracks per-table freshness in `cache_meta`. A table without `updated_at` is read in full. The mirror is not served until a complete sync has succeeded. When the remote becomes unreachable, the server routes reads and writes through the mirror. Writes update local rows and append to `mirror_journal` in the same transaction. Once connectivity returns, journal entries replay in order; remote rows that changed since the local write win and produce `database.sync_conflict` audit events. The server rejects writes with `503 MAINTENANCE` and `Retry-After: 5` while it performs the final full synchronization. Only after that sync completes does health report the database as recovered and send the `database_recovered` operator notification.

## Backup and restore

SQLite backups include `server.db`. Remote database backups export the application tables to a temporary SQLite database and include `app_secrets.json`; the derived SQLite mirror is not included. Restore into a remote database applies the export only when its application tables are empty. A remote database with existing application data is left intact. The restored SQLite source and backup export are staged in private project temporary directories and removed after use.
