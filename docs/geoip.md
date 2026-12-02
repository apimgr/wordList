# GeoIP data and lookup module

The `src/geoip` package manages the four local MMDB files used by the server. Database files live under `{data_dir}/security/geoip/` and are downloaded from the canonical `sapics/ip-location-db` GitHub release assets. No database is embedded in the binary, no MaxMind account is required, and no GeoLite2 data is used.

| Package | Local file | Data |
|---|---|---|
| `origin-asn` | `origin-asn.mmdb` | ASN number and network organization |
| `user-country` | `user-country.mmdb` | Country ISO code |
| `dbip-city` IPv4 | `dbip-city-ipv4.mmdb` | City, country, state, postal code, coordinates, timezone |
| `dbip-city` IPv6 | `dbip-city-ipv6.mmdb` | City, country, state, postal code, coordinates, timezone |

`geoip.NewManager(directory, options)` opens valid files that already exist and remains usable when files are absent or invalid. GeoIP is always active; call `Update(ctx)` at startup and from the built-in weekly `geoip_update` task. Each database is downloaded directly from its canonical release asset. The updater does not request upstream checksum sidecars. It validates the MMDB format, expected database type, sane build metadata, and a known public IP lookup before atomically replacing the live file. Invalid or failed downloads preserve the live database. A missing or failed source affects only that database and does not stop server startup; its `geoip_{database}` health check reports `degraded` even when no usable copy exists. GeoIP is fail-open enrichment, so this does not make overall health `unhealthy` or return HTTP 503.

Each database has its own `{id}.last_updated` marker (`asn`, `country`, `city_ipv4`, or `city_ipv6`), written only after that file is atomically replaced. A source failure leaves its old file and marker untouched and affects only that database's freshness and health. Data older than 21 days stays available for lookups, emits a warning once while stale, and reports degraded status; status refreshes can detect staleness even when scheduled updates are disabled. The ASN and Country files require the source metadata types `ASN (compat=GeoLite2-ASN)` and `Country (compat=GeoLite2-Country)`; Country lookups read only the canonical `country.iso_code` field. The databases use `github.com/oschwald/maxminddb-golang`. `geoip.LookupCountry` reports missing data or lookup errors to the caller; request middleware must fail open for GeoIP and continue all authentication and authorization checks.

Private, loopback, link-local, unspecified, and IPv4-mapped private addresses are not looked up or country-blocked. Country policy defaults to allowing all countries. When both country lists are set, the allow list controls known countries. Unknown-location and Tor requests default to allowed and can be explicitly denied; IP allowlist entries always bypass country policy. Country policy never authenticates a caller or grants access, and GeoIP never replaces route authorization.

`server.geoip.content_restrictions` can hide durable public word records by country code or the reserved `UNKNOWN` and `TOR` selectors. Word IDs use the stable dice code as `word:{dice_code}`, for example `word:24146`. Matching restrictions apply across JSON and text word endpoints, GraphQL, MCP tools, browser search, and passphrase generation before visitor-selected filters; counts and statistics reflect the visible word set. The map is empty by default. Unknown-location, Tor, and internal requests use their matching selector when classified; missing databases and lookup errors fail open and do not filter content. Invalid selectors or word IDs are discarded during configuration validation.

The City dataset is licensed CC BY 4.0 and requires visible attribution on the About page and in the project license file:

<a href="https://db-ip.com/">IP Geolocation by DB-IP</a>

The ASN and Country datasets are PDDL from iptoasn.com and do not require attribution. Do not label AS holder names as WHOIS registrant information.
