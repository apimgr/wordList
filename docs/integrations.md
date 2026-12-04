# Integrations and discovery

WordList exposes a public REST API, GraphQL, and MCP endpoints. Outbound integrations include SMTP notifications, signed role webhooks, release checks, GeoIP/blocklist data downloads, Let's Encrypt ACME, and optional public-key publication to configured OpenPGP keyservers. Configured trusted-proxy hostnames are resolved periodically through the system DNS resolver.

## Server and CLI discovery

`GET /api/autodiscover` returns JSON containing the service name and version, current API version, usable service URLs, published CLI platform versions and SHA-256 digests, and the configured minimum CLI version. Overlay addresses are included only when the corresponding `server.tor.expose` or `server.i2p.expose` setting is enabled. Requests received over an overlay do not disclose clearnet service URLs.

The CLI updater can use operator-provisioned artifacts in `cli.binary_download.dir` (default `{data_dir}/cli`). Publish a `version.txt`, `sha256.txt`, and platform-named CLI binaries there; only binaries with matching checksums are advertised. Downloads use `/api/{api_version}/cli/binaries/{platform-binary-name}`. Set `cli.binary_download.require_auth: true` to require a bearer token for downloads. Do not put untrusted binaries in this directory.

The service publishes its API catalog at `/.well-known/llms.txt` and `/llms.txt`, OpenAPI JSON at `/api/swagger`, and GraphQL at `/api/graphql`. The versioned API forms are `/api/v1/server/swagger` and `/api/v1/server/graphql`. MCP is stateless Streamable HTTP at `/api/v1/server/mcp`, with direct aliases `/api/mcp` and `/mcp`; each request requires a bearer token and an allowed Origin when an Origin header is sent. Use a linked owner token for an individual MCP client. The operator token exposes operator-only tools only when an operation is explicitly marked for operators.

Webhook notifications use the configured `server.contact.{admin,security,abuse,general}.webhooks` transports. Supported adapters include Telegram, Discord, Slack, Mattermost, Pushover, Gotify, and generic HTTPS JSON endpoints. Deliveries carry signed, summary-only messages and are retried from durable storage. WordList does not provide OAuth/OIDC, federated identity, or external identity-provider login.

## Tor hidden service

When a Tor executable is available, the server starts a managed v3 onion hidden service. Tor bootstrap runs in the background so clearnet service remains available. A bootstrap timeout leaves Tor unavailable until another restart trigger or server restart. Unexpected process exits and control-connection failures get three recovery attempts after 5, 15, and 45 seconds; after those fail, Tor waits for another trigger. The onion hostname is persisted in the application data directory; `/api/autodiscover` and health output omit it unless `server.tor.expose` is enabled. Onion requests resolve absolute URLs to `http://{onion}`, keep Secure cookies, and use the configured `server.tor.contact_email` on the security and DPO/contact surfaces. If that address is empty, clearnet contact addresses are not substituted. Rendered onion pages remove clearnet and third-party link targets while retaining same-origin onion links. Clearnet HTML pages advertise the onion URL with `Onion-Location`. Tor-routed outbound HTTP clients fail when the Tor SOCKS service is unavailable rather than falling back to a direct connection.

Set `server.tor.use_network: true` to enable the managed SOCKS listener for outbound requests. The server does not act as a Tor relay or exit node. The hidden service uses a separate loopback backend listener and does not share the clearnet listener.

## I2P eepsite

I2P support is included in the server. Activation defaults to off on bare metal and in virtual machines, and on in an application container. When enabled, the server prefers to start and manage its own dedicated `i2pd` process. If no `i2pd` binary is available, it tries the configured external SAM bridge (`127.0.0.1:7656` by default). With neither provider available, health reports `no_provider` while clearnet service continues. The scheduled `i2p_health` check retries provider discovery every 10 minutes. The destination key is persisted under the application data directory so the `.b32.i2p` address survives restarts.

The address is omitted from autodiscovery and its hostname field is empty in health output unless `server.i2p.expose` is enabled. I2P requests use plain HTTP and the configured virtual port; they do not set Secure cookies. I2P does not provide outbound request proxying, and the I2P backend uses a separate loopback listener without Tor's PROXY-protocol header. Settings can be changed through `server.i2p` or a `--i2p[=BOOL]` invocation; `I2P_ENABLED` seeds only the first run.

## Discovery and documentation

- `/api/v1` returns the service summary and key endpoint paths; `/api/v1/` redirects to the canonical root.
- `/api/v1/server/swagger` returns the OpenAPI document; `/api/swagger` is an unversioned alias.
- `/api/v1/server/graphql` accepts GraphQL requests; `/api/graphql` is its unversioned alias.
- `/api/v1/server/mcp` exposes the API operations as stateless Streamable HTTP tools; `/api/mcp` and `/mcp` are direct aliases. Every MCP request requires a Bearer token, and linked tokens are recommended for individual clients. Use `read` scope when the client only needs lookup tools; write tools are omitted for that scope. Linked tokens default to `read-write`.
- `/api/v1/server/help/mcp` returns request-resolved MCP connection details and the public tool registry; `/server/help/mcp` provides the same guidance as a rendered page.
- `/.well-known/llms.txt` and `/llms.txt` publish the OpenAPI endpoint catalog for AI clients.
- `/robots.txt` provides crawler guidance. `/.well-known/security.txt` is the canonical RFC 9116 security contact file; `/security.txt` returns `404`.
- `/sitemap.xml` lists public HTML pages allowed by `robots.txt`; it excludes private, health, contact, and API routes and omits synthetic modification dates.
- `/favicon.ico` serves the configured favicon at the requested icon size, falling back to the embedded 32×32 PNG; `/branding/logo` and `/branding/og-image` serve the configured header and social-sharing images with their generated variants.
- `/manifest.json` and `/sw.js` provide the web app manifest and service worker. The install assets include regular and maskable icons plus iOS startup images for 393×852 and 428×926 CSS-pixel devices at 3× density.

Installation guidance is available only in the `/server/help#install` section. It lists the browser's built-in installation steps and remains readable without JavaScript. A single **Install** action appears there only after a supported browser fires `beforeinstallprompt`; browsers without that event use the static instructions. The section is hidden by CSS while WordList runs as an installed app. Public pages can be available offline after a successful visit; API responses and pages with forms are not cached.
- `/.well-known/pgp-key.asc` publishes the active security-report encryption key while one exists. OpenPGP Web Key Directory is available at `/.well-known/openpgpkey/hu/{hash}` and its policy endpoint only when the key exists, a valid security contact is configured, and the request host matches the contact domain.

The service's well-known namespace is intentionally limited to the paths documented here. Unknown `/.well-known/*` paths return `404`; WordList does not enable WebFinger, OpenID provider metadata, Android App Links, Apple association, or MTA-STS.

The service worker activates automatically on first install. Browser tabs activate an updated worker automatically without showing a prompt. An installed app receives **Update now** or **Later** in the bottom banner dock; choosing **Update now** activates the waiting worker and reloads the page, with a five-second fallback if the browser does not report control handover. Update text follows the page's selected language.

Static assets and the manifest use cache-first delivery after their first successful fetch. API requests bypass the worker. Navigations retry one failed fetch with the time left in the shared eight-second network budget; a timeout uses the full budget and goes straight to a cached public copy or the synthesized fallback. Eligible responses carry a theme/language/consent variant; the worker stores each copy under a synthetic `/__offline/{variant}{path}{query}` cache key and persists the last variant in Cache Storage so it survives worker restarts. Public navigation responses also refresh the persisted variant, while timestamped page messages prevent a delayed earlier page from replacing a newer navigation's variant. A response without the public marker or a valid variant removes every cached copy for that URL. The synthesized `503` fallback says the visitor is offline only when `navigator.onLine` is false; otherwise it reports that the site did not respond. It includes a translated title, heading, message, and link to the requested page, sets the color scheme, and reloads after ten seconds. There is no static offline route. Failed subresource requests return `504` responses. The page also shows a persistent offline banner while the browser reports no network connection. A ten-second client watchdog retries once after removing stale service workers and Cache API entries, then displays a translated recovery page if startup still does not complete.

The project currently exposes MCP over HTTP. OAuth/OIDC, federation, and external identity-provider integrations are not implemented.
