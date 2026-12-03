# TLS certificate lifecycle

## ACME and Let's Encrypt

Configure issuance under `server.ssl.letsencrypt`. HTTP-01 is the default and requires the certificate authority to reach the existing HTTP listener on port 80; TLS-ALPN-01 uses the existing HTTPS listener on port 443. Neither challenge starts a separate listener. DNS-01 requires no inbound port and supports wildcard certificates. When using HTTP-01 or TLS-ALPN-01, configure the server listener or reverse proxy to forward the standard ports to the application.

```yaml
server:
  ssl:
    enabled: true
    letsencrypt:
      enabled: true
      email: operator@example.com
      challenge: http-01
      staging: false
```

For DNS-01, set `challenge: dns-01`, set `dns_provider` to a Lego provider name, and place that provider's flat environment-variable map under `server.ssl.letsencrypt.dns_credentials` in `secrets.yml`. These credential values are encrypted at rest and are never rendered or logged. Provider variable names and required fields come from [Lego's DNS provider documentation](https://go-acme.github.io/lego/dns/). Set `staging: true` to issue against Let's Encrypt staging while configuring a deployment; production is the default.

The ACME account is stored under `{config_dir}/ssl/letsencrypt/account/{production|staging}/` with owner-only permissions. Application-managed certificates are renewed by the daily `ssl_renewal` scheduler task when 30 days or fewer remain. Expiry warnings are logged at 30 and 14 days and are log-only; urgent warnings are logged and emailed at 7, 3, and 1 days when `ssl_expiring` is enabled. Each urgent warning is recorded in SQLite to prevent repeats for the same certificate expiry and day. Renewal success and failure messages are controlled by `ssl_renewed` and `ssl_renewal_failed`.

The SSL package's lifecycle manager inspects the configured domains against the certificate locations in AI.md PART 15. It selects the first readable certificate and key pair whose certificate matches that domain and is currently valid:

1. `/etc/letsencrypt/live/domain/` — system managed.
2. `/etc/letsencrypt/live/{domain}/` — system managed.
3. `{config_dir}/ssl/letsencrypt/{domain}/` — application managed.
4. `{config_dir}/ssl/local/{domain}/` — user managed.

System and local certificates are never renewed by the application. Managed Let's Encrypt certificates are due for renewal at 30 days remaining or less. A managed certificate that is unreadable, mismatched, expired, or not yet valid is reported as invalid and eligible for renewal. Missing certificates are eligible for initial issuance.

Overlay hostnames ending in `.onion` or `.i2p` are reported as not using TLS certificates and are never sent to the ACME issuer; those services use their overlay transport encryption.

`ssl.NewLifecycle` accepts the config directory, configured domains, and an optional clock. `Inspect` returns safe metadata only; it never includes certificate or private-key contents. `RenewDue(ctx, issuer)` asks the supplied `ssl.Issuer` to issue only due managed certificates, validates the complete chain and domain match, then installs `fullchain.pem` and `privkey.pem` with owner-only permissions. The issuer is responsible for the challenge protocol and must not log or expose DNS credentials. DNS update failures include only recognized response codes or a generic error; `NOTAUTH` also notes possible TSIG errors (`BADSIG`, `BADKEY`, or `BADTIME`) because the DNS client does not distinguish them. Timeouts are reported without provider response, secret, or packet contents.

Managed certificate directories are created with mode `0700`; private keys and staged files use `0600`. Installation stages and validates both files before replacing the current pair, retains the old pair for rollback during replacement, and syncs the containing directory where supported. Certificate inspection does not renew system-managed `/etc/letsencrypt` certificates or user-managed local certificates.

The application uses Lego for ACME issuance. `ssl.NewACMEIssuer` accepts `ACMEConfig`, validates the selected challenge, and returns an `ssl.Issuer` compatible with `Lifecycle.RenewDue`. It supports HTTP-01, TLS-ALPN-01, and DNS-01, including every DNS provider built into Lego. `ACMEIssuer.HTTPHandler` wraps the existing HTTP router, and `ACMEIssuer.TLSConfig` wraps the TLS configuration. Neither hook binds a socket. HTTP-01 tokens are served by the app listener; TLS-ALPN-01 challenge certificates are selected on the app listener only when the client offers `acme-tls/1`.

The ACME account key and registration are saved under `{config_dir}/ssl/letsencrypt/account/{production|staging}/account.json` with mode `0600` inside a mode `0700` directory. Certificates remain in `{config_dir}/ssl/letsencrypt/{domain}/`. Set the issuer's `Staging` option for Let's Encrypt staging; production is the default. DNS credentials are passed as a flat map of Lego environment variable names to values. The issuer injects them only around `dns.NewDNSChallengeProviderByName` under a process-wide mutex, restores the previous environment immediately, and returns sanitized errors. `ValidateDNSProvider` constructs the provider without initiating a DNS update. The configuration layer must encrypt these values in `secrets.yml` before passing them to the issuer and must never render or log them.

The dependency is `github.com/go-acme/lego/v5`. Its default build includes its DNS provider registry; builds must not use Lego's `lego_dnslight` tag because selecting providers by name would otherwise omit providers. The daily `ssl_renewal` task calls `RenewDue` at 03:00 and handles expiry warnings plus `ssl_renewed` and `ssl_renewal_failed` email events according to configuration. SSL emails identify the application FQDN separately from the certificate domain; failure notices include the next configured retry time.
