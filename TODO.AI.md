# Remaining AI.md Alignment Work

This file tracks only unfinished project work required by AI.md.

## Server and Data Lifecycle

- PART 12: finish token edge-case parity, failure-event coverage, and broader source-aware audit coverage.
- PART 8: finish the release CLI URL inventory and parity audits for URL-bearing routes and client assets.
- PART 11: complete broader security-log event and configuration coverage. The unreachable `config.smtp_updated` and `config.branding_updated` source requirements are recorded separately in `TODO.API.md` pending an AI.md template correction.
- PART 5: broaden effective-value and restart-recovery coverage across every legacy-to-canonical mapping and byte-sorted drop-in precedence case.
- Scheduler: complete dedicated subsystem notification producers and end-to-end delivery for update-install failures.
- Notifications: audit remaining security-event producers, configured notification switch routes, and end-to-end delivery tests.
- ACME: verify live certificate-provider and deployment lifecycle behavior.
- PART 21 and service lifecycle: verify macOS and Windows per-user service lifecycle, disable, and uninstall behavior; finish native platform checks for staged update recovery.
- PART 31: complete network bootstrap and container lifecycle verification, provider restart/health conformance, and shared help/footer/discovery parity for Tor and I2P.

## Client, Pages, and Documentation

- PART 32: audit command/config and localized-string parity; verify GUI keyboard navigation, contrast, and accessibility in supported desktop environments; verify updater permission, replacement, restart, and failure recovery on supported platforms; complete staged/root-phase failure notification and automatic installation.
- PART 16 and PART 30: complete rendered-language parity across templates, pages, email, and CLI copy, plus runtime browser/platform validation for accessibility and PWA behavior.

## CI and Release Infrastructure

- Validate Gitea, Forgejo, GitLab, and Jenkins workflows and release/security artifacts on their hosted runners; resolve any hosted-runner failures.
