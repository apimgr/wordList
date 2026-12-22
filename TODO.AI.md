# Remaining AI.md Alignment Work

This file tracks only unfinished project work required by AI.md.

## Server and Data Lifecycle

- ACME: verify certificate issuance and deployment lifecycle against a live provider; current automated issuance coverage uses controlled test providers.
- PART 21 and service lifecycle: run macOS and Windows per-user/service lifecycle, disable, uninstall, and staged-update recovery checks on native systems. Cross-platform builds passed locally.
- PART 31: verify Tor/I2P network bootstrap, container lifecycle, provider restart/health behavior, and shared help/footer/discovery parity in supported runtime environments.

## Client, Pages, and Documentation

- PART 32: verify GUI keyboard navigation, contrast, and accessibility in supported desktop environments, and updater permission, replacement, restart, and failure recovery on native platforms. Staged/root-phase failure notifications and automatic installation are implemented; native runtime checks remain.
- PART 16 and PART 30: run rendered-language, accessibility, and PWA checks on the remaining supported browser/platform combinations; the current Chromium matrix and locale regressions pass.

## CI and Release Infrastructure

- Run Gitea, Forgejo, GitLab, and Jenkins workflows and release/security artifacts on their hosted runners; local workflow validation does not establish hosted-runner behavior.

## Database Drivers

- Complete native integration coverage for PostgreSQL, MySQL/MariaDB, and MSSQL. Verify server-version-specific DDL/default behavior, migration idempotence, transaction retries, and backup/restore against disposable instances; no live driver integration was run in this audit.
- Add the AI.md-defined PostgreSQL and MySQL Unix-socket `DB_HOST` forms and confirm MSSQL ADO.NET / PostgreSQL libpq option and TLS handling end to end. Remote structural integrity scans currently rely on the server engine rather than a portable application query.
