# Project Audit

Started: 2026-12-02

## Pass 4: Documentation
- [x] Replaced the one-row license list with an inventory of 246 shipped Go modules generated from 260 third-party `go-licenses` package records. The scan reports no Unknown or copyleft licenses; three reviewed overrides document licenses that the scanner could not classify.

## Pass 5: Spec Compliance
- [x] `.gitignore` now starts with the required timestamp and `ignoredirmessage` lines; `.dockerignore` re-includes `README.md` after `*.md`.
- [x] Created all 13 required `.claude/rules/*.md` summaries and added the required YAML frontmatter to `.claude/memory/MEMORY.md`.
- [x] Removed generated `binaries/` and `site/` output from the checkout.
- [x] Renamed the generic application-mode API and its callers/tests to intent-revealing names; moved the inline comment above its declaration.

Full project verification and remaining AI.md alignment work are tracked in `TODO.AI.md`.
