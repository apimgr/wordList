# Project SPEC

Project: WORDLIST
Role: Efficient loader for AI.md

⚠️ **THIS FILE IS AUTO-LOADED EVERY CONVERSATION. FOLLOW IT EXACTLY.** ⚠️

Purpose:
- This file is a short loader for the most important rules
- `AI.md` is the full source of truth
- For complete details, read the referenced PARTs in `AI.md`

## Asking Questions

- Default to continuing work when the next step is clear
- Never guess when a missing detail materially changes behavior, scope, or safety; read `AI.md`, `IDEA.md`, the codebase, and repo state first, then ask if still unknown
- Do not ask for permission to continue routine work
- Treat a question as a question unless the user also asks to proceed
- Ask only for missing business decisions, materially different implementations, destructive actions, explicit spec requirements, or a requested checkpoint

## Before ANY Code Change

1. Read the relevant complete PART in `AI.md` and the matching `IDEA.md` behavior
2. Search for existing implementations and read every file before editing
3. Inventory the whole topic across source, tests, docs, config, locales, and rule files; update every statement of the rule and search again
4. Follow the specification exactly; `AI.md` is read-only and outranks code and loader summaries
5. Verify the change with the documented project workflow before claiming completion

**WHEN IN DOUBT: READ THE SPEC. DO NOT GUESS.**

## Binary Terminology

- **server** = `wordList` (main binary, runs as a service)
- **client** = `wordList-cli` (required companion CLI/TUI/GUI)

## Project Rules

- `IDEA.md` defines product behavior; it must not weaken mandatory `AI.md` requirements
- Go builds, tests, and linters run in the `casjaysdev/go:latest` container through the documented Makefile workflow; never run Go directly on the host
- Keep build, test, generated, and runtime data outside the checkout in the project-scoped temp root
- Keep `README.md`, `docs/`, OpenAPI, GraphQL, and server-rendered pages synchronized with implementation
- Never log or persist generated passphrases; generate them only with `crypto/rand`
- Keep public word-list and passphrase routes unauthenticated; mandatory AI.md operator and owner token flows apply to system functions
- Preserve mobile-first, accessible server-rendered behavior and no-JavaScript core flows

## File Locations

- Config: `{config_dir}/server.yml`
- Data: `{data_dir}/`
- Logs: `{log_dir}/`
- Source: `src/`
- Docker: `docker/`

## Where to Find Details

- AI behavior and project workflow: `AI.md` PART 0
- Product scope and business logic: `IDEA.md`
- Project structure: `AI.md` PART 3
- Configuration: `AI.md` PART 5
- API: `AI.md` PART 14
- Frontend: `AI.md` PART 16
- Client: `AI.md` PART 32
- Full specification: `AI.md` is the source of truth; read relevant complete PARTs

## Progress

Track unfinished implementation work in `TODO.AI.md`. Remove completed items in the same change that completes them.
