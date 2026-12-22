# Binary Rules (PART 7, 8, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never add undocumented flags or commands; never persist an unvalidated client token; never log generated passphrases.

## CRITICAL - ALWAYS DO
- Keep server and client responsibilities and CLI contracts aligned with PARTs 7, 8, and 32; use crypto/rand for passphrases.
- Build static binaries with `CGO_ENABLED=0` for linux, darwin, windows, and freebsd on amd64 and arm64; route all Go tooling through the declared container workflow.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | Server CLI: PART 8. Client contract: PART 32. | PART 7, 8, 32 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Build metadata and binary naming follow PART 7.

For complete details, see AI.md PART 7, 8, 32
