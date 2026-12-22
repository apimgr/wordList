# Features Rules (PART 17-22)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never omit opt-in/disabled defaults or silently discard task state; never leave notification, scheduler, backup, or update paths incomplete.

## CRITICAL - ALWAYS DO
- Implement each feature to its PART-specific contract, with safe defaults, failure handling, tests, docs, and translated user-facing text.
- Use the built-in scheduler rather than external cron; keep GeoIP fail-open, passphrase data ephemeral, and feature configuration in the required files.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | Email/notifications through updater contracts: PARTs 17-22. | PART 17-22 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Operational jobs must be bounded and observable.

For complete details, see AI.md PART 17-22
