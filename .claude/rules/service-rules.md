# Service Rules (PART 23, 24)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never perform privileged actions without the required boundary or report service success before verifying it.

## CRITICAL - ALWAYS DO
- Implement privilege escalation and each supported service manager according to the exact lifecycle and platform requirements.
- Verify service state and privilege-boundary results before reporting success; preserve safe staged-update and uninstall recovery behavior.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | See AI.md PARTs 23 and 24. | PART 23, 24 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Service operations must be idempotent and report actionable errors.

For complete details, see AI.md PART 23, 24
