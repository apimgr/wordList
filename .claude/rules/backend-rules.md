# Backend Rules (PART 9, 10, 11, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never use unsafe SQL, expose secrets, weaken auth, or persist generated passphrases; never enable overlay behavior contrary to PART 31 defaults.

## CRITICAL - ALWAYS DO
- Use parameterized SQL, required error/cache behavior, security controls, safe logging, audit records, and documented Tor/I2P lifecycle.
- Keep database work transactional and bounded, hash API tokens with SHA-256, and never log secrets or generated passphrases.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | Database, security, and overlay behavior are specified in the referenced PARTs. | PART 9, 10, 11, 31 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Secrets are redacted; sensitive files use restrictive permissions.

For complete details, see AI.md PART 9, 10, 11, 31
