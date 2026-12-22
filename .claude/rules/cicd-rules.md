# CI/CD Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never add unsupported providers or weaken pinning, permissions, provenance, or release gates.

## CRITICAL - ALWAYS DO
- Keep provider workflows synchronized, least-privileged, reproducible, and aligned with required build/test/security/release contracts.
- Pin third-party actions to full commit SHAs, avoid `make` in CI, and include the required 8-platform build, security, release integrity, and governance steps.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | See AI.md PART 27. | PART 27 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
CI uses dedicated workflows and does not reuse local Makefile workflow semantics.

For complete details, see AI.md PART 27
