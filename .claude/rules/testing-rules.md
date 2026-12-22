# Testing Rules (PART 28, 29, 30)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never claim unrun checks; never accept build success as proof of complete behavior; never ship untranslated or inaccessible user-facing content.

## CRITICAL - ALWAYS DO
- Add regression tests for behavior changes; use required isolated/container workflows; keep ReadTheDocs docs, locale catalogs, plural rules, and accessibility contracts current.
- `make test` is the container toolchain gate; binary validation scripts are a separate explicit tier, and all changed user-facing strings are updated in every locale.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | Testing: PART 28. Documentation: PART 29. I18N/A11Y: PART 30. | PART 28, 29, 30 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Report actual commands and outcomes.

For complete details, see AI.md PART 28, 29, 30
