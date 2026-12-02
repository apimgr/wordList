# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never bypass config precedence, validation, migration, or mode semantics; never persist defaults by accident.

## CRITICAL - ALWAYS DO
- Preserve ordered sources, validate inputs, migrate legacy settings safely, and use AppMode API names from PART 6.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | Config precedence is fixed by PART 5. | PART 5, 6, 12 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Configuration changes must preserve user data and be auditable.

For complete details, see AI.md PART 5, 6, 12
