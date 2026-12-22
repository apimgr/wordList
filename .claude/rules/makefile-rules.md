# Makefile Rules (PART 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never use Makefile targets as CI workflows; never run Go tooling directly on the host.

## CRITICAL - ALWAYS DO
- Keep local developer targets, required container workflow, temp output, bounded commands, and cleanup aligned with PART 25.
- Keep Makefile targets local-development only; tests, builds, and direct linters use the documented Go container and project-scoped temporary output.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | See AI.md PART 25. | PART 25 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Only one make invocation per project may run at once.

For complete details, see AI.md PART 25
