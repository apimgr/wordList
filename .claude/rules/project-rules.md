# Project Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never omit required attribution for shipped dependencies or data; never place build, test, or runtime output in the checkout.
- Never edit AI.md, weaken its requirements through IDEA.md, or add files outside the required project layout without a spec basis.

## CRITICAL - ALWAYS DO
- Use the MIT license unless the authoritative project specification requires another license, and preserve required third-party notices.
- Keep source package directories singular, use the exhaustive allowed root-file and directory lists, and keep build/runtime artifacts under the project temp root.
- Keep implementation under `src/`, follow the required root files and directory layout, and synchronize README, docs, API descriptions, and rendered pages with behavior.
- Use the platform-specific paths and privilege behavior in PART 4; keep generated and runtime data outside the repository in project-scoped temporary storage.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | Project identity and product behavior are defined by IDEA.md. | PART 2, 3, 4 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Go builds, tests, and linters run only through the documented Makefile workflow in `casjaysdev/go:latest`; generated binaries and runtime output belong in project-scoped temporary locations.

For complete details, see AI.md PART 2, 3, 4
