# AI Behavior Rules (PART 0, 1)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never edit AI.md or treat code, docs, TODO, or audit files as its replacement; AI.md is the read-only implementation source and IDEA.md defines product behavior.
- Never guess at product behavior, discard existing user work, or leave a discovered unfinished requirement untracked.

## CRITICAL - ALWAYS DO
- Read each applicable complete AI.md PART before editing; read large specs in bounded chunks and finish one section before following references.
- Before changing a topic, inventory its names, synonyms, files, values, limits, and rule words across code, tests, docs, config, translations, templates, examples, CI, Makefiles, instruction files, IDEA.md, and TODO files. Read each hit, classify it, update all statements of the rule, then search again.
- Verify claims against their owning definitions; preserve user work, implement requirements completely, and keep TODO.AI.md limited to unfinished work.
- Check AI.md, IDEA.md, SPEC.md, TODO.AI.md, TODO.md, and PLAN.AI.md freshness at required boundaries; the newest on-disk spec wins.
- Report checks from their actual results. Follow the project's required isolated toolchain and commit workflow.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | Source of truth: AI.md. Product behavior: IDEA.md. | PART 0, 1 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
AI.md governs assistant workflow and critical requirements; use intent-revealing APIs and follow the complete topic inventory process before edits.

For complete details, see AI.md PART 0, 1
