# Docker Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never bake runtime secrets or runtime volumes into an image; never include excluded development/docs content in the build context.

## CRITICAL - ALWAYS DO
- Keep Dockerfiles, compose, health checks, user, ports, and ignore rules aligned with PART 26; preserve root README in context.
- Keep runtime data in declared volumes, use the specified rootfs entrypoint and two-stage image pattern, and never put Dockerfiles or Compose files at repository root.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | See AI.md PART 26. | PART 26 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Build from source with the specified toolchain and runtime layout.

For complete details, see AI.md PART 26
