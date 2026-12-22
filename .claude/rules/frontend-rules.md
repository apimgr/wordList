# Frontend Rules (PART 16)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never make core flows depend on JavaScript; never ship inaccessible, unresponsive, unsafe, or unlocalized page behavior.

## CRITICAL - ALWAYS DO
- Use semantic accessible HTML, responsive layouts, shared design tokens, CSRF protection, PWA rules, and synchronized page docs.
- Render pages with Go templates; all core flows work without JavaScript, every script has a documented necessity, and long strings wrap on mobile.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | Follow complete frontend contract in AI.md PART 16. | PART 16 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
No inline handlers/styles/scripts where prohibited by PART 16.

For complete details, see AI.md PART 16
