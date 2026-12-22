# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never diverge API behavior from route contracts or publish sensitive health data; never weaken TLS validation.

## CRITICAL - ALWAYS DO
- Paginate every JSON list route with query parameters `page` and `limit`; put `page`, `limit`, `total`, and `pages` in a top-level `pagination` object. The default limit is 250, with lower route-specific defaults or maximums allowed.
- Do not use `per_page` or `total_pages`; synchronize route annotations, OpenAPI JSON, GraphQL, MCP, docs, and route behavior.
- Keep health/version output, API routes/envelopes, and ACME/TLS behavior synchronized with docs and schemas.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | API structure is canonical in PART 14. | PART 13, 14, 15 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Server-rendered and API behavior must agree where contracts overlap.

For complete details, see AI.md PART 13, 14, 15
