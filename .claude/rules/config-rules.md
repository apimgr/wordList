# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never bypass configuration precedence or persist a default over a user's configured value.
- Never store credentials in `server.yml`, let invalid configuration stop startup, or allow debug mode to bypass authentication or expose stack traces in HTTP responses.

## CRITICAL - ALWAYS DO
- Merge configuration in this order, low to high: built-in defaults, `server.yml`, byte-wise sorted `server.d/*.yml` and `*.yaml`, `secrets.yml`, every-start environment variables, then CLI flags.
- Configuration is file-only and hot-reloaded; persist generated secrets only in `secrets.yml`, and keep invalid optional configuration from preventing startup.
- Ignore missing, empty, or invalid layer values and retain the next lower value; log one warning for invalid configuration. Use `ParseBoolOrDefault` for configuration booleans and `ParseBool` for request input.
- Keep credentials in `secrets.yml`; migrate legacy settings without losing user data, and preserve file ordering, comments, permissions, and atomic writes.
- Resolve mode by `--mode` > `MODE` > `server.mode` > `production`. Resolve debug by `--debug` > non-empty `DEBUG` > debug mode's default > false. Parse all documented truthy and falsy values case-insensitively.
- Keep `/debug/*` behind the debug flag and operator bearer authentication. Never return stack traces in HTTP responses.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What governs this area? | Configuration layering and validation are fixed by PART 5; mode and debug priorities by PART 6. | PART 5, 6, 12 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Specification | Read-only AI.md requirements | PART 0 |
| Product behavior | Project-specific behavior from IDEA.md | PART 0 |

## QUICK REFERENCE
Configuration changes preserve user data; invalid higher-priority layers fall back safely, and debug settings never weaken authentication.

For complete details, see AI.md PART 5, 6, 12
