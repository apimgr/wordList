# AI.md Template Issues

- AI.md line 16667 requires `config.smtp_updated` and `config.branding_updated` to record interactive web/API/MCP/CLI configuration changes, but AI.md lines 5526 and 5532 prohibit runtime config mutation through an API and line 17516 says server administration is via config files. The project and current AI.md define no interactive server-configuration mutation route. Clarify which interactive source can produce these events or remove the unreachable source requirements.
