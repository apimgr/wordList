package swagger

import (
	"fmt"

	"github.com/apimgr/wordList/src/common/theme"
)

func CSS() string {
	dark := theme.ThemePaletteDark
	light := theme.ThemePaletteLight
	return fmt.Sprintf(`
.swagger-ui { min-block-size: var(--wordlist-docs-min-block); }
.swagger-ui .wrapper { max-inline-size: 100%%; padding-inline: 0; }
.swagger-ui { color-scheme: light dark; }
.theme-auto .swagger-ui { background: var(--color-bg); color: var(--color-text); }
.theme-auto .swagger-ui .topbar { background: var(--color-bg-secondary); }
.theme-auto .swagger-ui .info .title, .theme-auto .swagger-ui .opblock-tag { color: var(--color-text); }
.theme-auto .swagger-ui :is(p, small, span, div, td, th, code, pre, label, legend, .servers-title, .renderedMarkdown) { color: var(--color-text); }
.theme-auto .swagger-ui .opblock-summary-method, .theme-auto .swagger-ui .download-url-button { background: var(--color-bg-active) !important; color: var(--color-text) !important; }
.theme-auto .swagger-ui pre { background: var(--color-code-bg); color: var(--color-text) !important; }
.theme-auto .swagger-ui .servers-title { background: var(--color-bg-secondary); color: var(--color-text) !important; }
.theme-auto .swagger-ui pre.version { background-color: var(--color-bg-active) !important; background-image: none !important; color: var(--color-text) !important; }
.swagger-ui .opblock-summary-control :is(button, a, input, select, [tabindex]) { display: none !important; }
.swagger-ui :is(button, select, a.nostyle) { min-inline-size: var(--tap-target); min-block-size: var(--tap-target); padding: var(--space-2); }
.swagger-ui .opblock-control-arrow { min-inline-size: var(--tap-target); min-block-size: var(--tap-target); }
.swagger-ui .expand-operation { min-inline-size: var(--tap-target); min-block-size: var(--tap-target); }
.swagger-ui a.nostyle { display: inline-flex; align-items: center; padding: var(--space-2); }
.swagger-ui .info .title { margin-block-end: var(--space-6) !important; }
.theme-auto .swagger-ui a { color: var(--color-info); }
.theme-auto .swagger-ui .opblock.opblock-get { background: color-mix(in srgb, var(--color-info) 12%%, transparent); border-color: var(--color-info); }
.theme-auto .swagger-ui .opblock.opblock-post { background: color-mix(in srgb, var(--color-success) 12%%, transparent); border-color: var(--color-success); }
.theme-auto .swagger-ui .opblock.opblock-put { background: color-mix(in srgb, var(--color-warning) 12%%, transparent); border-color: var(--color-warning); }
.theme-auto .swagger-ui .opblock.opblock-delete { background: color-mix(in srgb, var(--color-error) 12%%, transparent); border-color: var(--color-error); }
.theme-auto .swagger-ui input, .theme-auto .swagger-ui select, .theme-auto .swagger-ui textarea { background: var(--color-bg-card); border-color: var(--color-border); color: var(--color-text); }
.theme-auto .swagger-ui a { color: var(--color-info); }
.theme-dark .swagger-ui { background: %s; color: %s; }
.theme-dark .swagger-ui .topbar { background: %s; }
.theme-dark .swagger-ui .info .title, .theme-dark .swagger-ui .opblock-tag { color: %s; }
.theme-dark .swagger-ui :is(p, small, span, div, td, th, code, pre, label, legend, .servers-title, .renderedMarkdown) { color: %s; }
.theme-dark .swagger-ui .opblock-summary-method, .theme-dark .swagger-ui .download-url-button { background: %s !important; color: %s !important; }
.theme-dark .swagger-ui pre { background: var(--color-code-bg); color: %s !important; }
.theme-dark .swagger-ui .servers-title { background: %s; color: %s !important; }
.theme-dark .swagger-ui pre.version { background-color: %s !important; background-image: none !important; color: %s !important; }
.theme-dark .swagger-ui .opblock.opblock-get { background: color-mix(in srgb, %s 12%%, transparent); border-color: %s; }
.theme-dark .swagger-ui .opblock.opblock-post { background: color-mix(in srgb, %s 12%%, transparent); border-color: %s; }
.theme-dark .swagger-ui .opblock.opblock-put { background: color-mix(in srgb, %s 12%%, transparent); border-color: %s; }
.theme-dark .swagger-ui .opblock.opblock-delete { background: color-mix(in srgb, %s 12%%, transparent); border-color: %s; }
.theme-dark .swagger-ui .opblock-summary-method { color: %s; }
.theme-dark .swagger-ui input, .theme-dark .swagger-ui select, .theme-dark .swagger-ui textarea { background: %s; border-color: %s; color: %s; }
.theme-dark .swagger-ui a { color: %s; }
.theme-light .swagger-ui { background: %s; color: %s; }
.theme-light .swagger-ui .topbar { background: %s; }
.theme-light .swagger-ui .info .title, .theme-light .swagger-ui .opblock-tag { color: %s; }
.theme-light .swagger-ui :is(p, small, span, div, td, th, code, pre, label, legend, .servers-title, .renderedMarkdown) { color: %s; }
.theme-light .swagger-ui .opblock-summary-method, .theme-light .swagger-ui .download-url-button { background: %s !important; color: %s !important; }
.theme-light .swagger-ui pre { background: var(--color-code-bg); color: %s !important; }
.theme-light .swagger-ui .servers-title { background: %s; color: %s !important; }
.theme-light .swagger-ui pre.version { background-color: %s !important; background-image: none !important; color: %s !important; }
.theme-light .swagger-ui .opblock.opblock-get { background: color-mix(in srgb, %s 10%%, transparent); border-color: %s; }
.theme-light .swagger-ui .opblock.opblock-post { background: color-mix(in srgb, %s 10%%, transparent); border-color: %s; }
.theme-light .swagger-ui .opblock.opblock-put { background: color-mix(in srgb, %s 10%%, transparent); border-color: %s; }
.theme-light .swagger-ui .opblock.opblock-delete { background: color-mix(in srgb, %s 10%%, transparent); border-color: %s; }
.theme-light .swagger-ui .opblock-summary-method { color: %s; }
.theme-light .swagger-ui input, .theme-light .swagger-ui select, .theme-light .swagger-ui textarea { background: %s; border-color: %s; color: %s; }
.theme-light .swagger-ui a { color: %s; }
`,
		dark.Background, dark.Foreground, dark.SurfaceAlt, dark.Foreground,
		dark.Foreground, dark.SurfaceAlt, dark.Foreground,
		dark.Foreground, dark.SurfaceAlt, dark.Foreground,
		dark.SurfaceAlt, dark.Foreground,
		dark.Info, dark.Info, dark.Success, dark.Success, dark.Warning, dark.Warning, dark.Error, dark.Error,
		dark.Info, dark.Surface, dark.Border, dark.Foreground, dark.Info,
		light.Background, light.Foreground, light.SurfaceAlt, light.Foreground,
		light.Foreground, light.SurfaceAlt, light.Foreground,
		light.Foreground, light.SurfaceAlt, light.Foreground,
		light.SurfaceAlt, light.Foreground,
		light.Info, light.Info, light.Success, light.Success, light.Warning, light.Warning, light.Error, light.Error,
		light.Info, light.Surface, light.Border, light.Foreground, light.Info)
}
