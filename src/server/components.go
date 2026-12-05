package server

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"unicode"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
)

type galleryFrame struct {
	Title string
	Theme string
	Dir   string
	Lang  string
	Body  string
}

type galleryPage struct {
	Lang         string
	Dir          string
	Title        string
	Lead         string
	CommonCSS    string
	ComponentCSS string
	PublicCSS    string
	Frames       []galleryFrame
}

type galleryComponent struct {
	Name   string
	Markup template.HTML
}

var componentGalleryTemplate = template.Must(template.New("component-gallery").Funcs(template.FuncMap{
	"t": i18n.Translate,
}).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-dark">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{.Title}}</title><link rel="stylesheet" href="{{.CommonCSS}}"><link rel="stylesheet" href="{{.ComponentCSS}}"><link rel="stylesheet" href="{{.PublicCSS}}"></head>
<body><main class="container container-lg"><header class="page-header"><h1 class="page-title">{{.Title}}</h1><p class="page-lead">{{.Lead}}</p></header>
{{range .Frames}}<section class="section-card" aria-labelledby="{{.Theme}}-{{.Dir}}"><h2 id="{{.Theme}}-{{.Dir}}">{{.Title}}</h2><iframe title="{{.Title}} {{t .Lang "debug.component_examples"}}" srcdoc="{{.Body}}" loading="eager" tabindex="0"></iframe></section>{{end}}
</main></body></html>`))

var componentGallerySamples = []galleryComponent{
	{Name: "Button", Markup: `<div class="cluster"><button class="btn btn-primary">Primary</button><button class="btn btn-secondary">Secondary</button><button class="btn btn-danger">Danger</button><button class="btn btn-ghost">Ghost</button><button class="btn btn-icon" aria-label="Close">×</button><button class="theme-button">Theme</button><button class="btn btn-sm">Small</button><button class="btn">Medium</button><button class="btn btn-lg">Large</button><button class="btn btn-xl">Extra large</button><button class="btn btn--block">Block</button><button class="btn" disabled>Disabled</button><button class="btn" aria-busy="true"><span class="spinner" aria-hidden="true"></span> Loading</button><button class="btn" aria-pressed="true">Pressed</button></div>`},
	{Name: "Input, select and textarea", Markup: `<div class="stack"><input class="input input-sm" value="Small input"><input class="input" value="Default input"><input class="input input-lg" value="Large input"><input class="input" aria-invalid="true" value="Invalid input"><input class="input" disabled value="Disabled input"><input class="input" readonly value="Read only input"><select class="input"><option>Default select</option></select><textarea class="input">Default textarea</textarea></div>`},
	{Name: "Form group", Markup: `<div class="stack"><div class="form-group"><label class="form-group-label" for="gallery-input">Label</label><input class="input" id="gallery-input" aria-describedby="gallery-help"><span class="form-group-help" id="gallery-help">Help text</span></div><div class="form-group form-group--error"><label class="form-group-label" for="gallery-error-input">Invalid field</label><input class="input" id="gallery-error-input" aria-invalid="true" aria-describedby="gallery-error"><span class="form-group-error" id="gallery-error">Error text</span></div><div class="form-group form-group--success"><label class="form-group-label" for="gallery-success-input">Valid field</label><input class="input" id="gallery-success-input" aria-invalid="false" value="Accepted"></div></div>`},
	{Name: "Passphrase generator", Markup: `<form action="#gallery-generate" method="post"><div class="form-group"><label class="form-group-label" for="gallery-word-count">Label</label><input class="input" id="gallery-word-count" type="number" min="1" max="20" value="6"></div><div class="form-group"><label class="form-group-label" for="gallery-separator">Label</label><input class="input" id="gallery-separator" value="-"></div><div class="form-group"><label class="form-group-label"><input type="checkbox" checked> Enabled</label></div><button class="btn btn-primary" type="submit">Primary</button></form>`},
	{Name: "Toggle, check and radio", Markup: `<div class="stack"><label class="toggle"><input type="checkbox"><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Disabled off</span></label><label class="toggle"><input type="checkbox" checked><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Enabled</span><span class="toggle-help">On</span></label><label class="toggle toggle-sm"><input type="checkbox" disabled><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Disabled off</span></label><label class="toggle toggle-lg"><input type="checkbox" checked disabled><span class="toggle-track"><span class="toggle-thumb"></span></span><span class="toggle-label">Disabled on</span></label><label><input class="check" type="checkbox" checked><span class="check-box"></span><span class="check-label">Checked checkbox</span></label><label><input class="check" type="checkbox" disabled><span class="check-box"></span><span class="check-label">Disabled checkbox</span></label><label><input class="check" type="radio" name="gallery-radio" checked><span class="check-box"></span><span class="check-label">Selected radio</span></label><label><input class="check" type="checkbox" aria-checked="mixed" aria-label="Indeterminate checkbox"><span class="check-box"></span><span class="check-label">Mixed checkbox</span></label></div>`},
	{Name: "Tile picker", Markup: `<div class="cluster"><button class="tile tile-sm" aria-checked="false"><span class="tile-icon">◈</span><span class="tile-label">Small</span></button><button class="tile" aria-checked="true"><span class="tile-icon">✓</span><span class="tile-label">Selected</span></button><button class="tile tile-lg" aria-checked="false">Large</button><button class="tile tile-xl" disabled>Disabled</button></div>`},
	{Name: "Badge and status", Markup: `<div class="cluster"><span class="badge badge-ok">✓ OK</span><span class="badge badge-warning">! Warning</span><span class="badge badge-error">× Error</span><span class="badge badge-info">i Info</span><span class="badge badge-neutral">Neutral</span><span class="badge badge-ok badge-sm">Small</span><span class="badge badge-info badge-lg">Large</span></div><p class="status-banner status-ok"><span class="status-icon">✓</span><span class="status-text">Operational</span></p><p class="status-banner status-warning"><span class="status-icon">!</span><span class="status-text">Degraded</span></p><p class="status-banner status-error"><span class="status-icon">×</span><span class="status-text">Unavailable</span></p>`},
	{Name: "Alert and toast", Markup: `<div class="stack"><div class="alert alert-info" role="status"><strong class="alert-title">Info</strong> Informational message</div><div class="alert alert-success" role="status">Success message</div><div class="alert alert-warning" role="alert">Warning message</div><div class="alert alert-error" role="alert">Error message</div><div class="toast toast-success" role="status"><span class="toast-icon">✓</span><span class="toast-message">Saved</span><progress class="toast-progress" value="65" max="100"></progress><button class="toast-close" aria-label="Dismiss">×</button></div><div class="toast toast-info" role="status"><span class="toast-icon">i</span><span class="toast-message">Information</span></div><div class="toast toast-warning" role="alert"><span class="toast-icon">!</span><span class="toast-message">Review needed</span></div><div class="toast toast-error" role="alert"><span class="toast-icon">×</span><span class="toast-message">Action failed</span></div></div><div class="toast-container" aria-label="Notifications"></div>`},
	{Name: "Modal and popover", Markup: `<dialog class="modal" open aria-labelledby="gallery-modal-title"><h3 id="gallery-modal-title">Open dialog</h3><div class="modal-body">Dialog body with a focusable <a href="#gallery-modal-title">link</a>.</div><div class="modal-actions"><button class="btn btn-secondary">Cancel</button><button class="btn btn-primary">Save</button></div></dialog><button class="btn btn-secondary" popovertarget="gallery-popover">Open popover</button><div class="modal" id="gallery-popover" popover><div class="modal-body">Popover body</div><div class="modal-actions"><button class="btn" popovertarget="gallery-popover" popovertargetaction="hide">Close</button></div></div>`},
	{Name: "Table", Markup: `<div class="table-wrapper"><table class="data-table data-table-sm"><thead><tr><th aria-sort="ascending">Sorted</th><th>Value</th></tr></thead><tbody><tr><td>One row</td><td>One</td></tr><tr><td>Many rows</td><td>Two</td></tr></tbody></table></div><div class="table-wrapper"><table class="data-table"><tbody></tbody></table><p class="empty-state"><span class="empty-state-icon icon-hero" aria-hidden="true">✦</span><span class="empty-state-title">No rows</span><span class="empty-state-message">Try again after adding a word.</span></p></div>`},
	{Name: "Navigation and site shell", Markup: `<nav class="nav-links nav-gallery-links"><a class="nav-link" href="#gallery" aria-current="page">Current</a><a class="nav-link" href="#gallery">Link</a></nav><div class="nav-collapsed"><input class="nav-checkbox" id="gallery-nav" type="checkbox" checked aria-label="Toggle navigation"><nav class="nav-panel"><label for="gallery-nav" class="nav-close">Close</label><a class="nav-link" href="#gallery" aria-current="page">Current</a><a class="nav-link" href="#gallery">Link</a></nav><label for="gallery-nav" class="nav-overlay" aria-label="Close navigation"></label><label for="gallery-nav" class="nav-toggle" aria-label="Toggle navigation">Menu</label></div><header class="site-header"><a class="site-brand" href="#gallery">WordList</a><div class="site-header-actions"><a class="site-header-link" href="#gallery" aria-label="Action"><svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4" fill="none" stroke="currentColor"/></svg></a><form class="theme-toggle-form"><button class="theme-button" aria-label="Theme"><svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><path d="M20.5 15.5A8.5 8.5 0 0 1 8.5 3.5 8.5 8.5 0 1 0 20.5 15.5Z" fill="none" stroke="currentColor"/></svg></button></form></div></header><footer class="site-footer"><span class="footer-onion">Onion</span><span class="footer-i2p">I2P</span></footer>`},
	{Name: "Hub list and info list", Markup: `<ul class="hub-list"><li class="hub-item"><a class="hub-link" href="#gallery"><span class="hub-title">Hub entry</span><span class="hub-desc">Description</span></a></li></ul><dl class="info-list"><dt class="info-label">Name</dt><dd class="info-value">WordList</dd></dl>`},
	{Name: "Empty state, site banner and icon", Markup: `<div class="empty-state empty-state-lg"><span class="empty-state-icon icon-hero" aria-hidden="true">✦</span><span class="empty-state-title">No results</span><p class="empty-state-message">Try a different search.</p><button class="btn btn-primary">Clear filters</button></div><div class="empty-state empty-state-xl"><span class="empty-state-icon icon-hero" aria-hidden="true">✦</span><span class="empty-state-title">Nothing here yet</span><span class="empty-state-message">Create a first entry to get started.</span></div><div class="site-banner site-banner-info">Information</div><div class="site-banner site-banner-warning">Warning</div><div class="site-banner site-banner-error">Error</div><div class="site-banner site-banner-success">Success</div><span class="icon icon-sm">i</span><span class="icon">i</span><span class="icon icon-lg">i</span><span class="icon icon-xl">i</span>`},
	{Name: "Cookie banner", Markup: `<aside class="cookie-banner"><div class="cookie-banner-content"><p class="cookie-message">Cookie preferences <a class="policy-link" href="#gallery">Policy</a></p><div class="cookie-buttons"><button class="btn-decline">Decline</button><button class="btn-accept">Accept</button></div></div></aside>`},
	{Name: "Code and copy", Markup: `<pre class="code-block"><code class="code-content">printf 'example'</code></pre><button class="copy-btn" data-js-copy data-copy="printf 'example'"><span class="copy-icon">□</span><span class="copy-text">Copy</span></button><span class="copy-value">example value</span><span class="long-string">very-long-value-for-wrapping</span><code class="onion-address">example.onion</code><code class="i2p-address">example.i2p</code><code class="monospace-data">012345</code><code class="ip-address">192.0.2.1</code><code class="api-token">masked-token</code><code class="hash">abc123</code>`},
	{Name: "Stats and lists", Markup: `<div class="stats-grid"><div class="section-card">7,776 words</div></div><ul class="feature-list"><li class="feature-enabled">✓ Enabled</li><li class="feature-disabled">Unavailable</li></ul><ul class="node-list"><li class="node-item"><div class="code-block"><code class="code-content">https://node.example.com</code><button class="copy-btn" type="button" data-js-copy data-copy="https://node.example.com"><span class="copy-icon" aria-hidden="true">📋</span><span class="copy-text" aria-live="polite">Copy</span></button></div><span class="badge badge-info">Primary</span></li></ul>`},
	{Name: "Admin shell", Markup: `<div class="topbar">Top bar <button class="notification-bell" aria-label="Notifications">•</button><div class="profile-menu"><span class="avatar">WL</span><button class="dropdown-item">Profile</button></div></div><nav class="sidebar"><a class="dropdown-item" href="#gallery">Overview</a></nav><footer class="admin-footer">Administration</footer>`},
	{Name: "Form feedback and skip link", Markup: `<a class="skip-link" href="#gallery-main">Skip to content</a><div class="form-group form-group--error"><label class="form-group-label" for="feedback">Email</label><input class="input" id="feedback" aria-invalid="true" aria-describedby="feedback-error"><span class="form-group-error" id="feedback-error">Enter a valid address.</span><span class="field-required">Required</span></div>`},
	{Name: "WordList health and project components", Markup: `<div class="stack"><header class="page-header"><h3>Health</h3></header><div class="status-banner status-ok"><span class="status-icon">✓</span><span class="status-text">Healthy</span></div><dl class="info-list"><dt>Version</dt><dd>1</dd></dl><div class="stats-grid"><span>7,776 words</span></div><ul class="feature-list"><li class="feature-enabled">Enabled</li></ul><div class="health-footer">Updated</div></div><div class="grid"><section class="section-card"><h3>Primary token</h3><span class="badge badge-ok">Active</span><dl class="info-list"><dt>Created</dt><dd>Today</dd></dl><div class="cluster"><button class="btn">Manage</button></div></section></div><nav class="breadcrumb"><a href="#gallery">Home</a></nav><div class="markdown-content">Formatted content</div><div class="operator-note">Operator note</div><div class="result-card">Passphrase result</div><ul class="words-results-grid"><li>alpha</li><li>bravo</li></ul><aside class="update-notice" role="status">Update available</aside><form class="theme-toggle-form"><button class="btn">Theme</button></form><div class="graphiql-mount" aria-label="GraphQL explorer"></div><div class="cluster"><pre class="code-block"><code class="code-content">MCP endpoint</code></pre><button class="copy-btn" type="button" data-js-copy data-copy="MCP endpoint"><span class="copy-icon" aria-hidden="true">📋</span><span class="copy-text" aria-live="polite">Copy</span></button></div><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Tool</th></tr></thead><tbody><tr><td>Example</td></tr></tbody></table></div><section class="contact-review" role="region" aria-labelledby="gallery-contact-review"><h3 id="gallery-contact-review">Review submission</h3><p class="contact-review-email">person@example.test</p><span class="field-required">Required field</span></section><div class="honeypot" aria-hidden="true"></div><div class="form-actions"><button class="btn">Save</button></div></div>`},
}

func componentGalleryHandler(w http.ResponseWriter, r *http.Request) {
	componentGalleryHandlerWithConfig(w, r, nil)
}

func componentGalleryHandlerWithConfig(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig) {
	lang := i18n.LanguageFromRequest(r)
	dir := i18n.Direction(lang)
	prefix := baseURLPrefix(cfg, r)
	frames := make([]galleryFrame, 0, 4)
	for _, theme := range []string{"light", "dark"} {
		for _, direction := range []string{"ltr", "rtl"} {
			var body strings.Builder
			for _, component := range componentGallerySamples {
				markup, err := localizeGalleryMarkup(lang, string(component.Markup))
				if err != nil {
					http.Error(w, i18n.Translate(lang, "errors.component_gallery_unavailable"), http.StatusInternalServerError)
					return
				}
				body.WriteString(`<section class="section-card"><h2>`)
				body.WriteString(template.HTMLEscapeString(i18n.Translate(lang, "debug.gallery_text."+galleryTextKey(component.Name))))
				body.WriteString(`</h2>`)
				body.WriteString(markup)
				body.WriteString(`</section>`)
			}
			inner := `<!doctype html><html lang="` + template.HTMLEscapeString(lang) + `" dir="` + direction + `" class="theme-` + theme + `"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><link rel="stylesheet" href="` + template.HTMLEscapeString(assetURL(prefix, "/static/css/common.css")) + `"><link rel="stylesheet" href="` + template.HTMLEscapeString(assetURL(prefix, "/static/css/components.css")) + `"><link rel="stylesheet" href="` + template.HTMLEscapeString(assetURL(prefix, "/static/css/public.css")) + `"><script src="` + template.HTMLEscapeString(assetURL(prefix, "/static/js/app.js")) + `" defer></script></head><body><main class="container container-lg">` + body.String() + `</main></body></html>`
			themeKey := "common.theme_" + theme
			directionKey := "debug.direction_" + direction
			title := i18n.Translate(lang, themeKey) + " · " + i18n.Translate(lang, directionKey)
			frames = append(frames, galleryFrame{Title: title, Theme: theme, Dir: direction, Lang: lang, Body: inner})
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	setHTMLDocumentHeaders(w, r, http.StatusOK)
	var rendered bytes.Buffer
	page := galleryPage{
		Lang: lang, Dir: dir, Frames: frames,
		Title: i18n.Translate(lang, "debug.component_gallery_title"), Lead: i18n.Translate(lang, "debug.component_gallery_lead"),
		CommonCSS: assetURL(prefix, "/static/css/common.css"), ComponentCSS: assetURL(prefix, "/static/css/components.css"), PublicCSS: assetURL(prefix, "/static/css/public.css"),
	}
	if err := componentGalleryTemplate.Execute(&rendered, page); err != nil {
		http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.component_gallery_unavailable"), http.StatusInternalServerError)
		return
	}
	_, _ = rendered.WriteTo(w)
}

func localizeGalleryMarkup(lang, markup string) (string, error) {
	context := &html.Node{Type: html.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := html.ParseFragment(strings.NewReader(markup), context)
	if err != nil {
		return "", err
	}
	var missing string
	var translate func(*html.Node)
	translate = func(node *html.Node) {
		if node.Type == html.TextNode {
			trimmed := strings.TrimSpace(node.Data)
			if trimmed != "" && !isGalleryDataText(trimmed) {
				if key := galleryTextKey(trimmed); key != "" {
					translationKey := "debug.gallery_text." + key
					translated := i18n.Translate(lang, translationKey)
					if translated == translationKey || i18n.Translate("en", translationKey) == translationKey {
						missing = trimmed
					} else {
						start := strings.Index(node.Data, trimmed)
						node.Data = node.Data[:start] + translated + node.Data[start+len(trimmed):]
					}
				}
			}
		}
		for index := range node.Attr {
			if node.Attr[index].Key != "aria-label" && node.Attr[index].Key != "title" && node.Attr[index].Key != "placeholder" && node.Attr[index].Key != "value" && node.Attr[index].Key != "alt" && node.Attr[index].Key != "data-copy" {
				continue
			}
			value := strings.TrimSpace(node.Attr[index].Val)
			if key := galleryTextKey(value); key != "" && !isGalleryDataText(value) {
				translationKey := "debug.gallery_text." + key
				translated := i18n.Translate(lang, translationKey)
				if translated == translationKey || i18n.Translate("en", translationKey) == translationKey {
					missing = value
				} else {
					node.Attr[index].Val = translated
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			translate(child)
		}
	}
	var rendered bytes.Buffer
	for _, node := range nodes {
		translate(node)
		if err := html.Render(&rendered, node); err != nil {
			return "", err
		}
	}
	if missing != "" {
		return "", fmt.Errorf("component gallery has no translation for %q", missing)
	}
	return rendered.String(), nil
}

func isGalleryDataText(value string) bool {
	trimmed := strings.TrimSpace(value)
	if strings.HasPrefix(trimmed, "https://") || strings.HasPrefix(trimmed, "http://") {
		return true
	}
	if trimmed == "" || strings.Trim(trimmed, "0123456789.,:- ") == "" {
		return true
	}
	switch galleryTextKey(trimmed) {
	case "wordlist", "wl", "i", "onion", "i2p", "alpha", "bravo", "very_long_value_for_wrapping", "example_onion", "example_i2p", "masked_token", "abc123", "person_example_test", "printf_example", "graphql", "mcp":
		return true
	default:
		return false
	}
}

func galleryTextKey(value string) string {
	var key strings.Builder
	separator := false
	for _, character := range strings.ToLower(strings.TrimSpace(value)) {
		if unicode.IsLetter(character) || unicode.IsDigit(character) {
			if separator && key.Len() > 0 {
				key.WriteByte('_')
			}
			key.WriteRune(character)
			separator = false
		} else {
			separator = true
		}
	}
	return strings.Trim(key.String(), "_")
}
