package server

import (
	"io/fs"
	"net/url"
	"strings"
	"testing"
)

func TestPublicPageStylesProvideResponsiveOfflineAndLongStringSupport(t *testing.T) {
	styles, err := fs.ReadFile(staticFS, "static/css/public.css")
	if err != nil {
		t.Fatal(err)
	}
	components, err := fs.ReadFile(staticFS, "static/css/components.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"@layer pages",
		"@media (min-width: 768px)",
		"@media (min-width: 1024px)",
		"@media (prefers-reduced-motion: reduce)",
		".offline-indicator",
		".long-string",
		"word-break: break-all",
		"font-family: var(--font-mono)",
	} {
		if !strings.Contains(string(styles), required) {
			t.Errorf("public page stylesheet is missing %q", required)
		}
	}
	for _, required := range []string{".onion-address", ".i2p-address", "overflow-x: auto", "white-space: nowrap", "-webkit-overflow-scrolling: touch"} {
		if !strings.Contains(string(components), required) {
			t.Errorf("shared component stylesheet is missing scroll-box rule %q", required)
		}
	}
	for _, required := range []string{
		".site-header {", ".site-header-actions {", "flex-wrap: nowrap",
		`.nav-link[aria-current="page"]`,
		".node-list { display: flex; flex-direction: column;",
		".node-list > .node-item { display: flex; min-width: 0; flex-wrap: wrap; align-items: center;",
		".node-list .code-block { flex: 1; min-width: 0; }",
	} {
		if !strings.Contains(string(components), required) {
			t.Errorf("shared component stylesheet is missing conformance rule %q", required)
		}
	}
	if strings.Contains(string(components), ".active") {
		t.Error("shared component stylesheet uses the forbidden active navigation class")
	}
}

func TestServiceWorkerRetriesWithinOneNavigationBudgetAndBuildsOfflinePage(t *testing.T) {
	worker, err := fs.ReadFile(staticFS, "static/sw.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(worker)
	for _, required := range []string{
		"const NAV_TIMEOUT_MS = 8000;",
		"const deadline = Date.now() + NAV_TIMEOUT_MS;",
		"fetchWithTimeout(request, NAV_TIMEOUT_MS)",
		"if (error?.navigationTimeout) throw error;",
		"const remaining = deadline - Date.now();",
		"fetchWithTimeout(request, remaining)",
		"const offline = self.navigator.onLine === false;",
		"<meta name=\"color-scheme\" content=\"dark light\">",
		"<meta http-equiv=\"refresh\" content=\"10\">",
		"strings.unavailable_message",
		"status: 503",
	} {
		if !strings.Contains(source, required) {
			t.Errorf("service worker is missing navigation/offline behavior %q", required)
		}
	}
}

func TestContactFieldAttrsOnlyMarksKnownInvalidField(t *testing.T) {
	page := shellPage{
		Error:                "The submitted information is invalid.",
		ContactInvalidFields: map[string]bool{"email": true},
	}
	if got := string(contactFieldAttrs(page, "email")); got != `aria-invalid="true" aria-describedby="page-error" autofocus` {
		t.Fatalf("invalid field attributes = %q", got)
	}
	if got := string(contactFieldAttrs(page, "subject")); got != "" {
		t.Fatalf("unmarked field attributes = %q", got)
	}
	if got := string(contactFieldAttrs(shellPage{ContactInvalidFields: map[string]bool{"email": true}}, "email")); got != "" {
		t.Fatalf("attributes without an error summary = %q", got)
	}
}

func TestPageFocusTargetsAreFocusableAndInvalidFieldsReceiveAutofocus(t *testing.T) {
	content, err := fs.ReadFile(pageTemplates, "templates/page/content.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{`<main id="main-content" tabindex="-1" class="site-main`, `<h1 class="page-title" tabindex="-1">`} {
		if !strings.Contains(string(content), target) {
			t.Errorf("shared page template is missing focus target %q", target)
		}
	}
	script, err := fs.ReadFile(staticFS, "static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, focusBehavior := range []string{`[aria-invalid="true"]`, `mainContent?.querySelector("h1")`, `initialFocusTarget?.focus`} {
		if !strings.Contains(string(script), focusBehavior) {
			t.Errorf("application script is missing focus behavior %q", focusBehavior)
		}
	}
	page := shellPage{Error: "The submitted information is invalid.", ContactInvalidFields: map[string]bool{"name": true, "email": true}}
	if got := string(contactFieldAttrs(page, "name")); !strings.Contains(got, "autofocus") {
		t.Fatalf("first invalid field attributes = %q", got)
	}
	if got := string(contactFieldAttrs(page, "email")); strings.Contains(got, "autofocus") {
		t.Fatalf("later invalid field unexpectedly receives autofocus: %q", got)
	}
}

func TestPublicBodyChromeTemplatesFollowCanonicalOrder(t *testing.T) {
	for _, name := range []string{"public.tmpl", "text.tmpl"} {
		layout, err := fs.ReadFile(pageTemplates, "templates/layout/"+name)
		if err != nil {
			t.Fatal(err)
		}
		markup := string(layout)
		markers := []string{
			`href="#main-content"`, `href="#navigation"`, `{{range .Announcements}}`, `id="banner-dock"`, `data-update-available=`,
			`type="checkbox"`, `{{template "partial.public.header" .}}`, `{{template "page.content" .}}`,
			`{{template "partial.public.footer" .}}`, `{{template "partial.public.nav-drawer" .}}`,
			`id="toast-container"`, `{{template "partial.public.consent-modal" .}}`,
		}
		previous := -1
		for _, marker := range markers {
			position := strings.Index(markup, marker)
			if position <= previous {
				t.Fatalf("%s body chrome marker %q is missing or out of order at %d after %d", name, marker, position, previous)
			}
			previous = position
		}
		bodyStart := strings.Index(markup, "<body")
		if bodyStart < 0 {
			t.Fatalf("%s layout is missing body", name)
		}
		bodyEnd := strings.Index(markup[bodyStart:], ">")
		if bodyEnd < 0 || strings.Contains(markup[bodyStart:bodyStart+bodyEnd], "data-") {
			t.Fatalf("%s body has page data attributes instead of class only", name)
		}
		if strings.Contains(markup, "aria-controls=") {
			t.Fatalf("%s navigation checkbox has a forbidden aria-controls attribute", name)
		}
	}

	toast, err := fs.ReadFile(pageTemplates, "templates/layout/public.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	markup := string(toast)
	for _, attribute := range []string{"data-toast-duration=", "data-toast-warning-duration=", "data-toast-dismiss-label="} {
		if !strings.Contains(markup, `id="toast-container"`) || !strings.Contains(markup, attribute) {
			t.Fatalf("toast region is missing %q", attribute)
		}
	}
}

func TestContactShapeInvalidFieldsIdentifiesVisibleInputs(t *testing.T) {
	values := url.Values{
		"name":         {""},
		"email":        {"not-an-email"},
		"request_kind": {"unknown"},
		"subject":      {"Privacy request"},
		"message":      {"Please help."},
	}
	invalid := contactShapeInvalidFields("privacy", values)
	for _, field := range []string{"name", "email", "request_kind"} {
		if !invalid[field] {
			t.Errorf("expected %q to be marked invalid", field)
		}
	}
	for _, field := range []string{"subject", "message"} {
		if invalid[field] {
			t.Errorf("did not expect %q to be marked invalid", field)
		}
	}
}
