package server

import (
	"os"
	"strings"
	"testing"
)

func readDocsScriptFixture(t *testing.T, name string) string {
	t.Helper()

	content, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(content)
}

func TestInteractiveDocsScriptsArePageScopedAndDeferred(t *testing.T) {
	head := readDocsScriptFixture(t, "templates/partial/head.tmpl")
	bodyScripts := readDocsScriptFixture(t, "templates/partial/scripts.tmpl")
	graphqlPage := readDocsScriptFixture(t, "templates/page/graphql.tmpl")
	swaggerPage := readDocsScriptFixture(t, "templates/page/swagger.tmpl")
	contactPage := readDocsScriptFixture(t, "templates/page/contact.tmpl")
	appScript := readDocsScriptFixture(t, "static/js/app.js")
	graphqlScript := readDocsScriptFixture(t, "static/js/docs-graphiql.js")
	swaggerScript := readDocsScriptFixture(t, "static/js/docs-swagger.js")

	for _, expected := range []string{
		`{{if and (not .TextBrowser) (eq .FormKind "swagger")}}`,
		`/static/vendor/swagger-ui/swagger-ui-bundle.js"}}" defer`,
		`/static/vendor/swagger-ui/swagger-ui-standalone-preset.js"}}" defer`,
		`/static/js/docs-swagger.js"}}" defer`,
		`{{if and (not .TextBrowser) (eq .FormKind "graphql")}}`,
		`/static/js/docs-graphiql.js"}}" defer`,
		`{{if and (not .TextBrowser) (eq .FormKind "contact") (eq .ContactCaptchaProvider "recaptcha")}}`,
		`https://www.google.com/recaptcha/api.js" defer`,
		`{{if and (not .TextBrowser) (eq .FormKind "contact") (eq .ContactCaptchaProvider "hcaptcha")}}`,
		`https://js.hcaptcha.com/1/api.js" defer`,
	} {
		if !strings.Contains(head, expected) {
			t.Errorf("head template is missing page-scoped deferred script rule %q", expected)
		}
	}

	if strings.Count(bodyScripts, "<script") != 1 || !strings.Contains(bodyScripts, `/static/js/app.js`) {
		t.Errorf("body script partial must contain only the shared app.js script: %s", bodyScripts)
	}
	for _, body := range []string{graphqlPage, swaggerPage, contactPage} {
		if strings.Contains(body, "<script") {
			t.Error("page template contains a script element instead of a head include")
			break
		}
	}
	if !strings.Contains(contactPage, "<noscript>") || !strings.Contains(contactPage, `name="captcha_answer"`) {
		t.Error("moving provider scripts removed the built-in no-JavaScript challenge")
	}
	if strings.Contains(appScript, "SwaggerUIBundle") || strings.Contains(appScript, "createGraphiQLFetcher") || strings.Contains(appScript, "data-graphiql") {
		t.Error("interactive documentation startup code remains in app.js")
	}
	for _, expected := range []string{"SwaggerUIBundle", "data-swagger-ui"} {
		if !strings.Contains(swaggerScript, expected) {
			t.Errorf("Swagger page script is missing %q", expected)
		}
	}
	for _, expected := range []string{"createGraphiQLFetcher", "data-graphiql", "docsScriptURL"} {
		if !strings.Contains(graphqlScript, expected) {
			t.Errorf("GraphiQL page script is missing %q", expected)
		}
	}
}

func TestPublicBodyEndsWithSharedAppScript(t *testing.T) {
	publicLayout := readDocsScriptFixture(t, "templates/layout/public.tmpl")
	bodyScripts := readDocsScriptFixture(t, "templates/partial/scripts.tmpl")
	footerCall := strings.LastIndex(publicLayout, `{{template "partial.scripts" .}}`)
	bodyClose := strings.LastIndex(publicLayout, "</body>")
	appScript := strings.Index(bodyScripts, `/static/js/app.js`)
	if footerCall < 0 || bodyClose <= footerCall || appScript < 0 || strings.Contains(bodyScripts[appScript+len(`/static/js/app.js`):], "<script") {
		t.Fatal("public body must finish with the single shared app.js script after page content and chrome")
	}
}
