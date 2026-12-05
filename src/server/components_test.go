package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	xhtml "golang.org/x/net/html"
)

func TestComponentGalleryCoversThemesDirectionsAndComponents(t *testing.T) {
	frames := renderGalleryFrames(t)
	if len(frames) != 4 {
		t.Fatalf("gallery frame count = %d, want 4", len(frames))
	}
	wantFrames := map[string]bool{"light:ltr": false, "light:rtl": false, "dark:ltr": false, "dark:rtl": false}
	for _, frame := range frames {
		frameKey := frame.theme + ":" + frame.dir
		if _, ok := wantFrames[frameKey]; !ok {
			t.Errorf("unexpected gallery frame %q (%q)", frameKey, frame.title)
			continue
		}
		wantFrames[frameKey] = true
		root := frame.root
		if got := attr(root, "dir"); got != frame.dir {
			t.Errorf("%s direction = %q, want %q", frame.title, got, frame.dir)
		}
		if !hasClass(root, "theme-"+frame.theme) {
			t.Errorf("%s root theme = %q", frame.title, frame.theme)
		}
		if frame.title != i18n.Translate("en", "common.theme_"+frame.theme)+" · "+i18n.Translate("en", "debug.direction_"+frame.dir) {
			t.Errorf("English gallery title %q is not localized from the English locale", frame.title)
		}
		for _, expected := range []struct{ name, value string }{
			{"aria-busy", "true"}, {"aria-pressed", "true"}, {"aria-invalid", "true"},
			{"aria-current", "page"}, {"aria-sort", "ascending"},
		} {
			if !hasAttrValue(frame.root, expected.name, expected.value) {
				t.Errorf("%s content is missing %s=%q", frame.title, expected.name, expected.value)
			}
		}
		if !hasElementAttr(frame.root, "popover") || !hasClassInTree(frame.root, "modal") {
			t.Errorf("%s content is missing modal or popover examples", frame.title)
		}
		for _, component := range componentGallerySamples {
			if !strings.Contains(frame.text, component.Name) {
				t.Errorf("%s content is missing component %q", frame.title, component.Name)
			}
		}
	}
	for title, seen := range wantFrames {
		if !seen {
			t.Errorf("gallery is missing frame %q", title)
		}
	}
}

func TestComponentGalleryUsesRequestLanguageAndDirection(t *testing.T) {
	recorder := httptest.NewRecorder()
	componentGalleryHandler(recorder, httptest.NewRequest(http.MethodGet, "/debug/components?lang=ar", nil))
	document, err := xhtml.Parse(strings.NewReader(recorder.Body.String()))
	if err != nil {
		t.Fatalf("parse component gallery: %v", err)
	}
	root := findElement(document, "html")
	if got := attr(root, "lang"); got != "ar" {
		t.Errorf("gallery language = %q, want ar", got)
	}
	if got := attr(root, "dir"); got != "rtl" {
		t.Errorf("gallery direction = %q, want rtl", got)
	}
}

func TestComponentGalleryAssetsHonorConfiguredBaseURL(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.BaseURL = "/wordlist"
	recorder := httptest.NewRecorder()
	componentGalleryHandlerWithConfig(recorder, httptest.NewRequest(http.MethodGet, "/debug/components", nil), cfg)
	body := recorder.Body.String()
	for _, asset := range []string{
		`href="/wordlist/static/css/common.css?v=`,
		`href="/wordlist/static/css/components.css?v=`,
		`href="/wordlist/static/css/public.css?v=`,
	} {
		if !strings.Contains(body, asset) {
			t.Errorf("component gallery is missing prefixed asset %s", asset)
		}
	}
	if !strings.Contains(body, "/wordlist/static/js/app.js?v=") {
		t.Error("component gallery iframe is missing its prefixed app script")
	}
	if strings.Contains(body, `href="/static/`) || strings.Contains(body, `src="../static/`) || strings.Contains(body, `href=&#34;/static/`) {
		t.Fatal("component gallery contains an unprefixed static asset")
	}
}

func TestComponentGalleryTranslationsCoverAllLocales(t *testing.T) {
	for _, lang := range i18n.Codes() {
		if translated := i18n.Translate(lang, "debug.component_gallery_title"); translated == "debug.component_gallery_title" {
			t.Errorf("locale %s is missing the gallery title", lang)
		}
		if translated := i18n.Translate(lang, "debug.component_gallery_lead"); translated == "debug.component_gallery_lead" {
			t.Errorf("locale %s is missing the gallery lead", lang)
		}
		for _, component := range componentGallerySamples {
			nameKey := "debug.gallery_text." + galleryTextKey(component.Name)
			if translated := i18n.Translate(lang, nameKey); translated == nameKey {
				t.Errorf("locale %s is missing component name translation %s", lang, nameKey)
			}
			if _, err := localizeGalleryMarkup(lang, string(component.Markup)); err != nil {
				t.Errorf("locale %s cannot localize component %q: %v", lang, component.Name, err)
			}
		}
	}
}

func TestComponentGalleryIncludesProjectFeatureComponents(t *testing.T) {
	frames := renderGalleryFrames(t)
	for _, frame := range frames {
		for _, className := range []string{"node-list", "node-item", "code-block", "code-content", "copy-btn"} {
			if !hasClassInTree(frame.root, className) {
				t.Errorf("%s content is missing URL list example class %q", frame.title, className)
			}
		}
		for _, className := range []string{
			"page-header", "health-footer",
			"breadcrumb", "markdown-content", "operator-note", "result-card", "words-results-grid", "update-notice", "theme-toggle-form", "graphiql-mount",
			"contact-review", "contact-review-email", "field-required", "honeypot",
		} {
			if !hasClassInTree(frame.root, className) {
				t.Errorf("%s content is missing project component class %q", frame.title, className)
			}
		}
	}
}

type galleryTestFrame struct {
	title string
	theme string
	dir   string
	root  *xhtml.Node
	text  string
}

func renderGalleryFrames(t *testing.T) []galleryTestFrame {
	t.Helper()
	recorder := httptest.NewRecorder()
	componentGalleryHandler(recorder, httptest.NewRequest("GET", "/debug/components", nil))
	if recorder.Code != 200 {
		t.Fatalf("gallery status = %d, want 200", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("gallery Content-Type = %q", got)
	}
	doc, err := xhtml.Parse(strings.NewReader(recorder.Body.String()))
	if err != nil {
		t.Fatalf("parse gallery document: %v", err)
	}
	var frames []galleryTestFrame
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "iframe" {
			title := attr(node, "title")
			content, ok := nodeAttr(node, "srcdoc")
			if !ok {
				t.Errorf("iframe %q has no srcdoc", title)
			} else {
				inner, parseErr := xhtml.Parse(strings.NewReader(content))
				if parseErr != nil {
					t.Errorf("parse %q srcdoc: %v", title, parseErr)
				} else {
					root := findElement(inner, "html")
					if root == nil {
						t.Errorf("%q srcdoc has no html root", title)
					} else {
						theme := "light"
						if hasClass(root, "theme-dark") {
							theme = "dark"
						}
						frames = append(frames, galleryTestFrame{title: strings.TrimSuffix(title, " component examples"), theme: theme, dir: attr(root, "dir"), root: root, text: nodeText(inner)})
					}
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(doc)
	return frames
}

func nodeAttr(node *xhtml.Node, name string) (string, bool) {
	for _, attribute := range node.Attr {
		if attribute.Key == name {
			return attribute.Val, true
		}
	}
	return "", false
}

func attr(node *xhtml.Node, name string) string {
	value, _ := nodeAttr(node, name)
	return value
}

func hasAttrValue(root *xhtml.Node, name, value string) bool {
	var found bool
	walkElements(root, func(node *xhtml.Node) {
		if got, ok := nodeAttr(node, name); ok && got == value {
			found = true
		}
	})
	return found
}

func hasElementAttr(root *xhtml.Node, name string) bool {
	var found bool
	walkElements(root, func(node *xhtml.Node) {
		if _, ok := nodeAttr(node, name); ok {
			found = true
		}
	})
	return found
}

func hasClass(root *xhtml.Node, className string) bool {
	for _, class := range strings.Fields(attr(root, "class")) {
		if class == className {
			return true
		}
	}
	return false
}

func hasClassInTree(root *xhtml.Node, className string) bool {
	var found bool
	walkElements(root, func(node *xhtml.Node) {
		if hasClass(node, className) {
			found = true
		}
	})
	return found
}

func findElement(root *xhtml.Node, name string) *xhtml.Node {
	var result *xhtml.Node
	walkElements(root, func(node *xhtml.Node) {
		if result == nil && node.Data == name {
			result = node
		}
	})
	return result
}

func nodeText(root *xhtml.Node) string {
	var text strings.Builder
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		if node.Type == xhtml.TextNode {
			text.WriteString(node.Data)
			text.WriteByte(' ')
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(root)
	return text.String()
}

func walkElements(root *xhtml.Node, visit func(*xhtml.Node)) {
	if root.Type == xhtml.ElementNode {
		visit(root)
	}
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		walkElements(child, visit)
	}
}
