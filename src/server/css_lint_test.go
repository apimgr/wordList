package server

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/tdewolff/parse/v2"
	cssparser "github.com/tdewolff/parse/v2/css"
)

const cssLayerOrder = "reset,tokens,base,components,pages,utilities"

type cssContext struct {
	kind  string
	value string
}

var cssClassPattern = regexp.MustCompile(`\.([_a-zA-Z][_a-zA-Z0-9-]*)`)

func TestEmbeddedCSSArchitecture(t *testing.T) {
	allowedLayers := map[string]map[string]bool{
		"common.css":     {"reset": true, "tokens": true, "base": true, "utilities": true},
		"components.css": {"components": true},
		"public.css":     {"pages": true},
	}
	classCatalog := cssClassCatalog()
	files := 0
	err := fs.WalkDir(staticFS, "static/css", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || path.Ext(name) != ".css" {
			return nil
		}
		files++
		base := path.Base(name)
		allowed, ok := allowedLayers[base]
		if !ok {
			t.Errorf("%s: stylesheet is not in the CSS layer catalog", name)
			return nil
		}
		source, err := fs.ReadFile(staticFS, name)
		if err != nil {
			return err
		}
		if base == "common.css" && !strings.HasPrefix(string(source), "@layer "+cssLayerOrder+";") {
			t.Errorf("%s: canonical cascade layer order must be the first statement", name)
		}
		lintEmbeddedStylesheet(t, name, string(source), allowed, classCatalog)
		lintResponsiveBreakpoints(t, name, string(source))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("no embedded CSS stylesheets were found")
	}
}

func lintResponsiveBreakpoints(t *testing.T, name, source string) {
	t.Helper()
	pattern := regexp.MustCompile(`@media\s*\(\s*min-width\s*:\s*(\d+)px\s*\)`)
	wantNames := map[string]string{"640": "sm", "768": "md", "1024": "lg", "1280": "xl"}
	for _, match := range pattern.FindAllStringSubmatchIndex(source, -1) {
		width := source[match[2]:match[3]]
		line := strings.Count(source[:match[0]], "\n") + 1
		breakpointName, ok := wantNames[width]
		if !ok {
			t.Errorf("%s:%d: viewport breakpoint %spx is not named in AI.md", name, line, width)
			continue
		}
		lineStart := strings.LastIndex(source[:match[0]], "\n") + 1
		previousLineEnd := lineStart - 2
		if previousLineEnd >= 0 && source[previousLineEnd] == '\r' {
			previousLineEnd--
		}
		previousLineStart := strings.LastIndex(source[:previousLineEnd+1], "\n") + 1
		if previousLineEnd < previousLineStart || strings.TrimSpace(source[previousLineStart:previousLineEnd+1]) != "/* "+breakpointName+" */" {
			t.Errorf("%s:%d: %spx viewport breakpoint must have a /* %s */ comment on the line above", name, line, width, breakpointName)
		}
	}
}

func lintEmbeddedStylesheet(t *testing.T, name, source string, allowedLayers map[string]bool, classCatalog map[string]bool) {
	t.Helper()
	parser := cssparser.NewParser(parse.NewInputString(source), false)
	stack := make([]cssContext, 0, 8)
	layerOrders := 0
	for {
		grammar, _, data := parser.Next()
		if grammar == cssparser.ErrorGrammar {
			break
		}
		offset := parser.Offset()
		if offset > len(source) {
			offset = len(source)
		}
		line := strings.Count(source[:offset], "\n") + 1
		values := cssParserValues(parser.Values())
		switch grammar {
		case cssparser.AtRuleGrammar:
			if strings.EqualFold(string(data), "@layer") {
				layerOrders++
				if name != "static/css/common.css" || strings.ReplaceAll(values, " ", "") != cssLayerOrder {
					t.Errorf("%s:%d: unexpected layer-order statement %q", name, line, values)
				}
			}
		case cssparser.BeginAtRuleGrammar:
			atRule := strings.TrimPrefix(strings.ToLower(string(data)), "@")
			value := ""
			if atRule == "layer" {
				value = strings.TrimSpace(values)
				if !allowedLayers[value] {
					t.Errorf("%s:%d: layer %q is not allowed in this stylesheet", name, line, value)
				}
				stack = append(stack, cssContext{kind: "layer", value: value})
			} else {
				stack = append(stack, cssContext{kind: "at-rule", value: atRule + " " + strings.TrimSpace(values)})
			}
		case cssparser.EndAtRuleGrammar:
			if len(stack) != 0 && (stack[len(stack)-1].kind == "at-rule" || stack[len(stack)-1].kind == "layer") {
				stack = stack[:len(stack)-1]
			}
		case cssparser.BeginRulesetGrammar:
			selector := values
			layer := cssCurrentLayer(stack)
			if layer == "" {
				t.Errorf("%s:%d: selector %q is outside a cascade layer", name, line, selector)
			}
			if layer != "" && !allowedLayers[layer] {
				t.Errorf("%s:%d: selector %q is in forbidden layer %q", name, line, selector, layer)
			}
			if cssSelectorHasID(selector) {
				t.Errorf("%s:%d: ID selector in %q is forbidden", name, line, selector)
			}
			if cssSelectorHasPageHook(selector) {
				t.Errorf("%s:%d: page hooks may not have stylesheet rules: %q", name, line, selector)
			}
			if layer == "components" {
				for _, item := range cssSplitSelectors(selector) {
					if cssSpecificityOverLimit(item) {
						t.Errorf("%s:%d: component selector exceeds (0,4,1): %q", name, line, item)
					}
					if bad := cssForeignBareElementDescendant(item); bad != "" {
						t.Errorf("%s:%d: component selector has bare element %q under a foreign or generic component: %q", name, line, bad, item)
					}
				}
			}
			if !cssVendorSelector(selector) {
				for _, match := range cssClassPattern.FindAllStringSubmatch(selector, -1) {
					if !classCatalog[match[1]] {
						t.Errorf("%s:%d: class .%s is absent from the component, utility, primitive, page, and rendered-template catalogs", name, line, match[1])
					}
				}
			}
			stack = append(stack, cssContext{kind: "ruleset", value: selector})
		case cssparser.EndRulesetGrammar:
			stack = popCSSContext(stack, "ruleset")
		case cssparser.DeclarationGrammar, cssparser.CustomPropertyGrammar:
			property := strings.ToLower(strings.TrimSpace(string(data)))
			value := strings.TrimSpace(values)
			layer := cssCurrentLayer(stack)
			if cssIsLogicalPropertyViolation(property, value) {
				t.Errorf("%s:%d: physical property/value %s:%s must use logical CSS", name, line, property, value)
			}
			if strings.Contains(value, "!important") && (layer != "utilities" || !cssInsideOverrideMedia(stack)) {
				t.Errorf("%s:%d: !important is allowed only in print or reduced-motion utilities", name, line)
			}
			tokenValue := strings.TrimSpace(strings.TrimSuffix(value, "!important"))
			if layer != "tokens" && cssRequiresToken(property) && !cssUsesToken(tokenValue) && !cssForcedSystemColorOverride(stack, property, value) {
				t.Errorf("%s:%d: %s value %q must use a CSS token outside the tokens layer", name, line, property, value)
			}
		}
	}
	if parser.HasParseError() {
		t.Errorf("%s: CSS parser failed: %v", name, parser.Err())
	}
	if len(stack) != 0 {
		t.Errorf("%s: parser finished with unclosed CSS contexts: %+v", name, stack)
	}
	if name == "static/css/common.css" && layerOrders != 1 {
		t.Errorf("%s: expected exactly one canonical layer-order statement, got %d", name, layerOrders)
	}
}

func cssParserValues(values []cssparser.Token) string {
	var builder strings.Builder
	for _, value := range values {
		builder.Write(value.Data)
	}
	return builder.String()
}

func popCSSContext(stack []cssContext, kind string) []cssContext {
	if len(stack) == 0 || stack[len(stack)-1].kind != kind {
		return stack
	}
	return stack[:len(stack)-1]
}

func cssCurrentLayer(stack []cssContext) string {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].kind == "layer" {
			return stack[i].value
		}
	}
	return ""
}

func cssInsideOverrideMedia(stack []cssContext) bool {
	for _, context := range stack {
		if context.kind == "at-rule" && strings.HasPrefix(context.value, "media ") {
			media := strings.ToLower(context.value)
			if strings.Contains(media, "print") || strings.Contains(media, "prefers-reduced-motion: reduce") {
				return true
			}
		}
	}
	return false
}

func cssInsideForcedColors(stack []cssContext) bool {
	for _, context := range stack {
		if context.kind == "at-rule" && strings.Contains(strings.ToLower(context.value), "forced-colors: active") {
			return true
		}
	}
	return false
}

func cssForcedSystemColorOverride(stack []cssContext, property, value string) bool {
	if !cssInsideForcedColors(stack) {
		return false
	}
	if property != "color" && property != "border-color" && property != "outline-color" {
		return false
	}
	return strings.EqualFold(value, "CanvasText") || strings.EqualFold(value, "Highlight")
}

func cssSelectorHasID(selector string) bool {
	for _, part := range cssSplitSelectors(selector) {
		inString := byte(0)
		inAttribute := false
		for i := 0; i < len(part); i++ {
			ch := part[i]
			if inString != 0 {
				if ch == inString && (i == 0 || part[i-1] != '\\') {
					inString = 0
				}
				continue
			}
			switch ch {
			case '\'', '"':
				inString = ch
			case '[':
				inAttribute = true
			case ']':
				inAttribute = false
			case '#':
				if !inAttribute && (i == 0 || part[i-1] != '\\') {
					return true
				}
			}
		}
	}
	return false
}

func cssSelectorHasPageHook(selector string) bool {
	for _, match := range cssClassPattern.FindAllStringSubmatch(selector, -1) {
		if strings.HasPrefix(match[1], "page-") && match[1] != "page-header" && match[1] != "page-title" && match[1] != "page-lead" {
			return true
		}
	}
	return false
}

func cssSplitSelectors(selector string) []string {
	parts := make([]string, 0, 1)
	start := 0
	depth := 0
	inString := byte(0)
	for i := 0; i < len(selector); i++ {
		ch := selector[i]
		if inString != 0 {
			if ch == inString && (i == 0 || selector[i-1] != '\\') {
				inString = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			inString = ch
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(selector[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(selector[start:]))
	return parts
}

func cssSpecificityOverLimit(selector string) bool {
	selector = regexp.MustCompile(`:where\([^)]*\)`).ReplaceAllString(selector, "")
	idCount, classCount, elementCount := 0, 0, 0
	inString := byte(0)
	inAttribute := false
	compoundStart := true
	for i := 0; i < len(selector); i++ {
		ch := selector[i]
		if inString != 0 {
			if ch == inString && (i == 0 || selector[i-1] != '\\') {
				inString = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			inString = ch
		case '[':
			if !inAttribute {
				classCount++
			}
			inAttribute = true
			compoundStart = false
		case ']':
			inAttribute = false
		case '#':
			idCount++
			compoundStart = false
		case '.':
			if !inAttribute {
				classCount++
			}
			compoundStart = false
		case ':':
			if !inAttribute {
				pseudoElement := i+1 < len(selector) && selector[i+1] == ':'
				if pseudoElement {
					elementCount++
					i++
				} else if !strings.HasPrefix(selector[i:], ":where(") {
					classCount++
				}
				for i+1 < len(selector) && cssNameChar(selector[i+1]) {
					i++
				}
				compoundStart = false
			}
		case ' ', '>', '+', '~', ',':
			if !inAttribute {
				compoundStart = true
			}
		case '*':
			compoundStart = false
		default:
			if !inAttribute && compoundStart && cssNameStart(ch) {
				wordEnd := i + 1
				for wordEnd < len(selector) && cssNameChar(selector[wordEnd]) {
					wordEnd++
				}
				word := strings.ToLower(selector[i:wordEnd])
				if word != "of" {
					elementCount++
				}
				i = wordEnd - 1
				compoundStart = false
			}
		}
	}
	return idCount > 0 || classCount > 4 || elementCount > 1
}

func cssNameStart(ch byte) bool {
	return ch == '_' || ch == '-' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z'
}
func cssNameChar(ch byte) bool { return cssNameStart(ch) || ch >= '0' && ch <= '9' }

func cssForeignBareElementDescendant(selector string) string {
	compounds := cssSelectorCompounds(selector)
	if len(compounds) < 2 {
		return ""
	}
	subject := strings.TrimSpace(compounds[len(compounds)-1])
	if !cssCompoundHasBareType(subject) {
		return ""
	}
	parent := strings.TrimSpace(compounds[len(compounds)-2])
	parentClass := ""
	if matches := cssClassPattern.FindStringSubmatch(parent); len(matches) > 1 {
		parentClass = matches[1]
	}
	tag := cssBareType(subject)
	if cssOwnedElements[parentClass][tag] {
		return ""
	}
	return tag
}

var cssOwnedElements = map[string]map[string]bool{
	"info-list":          {"dt": true, "dd": true},
	"data-table":         {"th": true, "td": true},
	"node-list":          {"li": true},
	"words-results-grid": {"li": true},
	"toggle":             {"input": true, "label": true},
	"form-group":         {"input": true, "label": true},
	"contact-review":     {"input": true, "label": true},
}

func cssSelectorCompounds(selector string) []string {
	var compounds []string
	start, depth := 0, 0
	inString := byte(0)
	for i := 0; i < len(selector); i++ {
		ch := selector[i]
		if inString != 0 {
			if ch == inString && (i == 0 || selector[i-1] != '\\') {
				inString = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			inString = ch
		case '[', '(':
			depth++
		case ']', ')':
			if depth > 0 {
				depth--
			}
		case ' ', '>', '+', '~':
			if depth == 0 && strings.TrimSpace(selector[start:i]) != "" {
				compounds = append(compounds, strings.TrimSpace(selector[start:i]))
				start = i + 1
			}
		}
	}
	if strings.TrimSpace(selector[start:]) != "" {
		compounds = append(compounds, strings.TrimSpace(selector[start:]))
	}
	return compounds
}

func cssCompoundHasBareType(compound string) bool {
	return cssBareType(compound) != "" && !strings.Contains(compound, ".") && !strings.Contains(compound, "#") && !strings.Contains(compound, "[")
}

func cssBareType(compound string) string {
	compound = strings.TrimSpace(compound)
	if compound == "" || compound[0] == ':' || compound[0] == '.' || compound[0] == '#' || compound[0] == '*' || compound[0] == '[' {
		return ""
	}
	end := 0
	for end < len(compound) && cssNameChar(compound[end]) {
		end++
	}
	return strings.ToLower(compound[:end])
}

func cssIsLogicalPropertyViolation(property, value string) bool {
	if strings.HasPrefix(property, "--") {
		return false
	}
	if property == "inline-size" || property == "block-size" || strings.HasSuffix(property, "-inline-size") || strings.HasSuffix(property, "-block-size") {
		return true
	}
	physical := map[string]bool{
		"left": true, "right": true, "top": true, "bottom": true,
		"margin-left": true, "margin-right": true, "padding-left": true, "padding-right": true,
		"border-left": true, "border-right": true, "border-left-color": true,
		"border-right-color": true, "border-left-width": true,
		"border-right-width": true, "border-top-left-radius": true,
		"border-top-right-radius": true, "border-bottom-left-radius": true,
		"border-bottom-right-radius": true, "float": true, "clear": true,
	}
	if physical[property] {
		return true
	}
	return property == "text-align" && (strings.Contains(value, "left") || strings.Contains(value, "right"))
}

func cssRequiresToken(property string) bool {
	switch property {
	case "color", "background", "background-color", "border", "border-color", "border-width", "border-radius", "border-top", "border-bottom", "border-inline", "border-inline-start", "border-inline-end", "border-block", "border-block-start", "border-block-end", "outline", "outline-color", "outline-offset", "box-shadow", "font-size", "font-weight", "line-height", "text-decoration-thickness", "text-underline-offset", "margin", "margin-block", "margin-block-start", "margin-block-end", "margin-inline", "margin-inline-start", "margin-inline-end", "padding", "padding-block", "padding-block-start", "padding-block-end", "padding-inline", "padding-inline-start", "padding-inline-end", "gap", "row-gap", "column-gap", "width", "height", "min-width", "max-width", "min-height", "max-height", "inset", "inset-block", "inset-inline", "inset-block-start", "inset-block-end", "inset-inline-start", "inset-inline-end", "flex-basis", "z-index", "opacity", "transform":
		return true
	}
	return false
}

func cssUsesToken(value string) bool {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "var(--") || strings.Contains(value, "%") || value == "85vw" || value == "100dvh" {
		return true
	}
	switch value {
	case "0", "1", "none", "auto", "inherit", "initial", "unset", "currentColor", "transparent", "normal":
		return true
	}
	return false
}

func cssVendorSelector(selector string) bool {
	for _, vendor := range []string{".swagger-ui", ".opblock", ".md-typeset", ".admonition", ".graphiql-container", ".CodeMirror"} {
		if strings.Contains(selector, vendor) {
			return true
		}
	}
	return false
}

func cssClassCatalog() map[string]bool {
	catalog := map[string]bool{}
	for _, class := range strings.Fields(`active no-print print-include container container-sm container-md container-lg stack stack-6 cluster grid section-card section-card--flush page-header form-actions table-wrapper btn btn-primary btn-secondary btn-danger btn-ghost btn-icon btn--block btn-sm btn-lg btn-xl input input-sm input-lg form-group form-group-label form-group-help form-group-error form-group--error form-group--success toggle toggle-track toggle-thumb toggle-label toggle-help toggle-sm toggle-lg check check-box check-label tile tile-icon tile-label tile-sm tile-lg tile-xl badge badge-ok badge-warning badge-error badge-info badge-neutral badge-sm badge-lg alert alert-title alert-danger alert-success toast toast-success toast-info toast-warning toast-error toast-icon toast-message toast-container toast-progress toast-close toast-dismissed modal modal-body modal-actions data-table nav-links nav-link nav-panel nav-toggle nav-overlay nav-checkbox nav-close site-header site-brand site-brand-logo site-header-actions site-header-link site-footer site-main hub-list hub-item hub-link hub-title hub-desc info-list info-label info-value empty-state empty-state-icon empty-state-title empty-state-message empty-state-lg empty-state-xl site-banner icon icon-sm icon-lg icon-xl icon-hero illustration cookie-banner btn-accept btn-decline status-ok status-warning status-error status-banner status-text spinner code-block copy-btn copy-icon copy-text copy-value long-string onion-address i2p-address monospace-data ip-address api-token hash stats-grid feature-list feature-enabled feature-disabled node-list node-item topbar sidebar admin-footer dropdown-item notification-bell profile-menu avatar skip-link theme-dark theme-light theme-auto visually-hidden text-start text-center text-end text-muted text-mono nowrap break-anywhere truncate mt-0 mt-1 mt-2 mt-3 mt-4 mt-6 mt-8 mb-0 mb-1 mb-2 mb-3 mb-4 mb-6 mb-8 gap-1 gap-2 gap-3 gap-4 gap-6`) {
		catalog[class] = true
	}
	for _, source := range []struct {
		file fs.FS
		root string
	}{{file: pageTemplates, root: "templates"}, {file: staticFS, root: "static"}} {
		_ = fs.WalkDir(source.file, source.root, func(name string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			if path.Ext(name) != ".tmpl" && path.Ext(name) != ".html" && path.Ext(name) != ".js" {
				return nil
			}
			contents, err := fs.ReadFile(source.file, name)
			if err != nil {
				return err
			}
			for _, match := range regexp.MustCompile(`\bclass\s*=\s*["']([^"']*)["']`).FindAllStringSubmatch(string(contents), -1) {
				for _, class := range strings.Fields(match[1]) {
					if strings.HasPrefix(class, "{{") || strings.Contains(class, "}}") {
						continue
					}
					catalog[class] = true
				}
			}
			for _, match := range regexp.MustCompile(`classList\.(?:add|remove|toggle)\(["']([^"']+)`).FindAllStringSubmatch(string(contents), -1) {
				catalog[match[1]] = true
			}
			return nil
		})
	}
	for _, sample := range componentGallerySamples {
		for _, match := range regexp.MustCompile(`\bclass\s*=\s*["']([^"']*)["']`).FindAllStringSubmatch(string(sample.Markup), -1) {
			for _, class := range strings.Fields(match[1]) {
				catalog[class] = true
			}
		}
	}
	return catalog
}

func TestCSSLintHelpers(t *testing.T) {
	tests := []struct {
		name string
		fn   func() bool
		want bool
	}{
		{name: "id selector", fn: func() bool { return cssSelectorHasID(".card #primary") }, want: true},
		{name: "attribute hash is not id", fn: func() bool { return cssSelectorHasID(`[href="#top"]`) }, want: false},
		{name: "specificity limit", fn: func() bool { return cssSpecificityOverLimit(".a.b.c.d.e") }, want: true},
		{name: "allowed specificity", fn: func() bool { return cssSpecificityOverLimit(".toggle input:checked + .toggle-track") }, want: false},
		{name: "where contributes zero specificity", fn: func() bool {
			return cssSpecificityOverLimit(`:where([dir="rtl"]) .toggle input:checked + .toggle-track .toggle-thumb`)
		}, want: false},
		{name: "overflow axis is explicitly physical", fn: func() bool { return cssIsLogicalPropertyViolation("overflow-x", "auto") }, want: false},
		{name: "physical sizing property is allowed", fn: func() bool { return cssIsLogicalPropertyViolation("min-width", "0") }, want: false},
		{name: "inline sizing property is forbidden", fn: func() bool { return cssIsLogicalPropertyViolation("inline-size", "100%") }, want: true},
		{name: "block sizing property is forbidden", fn: func() bool { return cssIsLogicalPropertyViolation("max-block-size", "100%") }, want: true},
		{name: "page hook", fn: func() bool { return cssSelectorHasPageHook(".page-health .section-card") }, want: true},
		{name: "foreign bare element", fn: func() bool { return cssForeignBareElementDescendant(".section-card h2") != "" }, want: true},
		{name: "owned bare element", fn: func() bool { return cssForeignBareElementDescendant(".info-list dt") != "" }, want: false},
		{name: "shared page heading component", fn: func() bool { return cssSelectorHasPageHook(".page-header .page-title") }, want: false},
		{name: "print override media", fn: func() bool { return cssInsideOverrideMedia([]cssContext{{kind: "at-rule", value: "media print"}}) }, want: true},
		{name: "reduced motion override media", fn: func() bool {
			return cssInsideOverrideMedia([]cssContext{{kind: "at-rule", value: "media (prefers-reduced-motion: reduce)"}})
		}, want: true},
		{name: "ordinary media does not allow important", fn: func() bool {
			return cssInsideOverrideMedia([]cssContext{{kind: "at-rule", value: "media (min-width: 768px)"}})
		}, want: false},
		{name: "forced colors system color exception", fn: func() bool {
			return cssForcedSystemColorOverride([]cssContext{{kind: "at-rule", value: "media (forced-colors: active)"}}, "border-color", "CanvasText")
		}, want: true},
		{name: "forced colors do not exempt dimensions", fn: func() bool {
			return cssForcedSystemColorOverride([]cssContext{{kind: "at-rule", value: "media (forced-colors: active)"}}, "font-size", "42px")
		}, want: false},
		{name: "forced colors do not exempt other literal colors", fn: func() bool {
			return cssForcedSystemColorOverride([]cssContext{{kind: "at-rule", value: "media (forced-colors: active)"}}, "border-color", "red")
		}, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.fn(); got != test.want {
				t.Fatalf("got %t, want %t", got, test.want)
			}
		})
	}
}

func Example_cssCurrentLayer() {
	stack := []cssContext{{kind: "layer", value: "components"}, {kind: "media", value: "(min-width: 768px)"}}
	fmt.Println(cssCurrentLayer(stack))
	// Output: components
}
