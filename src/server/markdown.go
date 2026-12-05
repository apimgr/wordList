package server

import (
	"bytes"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	commonformat "github.com/apimgr/wordList/src/common/format"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

var markdownPolicy = bluemonday.UGCPolicy()
var operatorContentPolicy = func() *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("a", "blockquote", "br", "code", "del", "dd", "div", "dl", "dt", "em", "h2", "h3", "h4", "h5", "h6", "hr", "li", "ol", "p", "pre", "strong", "sub", "sup", "table", "tbody", "td", "th", "thead", "tr", "ul")
	policy.AllowAttrs("href").OnElements("a")
	policy.AllowAttrs("colspan", "rowspan").OnElements("td", "th")
	policy.AllowURLSchemes("https", "mailto")
	policy.AllowRelativeURLs(true)
	return policy
}()
var operatorChromePolicy = func() *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "a", "img")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	policy.AllowAttrs("class", "id").Globally()
	policy.AllowURLSchemes("https")
	policy.AllowRelativeURLs(true)
	policy.RequireNoReferrerOnLinks(true)
	return policy
}()
var helpMarkdownPolicy = func() *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("a", "blockquote", "br", "code", "del", "em", "h1", "h2", "h3", "h4", "h5", "h6", "li", "ol", "p", "pre", "strong", "ul")
	policy.AllowAttrs("href").OnElements("a")
	policy.AllowURLSchemes("https")
	policy.AllowRelativeURLs(true)
	return policy
}()

func markdownToHTML(source string) template.HTML {
	var rendered bytes.Buffer
	if err := goldmark.Convert([]byte(source), &rendered); err != nil {
		return template.HTML(template.HTMLEscapeString(source))
	}
	return template.HTML(markdownPolicy.SanitizeBytes(rendered.Bytes()))
}

func operatorHTML(cfg *config.ServerConfig, r *http.Request, name string) template.HTML {
	format, body, ok := cfg.OperatorContent(name, i18n.LanguageFromRequest(r))
	if !ok {
		return ""
	}
	body = expandOperatorVariables(body, r, i18n.LanguageFromRequest(r))
	if (name == "header" || name == "footer") && strings.TrimSpace(body) == "" {
		return ""
	}
	var rendered bytes.Buffer
	switch format {
	case "md":
		if err := goldmark.Convert([]byte(body), &rendered); err != nil {
			return ""
		}
	case "html":
		rendered.WriteString(body)
	case "txt":
		for index, paragraph := range strings.Split(strings.TrimSpace(body), "\n\n") {
			if index > 0 {
				rendered.WriteString("\n")
			}
			rendered.WriteString("<p>")
			rendered.WriteString(strings.Join(escapeTextLines(paragraph), "<br>"))
			rendered.WriteString("</p>")
		}
	}
	policy := operatorContentPolicy
	if name == "header" || name == "footer" {
		policy = operatorChromePolicy
	}
	sanitized := policy.SanitizeBytes(rendered.Bytes())
	fragment, err := xhtml.ParseFragment(bytes.NewReader(sanitized), &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div})
	if err != nil {
		return ""
	}
	var output bytes.Buffer
	for _, node := range fragment {
		stripOperatorContactLinks(node, baseURLPrefix(cfg, r))
		if err := xhtml.Render(&output, node); err != nil {
			return ""
		}
	}
	return template.HTML(output.String())
}

func expandOperatorVariables(body string, request *http.Request, lang string) string {
	builtAt := ""
	if parsed, err := time.Parse(time.RFC3339, buildDate); err == nil {
		builtAt = formatTimeForRequest(request, parsed, lang)
	}
	now := time.Now()
	if IsTorRequest(request) {
		now = now.UTC()
	} else if location, err := time.LoadLocation(commonformat.ConfiguredTimeZone()); err == nil {
		now = now.In(location)
	}
	return strings.NewReplacer(
		"{current_year}", strconv.Itoa(now.Year()),
		"{project_name}", "wordList",
		"{project_org}", "apimgr",
		"{project_version}", serverVersion,
		"{build_datetime}", builtAt,
		"{onion_address}", "",
		"{i2p_address}", "",
	).Replace(body)
}

func escapeTextLines(value string) []string {
	lines := strings.Split(value, "\n")
	for index, line := range lines {
		lines[index] = template.HTMLEscapeString(line)
	}
	return lines
}

func stripOperatorContactLinks(node *xhtml.Node, basePath string) {
	if node.Type == xhtml.ElementNode && node.Data == "a" {
		attributes := node.Attr[:0]
		for _, attribute := range node.Attr {
			if attribute.Key == "href" {
				parsed, err := url.Parse(attribute.Val)
				if err == nil && strings.HasSuffix(strings.TrimRight(parsed.Path, "/"), "/server/contact") {
					continue
				}
				if err == nil && parsed.Host == "" && strings.HasPrefix(attribute.Val, "/") && !strings.HasPrefix(attribute.Val, "//") {
					attribute.Val = relativePath(basePath, attribute.Val)
				}
			}
			attributes = append(attributes, attribute)
		}
		node.Attr = attributes
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		stripOperatorContactLinks(child, basePath)
	}
}

func helpMarkdownToHTML(source, basePath string) template.HTML {
	var rendered bytes.Buffer
	if err := goldmark.Convert([]byte(source), &rendered); err != nil {
		return template.HTML(template.HTMLEscapeString(source))
	}
	sanitized := helpMarkdownPolicy.SanitizeBytes(rendered.Bytes())
	fragment, err := xhtml.ParseFragment(bytes.NewReader(sanitized), &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div})
	if err != nil {
		return template.HTML(template.HTMLEscapeString(source))
	}
	var output bytes.Buffer
	for _, node := range fragment {
		sanitizeHelpMarkdownNode(node, basePath)
		if err := xhtml.Render(&output, node); err != nil {
			return template.HTML(template.HTMLEscapeString(source))
		}
	}
	return template.HTML(output.String())
}

func sanitizeHelpMarkdownNode(node *xhtml.Node, basePath string) {
	if node.Type == xhtml.ElementNode {
		switch node.Data {
		case "h1", "h2":
			node.Data, node.DataAtom = "h3", atom.H3
		case "h3":
			node.Data, node.DataAtom = "h4", atom.H4
		case "h4":
			node.Data, node.DataAtom = "h5", atom.H5
		case "h5", "h6":
			node.Data, node.DataAtom = "h6", atom.H6
		}
	}
	if node.Type == xhtml.ElementNode && node.Data == "a" {
		attributes := node.Attr[:0]
		for _, attribute := range node.Attr {
			if attribute.Key == "href" {
				if !allowedHelpURL(attribute.Val) {
					continue
				}
				if strings.HasPrefix(attribute.Val, "/") && !strings.HasPrefix(attribute.Val, "//") {
					attribute.Val = relativePath(basePath, attribute.Val)
				}
			}
			attributes = append(attributes, attribute)
		}
		node.Attr = attributes
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		sanitizeHelpMarkdownNode(child, basePath)
	}
}

func stripExternalHTMLLinks(content []byte, allowedOrigin, allowedEmail string) bytes.Buffer {
	var output bytes.Buffer
	document, err := xhtml.Parse(bytes.NewReader(content))
	if err != nil {
		output.Write(content)
		return output
	}
	stripExternalHTMLAttributes(document, allowedOrigin, allowedEmail)
	if err := xhtml.Render(&output, document); err != nil {
		output.Reset()
		output.Write(content)
	}
	return output
}

func stripExternalHTMLAttributes(node *xhtml.Node, allowedOrigin, allowedEmail string) {
	if node.Type == xhtml.ElementNode {
		attributes := node.Attr[:0]
		for _, attribute := range node.Attr {
			if attribute.Key == "href" || attribute.Key == "src" || attribute.Key == "action" {
				parsed, err := url.Parse(strings.TrimSpace(attribute.Val))
				isAllowedOrigin := false
				if err == nil && parsed.IsAbs() {
					origin, originErr := url.Parse(allowedOrigin)
					isAllowedOrigin = originErr == nil && strings.EqualFold(parsed.Scheme, origin.Scheme) && strings.EqualFold(parsed.Host, origin.Host)
				}
				isAllowedMailto := err == nil && strings.EqualFold(parsed.Scheme, "mailto") && strings.EqualFold(parsed.Opaque, allowedEmail)
				if err != nil || parsed.IsAbs() && !isAllowedOrigin && !isAllowedMailto || parsed.Host != "" && !isAllowedOrigin || strings.HasPrefix(attribute.Val, "//") {
					continue
				}
			}
			attributes = append(attributes, attribute)
		}
		node.Attr = attributes
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		stripExternalHTMLAttributes(child, allowedOrigin, allowedEmail)
	}
}

func allowedHelpURL(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return false
	}
	if parsed.IsAbs() {
		return strings.EqualFold(parsed.Scheme, "https")
	}
	return parsed.Host == "" && !strings.HasPrefix(value, "//")
}
