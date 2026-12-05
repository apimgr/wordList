package httputil

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientDetection(t *testing.T) {
	tests := []struct {
		name        string
		userAgent   string
		ourCLI      bool
		textBrowser bool
		httpTool    bool
	}{
		{name: "project CLI", userAgent: "wordList-cli/1.2.3", ourCLI: true},
		{name: "text browser", userAgent: "Lynx/2.8.9", textBrowser: true},
		{name: "curl", userAgent: "curl/8.0", httpTool: true},
		{name: "python requests", userAgent: "python-requests/2.0", httpTool: true},
		{name: "empty user agent"},
		{name: "browser", userAgent: "Mozilla/5.0"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", "/", nil)
			request.Header.Set("User-Agent", test.userAgent)
			if got := IsOurCLIClient(request); got != test.ourCLI {
				t.Errorf("IsOurCLIClient() = %t, want %t", got, test.ourCLI)
			}
			if got := IsTextBrowser(request); got != test.textBrowser {
				t.Errorf("IsTextBrowser() = %t, want %t", got, test.textBrowser)
			}
			if got := IsHTTPTool(request); got != test.httpTool {
				t.Errorf("IsHTTPTool() = %t, want %t", got, test.httpTool)
			}
			if got := IsNonInteractiveClient(request); got != test.httpTool {
				t.Errorf("IsNonInteractiveClient() = %t, want %t", got, test.httpTool)
			}
		})
	}
}

func TestAcceptsExplicitMatchesExactMediaRanges(t *testing.T) {
	tests := []struct {
		name      string
		accept    string
		mediaType string
		want      bool
	}{
		{name: "exact", accept: "application/json", mediaType: "application/json", want: true},
		{name: "case insensitive", accept: "Application/JSON", mediaType: "application/json", want: true},
		{name: "other parameters", accept: "application/json; charset=utf-8; profile=compact", mediaType: "application/json", want: true},
		{name: "another range", accept: "text/plain, application/json", mediaType: "application/json", want: true},
		{name: "zero quality", accept: "application/json;q=0", mediaType: "application/json"},
		{name: "zero quality among ranges", accept: "application/json;q=0, text/plain", mediaType: "application/json"},
		{name: "invalid quality", accept: "application/json;q=invalid", mediaType: "application/json"},
		{name: "quality above one", accept: "application/json;q=2", mediaType: "application/json"},
		{name: "jsonp is different", accept: "application/jsonp", mediaType: "application/json"},
		{name: "json sequence is different", accept: "application/json-seq", mediaType: "application/json"},
		{name: "wildcard is not explicit", accept: "*/*", mediaType: "application/json"},
		{name: "subtype wildcard is not explicit", accept: "text/*", mediaType: "text/plain"},
		{name: "malformed range", accept: "application/json; broken=\"", mediaType: "application/json"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := AcceptsExplicit(test.accept, test.mediaType); got != test.want {
				t.Errorf("AcceptsExplicit(%q, %q) = %t, want %t", test.accept, test.mediaType, got, test.want)
			}
		})
	}
}

func TestHTML2TextConverter(t *testing.T) {
	markup := `<main><h1>Example page</h1><h2>Section</h2><h3>Subsection</h3><p>` + strings.Repeat("Readable words ", 12) + `</p><strong>bold</strong><em>italic</em><code>value</code><br><ul><li>First item</li><li>Second item</li></ul><ol><li>One</li><li>Two</li></ol><pre>line one\nline two</pre><blockquote>Quoted text</blockquote><table><tr><th>Key</th><th>Value</th></tr><tr><td>mode</td><td>ready</td></tr></table><hr><a href="/next">Next page</a><form>hidden form</form><input value="secret"><button>hidden button</button><script>secret()</script><style>.hidden{}</style></main>`
	result := HTML2TextConverter(markup, 40)
	for _, expected := range []string{"═", "EXAMPLE PAGE", "─── Section ───", "► Subsection", "*bold*", "_italic_", "`value`", "• First item", "1. One", "    line one", "│ Quoted text", "┼", "Next page [/next]"} {
		if !strings.Contains(result, expected) {
			t.Errorf("converted HTML is missing %q: %s", expected, result)
		}
	}
	for _, forbidden := range []string{"hidden form", "hidden button", "secret()", ".hidden"} {
		if strings.Contains(result, forbidden) {
			t.Errorf("converted HTML includes %q: %s", forbidden, result)
		}
	}
	if !strings.HasSuffix(result, "\n") {
		t.Fatalf("converted HTML lacks its trailing newline: %q", result)
	}
}

func TestHTML2TextFallback(t *testing.T) {
	if got := HTML2TextConverter("<p>fallback &amp; text</p>", 0); !strings.Contains(got, "fallback & text") {
		t.Fatalf("HTML2TextConverter() = %q", got)
	}
}
