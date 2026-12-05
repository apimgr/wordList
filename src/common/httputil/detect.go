package httputil

import (
	"net/http"
	"strings"
)

var httpToolUserAgents = []string{
	"curl/", "wget/", "httpie/", "xh/", "hurl/", "libcurl/",
	"python-requests/", "python-urllib/", "python-httpx/", "aiohttp/", "urllib3/",
	"go-http-client/", "go-resty/", "fasthttp", "reqwest/", "ureq/", "hyper/",
	"axios/", "node-fetch/", "undici", "superagent/", "deno/", "bun/",
	"okhttp/", "apache-httpclient/", "java/", "guzzlehttp/", "libwww-perl/", "lwp-trivial/", "faraday", "dart/", "windowspowershell/",
	"postmanruntime/", "insomnia/", "bruno-runtime/", "k6/",
}

var textBrowserUserAgents = []string{"lynx/", "w3m/", "links ", "links/", "elinks/", "browsh/", "carbonyl/", "netsurf"}

// IsOurCLIClient identifies the interactive project CLI, which renders JSON itself.
func IsOurCLIClient(r *http.Request) bool {
	return r != nil && strings.HasPrefix(strings.ToLower(r.UserAgent()), "wordlist-cli/")
}

// IsTextBrowser identifies interactive text browsers that need no-JavaScript HTML.
func IsTextBrowser(r *http.Request) bool {
	if r == nil {
		return false
	}
	userAgent := strings.ToLower(r.UserAgent())
	for _, browser := range textBrowserUserAgents {
		if strings.Contains(userAgent, browser) {
			return true
		}
	}
	return false
}

// IsHTTPTool identifies non-interactive HTTP clients that need formatted text.
func IsHTTPTool(r *http.Request) bool {
	if r == nil {
		return false
	}
	userAgent := strings.ToLower(r.UserAgent())
	if userAgent == "" {
		return false
	}
	for _, tool := range httpToolUserAgents {
		if strings.Contains(userAgent, tool) {
			return true
		}
	}
	return false
}

// IsNonInteractiveClient returns true only for HTTP tools, not the project CLI or text browsers.
func IsNonInteractiveClient(r *http.Request) bool {
	return !IsOurCLIClient(r) && !IsTextBrowser(r) && IsHTTPTool(r)
}
