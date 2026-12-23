package server

import (
	"net/http"
	"strings"

	"github.com/apimgr/wordList/src/common/httputil"
	"github.com/apimgr/wordList/src/config"
)

func frontendNegotiationMiddleware(cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (r.Method != http.MethodGet && r.Method != http.MethodHead) || strings.HasPrefix(r.URL.Path, "/api/") || !isRenderedPageRoute(cfg, r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			accept := r.Header.Get("Accept")
			acceptsJSON := httputil.AcceptsExplicit(accept, "application/json")
			acceptsHTML := httputil.AcceptsExplicit(accept, "text/html")
			acceptsText := httputil.AcceptsExplicit(accept, "text/plain")
			if acceptsJSON || !acceptsHTML && !acceptsText && httputil.IsOurCLIClient(r) {
				if r.URL.Path == "/server/preferences/tokens" {
					writeAPIErrorCode(w, http.StatusNotAcceptable, "NOT_ACCEPTABLE", "this page has no public JSON representation")
					return
				}
				copy := r.Clone(r.Context())
				urlCopy := *r.URL
				apiPath := r.URL.Path
				if apiPath == "/healthz" {
					apiPath = "/server/healthz"
				}
				urlCopy.Path = "/api/" + configuredAPIVersion(cfg) + apiPath
				urlCopy.RawPath = ""
				copy.URL = &urlCopy
				copy.RequestURI = urlCopy.RequestURI()
				next.ServeHTTP(w, copy)
				return
			}
			if acceptsHTML {
				next.ServeHTTP(w, r)
				return
			}
			plain := acceptsText || httputil.IsNonInteractiveClient(r)
			if !plain {
				next.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == "/server/healthz" || r.URL.Path == "/healthz" {
				next.ServeHTTP(w, r)
				return
			}
			copy := r.Clone(r.Context())
			copy.Header = r.Header.Clone()
			copy.Header.Set("Accept", "text/html")
			buffered := &bufferedHTTPResponseWriter{header: make(http.Header)}
			next.ServeHTTP(buffered, copy)
			for key, values := range buffered.header {
				w.Header()[key] = append([]string(nil), values...)
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Del("Content-Length")
			w.Header().Del("Content-Encoding")
			if buffered.status != 0 {
				w.WriteHeader(buffered.status)
			}
			_, _ = w.Write([]byte(httputil.HTML2TextConverter(buffered.body.String(), 80)))
		})
	}
}

func isRenderedPageRoute(cfg *config.ServerConfig, path string) bool {
	for _, route := range registeredPageRoutes(cfg) {
		if route.method == http.MethodGet && route.rendered && routePathMatches(route.path, path) {
			return true
		}
	}
	return false
}

func routePathMatches(pattern, path string) bool {
	if pattern == path {
		return true
	}
	patternParts, pathParts := strings.Split(strings.Trim(pattern, "/"), "/"), strings.Split(strings.Trim(path, "/"), "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for index, part := range patternParts {
		placeholderStart := strings.Index(part, "{")
		placeholderEnd := strings.Index(part, "}")
		if placeholderStart >= 0 && placeholderEnd > placeholderStart {
			prefix := part[:placeholderStart]
			suffix := part[placeholderEnd+1:]
			if !strings.HasPrefix(pathParts[index], prefix) || !strings.HasSuffix(pathParts[index], suffix) {
				return false
			}
			if len(pathParts[index]) <= len(prefix)+len(suffix) {
				return false
			}
			continue
		}
		if part != pathParts[index] {
			return false
		}
	}
	return true
}
