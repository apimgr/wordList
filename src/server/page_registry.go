package server

import "github.com/apimgr/wordList/src/config"

type registeredHubPage struct {
	hub      string
	path     string
	titleKey string
	descKey  string
	order    int
	enabled  func(*config.ServerConfig) bool
}

type registeredPageRoute struct {
	method    string
	path      string
	rendered  bool
	condition string
}

var hubPageRegistry = []registeredHubPage{
	{hub: "help", path: "/server/help/mcp", titleKey: "page.mcp_title", descKey: "page.mcp_lead", order: 1, enabled: alwaysHubPageEnabled},
	{hub: "preferences", path: "/server/preferences/tokens", titleKey: "token.title", descKey: "token.lead", order: 1, enabled: alwaysHubPageEnabled},
	{hub: "preferences", path: "/server/preferences/sync", titleKey: "page.sync_title", descKey: "page.sync_lead", order: 2, enabled: alwaysHubPageEnabled},
}

var pageRouteRegistry = []registeredPageRoute{
	{method: "GET", path: "/server", rendered: false},
	{method: "GET", path: "/server/tracking.js", rendered: false},
	{method: "GET", path: "/static/css/swagger-theme.css", rendered: false},
	{method: "GET", path: "/static/css/graphql-theme.css", rendered: false},
	{method: "GET", path: "/static/graphql-themes.json", rendered: false},
	{method: "GET", path: "/", rendered: true},
	{method: "GET", path: "/generate", rendered: true},
	{method: "POST", path: "/generate", rendered: true},
	{method: "GET", path: "/search", rendered: true},
	{method: "GET", path: "/server/about", rendered: true},
	{method: "GET", path: "/server/help", rendered: true},
	{method: "GET", path: "/server/privacy", rendered: true},
	{method: "GET", path: "/server/terms", rendered: true},
	{method: "GET", path: "/server/contact", rendered: true},
	{method: "POST", path: "/server/contact", rendered: true},
	{method: "GET", path: "/server/dpo", rendered: true},
	{method: "GET", path: "/server/security", rendered: true},
	{method: "GET", path: "/server/security/policy", rendered: true},
	{method: "GET", path: "/server/security/thanks", rendered: true},
	{method: "GET", path: "/server/security/report/{tracking_id}", rendered: true},
	{method: "GET", path: "/server/preferences", rendered: true},
	{method: "POST", path: "/server/preferences", rendered: true},
	{method: "GET", path: "/server/healthz", rendered: true},
	{method: "GET", path: "/healthz", rendered: true, condition: "server.healthz.root.enabled"},
	{method: "GET", path: "/server/docs/swagger", rendered: true},
	{method: "GET", path: "/server/docs/graphql", rendered: true},
	{method: "GET", path: "/static/*"},
	{method: "HEAD", path: "/static/*"},
	{method: "GET", path: "/locales/{lang}.json"},
	{method: "GET", path: "/robots.txt"},
	{method: "GET", path: "/sitemap.xml"},
	{method: "GET", path: "/sitemap-{n}.xml"},
	{method: "GET", path: "/feed.xml"},
	{method: "GET", path: "/rss.xml"},
	{method: "GET", path: "/.well-known/llms.txt"},
	{method: "HEAD", path: "/.well-known/llms.txt"},
	{method: "GET", path: "/llms.txt"},
	{method: "GET", path: "/.well-known/security.txt"},
	{method: "HEAD", path: "/.well-known/security.txt"},
	{method: "GET", path: "/.well-known/pgp-key.asc"},
	{method: "HEAD", path: "/.well-known/pgp-key.asc"},
	{method: "GET", path: "/.well-known/openpgpkey/hu/{hash}"},
	{method: "GET", path: "/.well-known/openpgpkey/policy"},
	{method: "GET", path: "/manifest.json"},
	{method: "GET", path: "/sw.js"},
}

func alwaysHubPageEnabled(*config.ServerConfig) bool { return true }

func registeredHubPages(cfg *config.ServerConfig) []registeredHubPage {
	pages := make([]registeredHubPage, 0, len(hubPageRegistry))
	for _, page := range hubPageRegistry {
		if page.enabled != nil && page.enabled(cfg) {
			pages = append(pages, page)
		}
	}
	return pages
}

func registeredPageRoutes(cfg *config.ServerConfig) []registeredPageRoute {
	routes := make([]registeredPageRoute, 0, len(pageRouteRegistry)+len(hubPageRegistry))
	for _, route := range pageRouteRegistry {
		if route.condition == "server.healthz.root.enabled" && (cfg == nil || !cfg.Server.Healthz.Root.Enabled) {
			continue
		}
		routes = append(routes, route)
	}
	for _, page := range registeredHubPages(cfg) {
		routes = append(routes, registeredPageRoute{method: "GET", path: page.path, rendered: true})
	}
	return routes
}
