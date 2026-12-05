package server

import (
	"encoding/json"
	"html"
	htemplate "html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/apimgr/wordList/src/common/httputil"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
)

type analyticsTracker struct {
	tags string
	body string
}

func trackingJSString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func trackerFor(cfg config.TrackingConfig) (analyticsTracker, bool) {
	id := html.EscapeString(cfg.ID)
	base := strings.TrimSuffix(cfg.URL, "/")
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			return analyticsTracker{
				tags: `<script async src="https://www.googletagmanager.com/gtag/js?id=` + url.QueryEscape(cfg.ID) + `"></script>`,
				body: "window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}" +
					"gtag('js',new Date());gtag('config'," + trackingJSString(cfg.ID) + ");",
			}, true
		}
		return analyticsTracker{
			tags: `<script async src="https://www.google-analytics.com/analytics.js"></script>`,
			body: "window.ga=window.ga||function(){(ga.q=ga.q||[]).push(arguments)};ga.l=+new Date;" +
				"ga('create'," + trackingJSString(cfg.ID) + ",'auto');ga('send','pageview');",
		}, true
	case "matomo", "piwik":
		return analyticsTracker{body: "var _paq=window._paq=window._paq||[];_paq.push(['trackPageView']);" +
			"_paq.push(['enableLinkTracking']);_paq.push(['setTrackerUrl'," + trackingJSString(base+"/matomo.php") + "]);" +
			"_paq.push(['setSiteId'," + trackingJSString(cfg.ID) + "]);var g=document.createElement('script');" +
			"g.async=true;g.src=" + trackingJSString(base+"/matomo.js") + ";document.head.appendChild(g);"}, true
	case "owa":
		return analyticsTracker{body: "var owa_baseUrl=" + trackingJSString(base+"/") + ";var owa_cmds=window.owa_cmds=window.owa_cmds||[];" +
			"owa_cmds.push(['setSiteId'," + trackingJSString(cfg.ID) + "]);owa_cmds.push(['trackPageView']);owa_cmds.push(['trackClicks']);" +
			"var o=document.createElement('script');o.async=true;o.src=owa_baseUrl+'modules/base/js/owa.tracker-combined-min.js';document.head.appendChild(o);"}, true
	case "fathom":
		src := "https://cdn.usefathom.com/script.js"
		if cfg.URL != "" {
			src = base + "/tracker.js"
		}
		return analyticsTracker{tags: `<script src="` + html.EscapeString(src) + `" data-site="` + id + `" defer></script>`}, true
	case "plausible":
		src := "https://plausible.io/js/script.js"
		if cfg.URL != "" {
			src = base + "/js/script.js"
		}
		return analyticsTracker{tags: `<script defer data-domain="` + id + `" src="` + html.EscapeString(src) + `"></script>`}, true
	case "umami":
		return analyticsTracker{tags: `<script defer src="` + html.EscapeString(base) + `/script.js" data-website-id="` + id + `"></script>`}, true
	case "simple":
		return analyticsTracker{tags: `<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`}, true
	case "cloudflare":
		beacon, _ := json.Marshal(map[string]string{"token": cfg.ID})
		return analyticsTracker{tags: `<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='` + html.EscapeString(string(beacon)) + `'></script>`}, true
	default:
		return analyticsTracker{}, false
	}
}

func trackingPageMarkup(cfg *config.ServerConfig, r *http.Request, baseURL string) (htemplate.HTML, htemplate.HTML) {
	if cfg == nil || r == nil || IsTorRequest(r) || IsI2PRequest(r) || !cfg.Server.Privacy.Cookies.Analytics.Enabled {
		return "", ""
	}
	consent, ok := readConsentCookie(r)
	if !ok || !consent.Analytics {
		return "", ""
	}
	tracker, ok := trackerFor(cfg.Server.Tracking)
	if !ok {
		return "", ""
	}
	markup := tracker.tags
	if tracker.body != "" {
		markup += `<script async src="` + html.EscapeString(relativePath(baseURL, "/server/tracking.js")) + `"></script>`
	}
	var noscript htemplate.HTML
	if cfg.Server.Tracking.Type == "simple" {
		noscript = `<noscript><img src="https://queue.simpleanalyticscdn.com/noscript.gif" alt="" referrerpolicy="no-referrer-when-downgrade"></noscript>`
	}
	return htemplate.HTML(markup), noscript
}

func trackingScriptHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Add("Vary", "Cookie")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "error.method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil || IsTorRequest(r) || IsI2PRequest(r) || !cfg.Server.Privacy.Cookies.Analytics.Enabled {
			http.NotFound(w, r)
			return
		}
		consent, ok := readConsentCookie(r)
		if !ok || !consent.Analytics {
			http.NotFound(w, r)
			return
		}
		tracker, ok := trackerFor(cfg.Server.Tracking)
		if !ok || tracker.body == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write([]byte(tracker.body))
	}
}

func trackingCSPHosts(cfg config.TrackingConfig) []string {
	var hosts []string
	addURL := func(value string) {
		parsed, err := url.Parse(value)
		if err == nil && parsed.IsAbs() && parsed.Host != "" {
			hosts = append(hosts, parsed.Scheme+"://"+parsed.Host)
		}
	}
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			hosts = append(hosts, "https://www.googletagmanager.com", "https://www.google-analytics.com")
		} else {
			hosts = append(hosts, "https://www.google-analytics.com")
		}
	case "matomo", "piwik", "owa", "umami":
		addURL(cfg.URL)
	case "fathom":
		if cfg.URL != "" {
			addURL(cfg.URL)
		} else {
			hosts = append(hosts, "https://cdn.usefathom.com")
		}
	case "plausible":
		if cfg.URL != "" {
			addURL(cfg.URL)
		} else {
			hosts = append(hosts, "https://plausible.io")
		}
	case "simple":
		hosts = append(hosts, "https://scripts.simpleanalyticscdn.com")
	case "cloudflare":
		hosts = append(hosts, "https://static.cloudflareinsights.com")
	}
	return hosts
}

func trackingCSPHostsForRequest(cfg *config.ServerConfig, request *http.Request) []string {
	if cfg == nil || request == nil || (request.Method != http.MethodGet && request.Method != http.MethodHead) ||
		!isRenderedPageRoute(cfg, request.URL.Path) || IsTorRequest(request) || IsI2PRequest(request) ||
		!cfg.Server.Privacy.Cookies.Analytics.Enabled || isTextBrowser(request) {
		return nil
	}
	accept := request.Header.Get("Accept")
	if httputil.AcceptsExplicit(accept, "application/json") ||
		!httputil.AcceptsExplicit(accept, "text/html") && (httputil.AcceptsExplicit(accept, "text/plain") || httputil.IsNonInteractiveClient(request)) {
		return nil
	}
	consent, ok := readConsentCookie(request)
	if !ok || !consent.Analytics {
		return nil
	}
	if _, ok := trackerFor(cfg.Server.Tracking); !ok {
		return nil
	}
	hosts := trackingCSPHosts(cfg.Server.Tracking)
	return hosts
}

func trackingTypeName(kind string) string {
	names := map[string]string{
		"google": "Google Analytics", "matomo": "Matomo", "piwik": "Piwik",
		"owa": "Open Web Analytics", "fathom": "Fathom Analytics", "plausible": "Plausible",
		"umami": "Umami", "simple": "Simple Analytics", "cloudflare": "Cloudflare Web Analytics",
	}
	return names[kind]
}

func trackingPrivacyServices(lang string, tracking config.TrackingConfig, configured []config.PrivacyThirdPartyService) []config.PrivacyThirdPartyService {
	services := append([]config.PrivacyThirdPartyService(nil), configured...)
	if name := trackingTypeName(tracking.Type); name != "" {
		services = append(services, config.PrivacyThirdPartyService{
			Name: name, Purpose: i18n.Translate(lang, "privacy.tracking.service_name"),
			DataSent: i18n.Translate(lang, "privacy.tracking.service_data"),
		})
	}
	if services == nil {
		return []config.PrivacyThirdPartyService{}
	}
	return services
}
