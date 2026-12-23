package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	commonhttp "github.com/apimgr/wordList/src/common/httputil"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/email"
	graphqlapi "github.com/apimgr/wordList/src/graphql"
	"github.com/apimgr/wordList/src/health"
	"github.com/apimgr/wordList/src/metrics"
	"github.com/apimgr/wordList/src/mode"
	"github.com/apimgr/wordList/src/paths"
	openpgp "github.com/apimgr/wordList/src/pgp"
	"github.com/apimgr/wordList/src/words"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
)

//go:embed static/*
var staticFS embed.FS

var serverStartedAt = time.Now()
var buildCommit = "N/A"
var buildDate = "N/A"
var serverVersion = "devel"

type configReadLockContextKey struct{}

func requestConfigReadLock(cfg *config.ServerConfig, request *http.Request) func() {
	if cfg == nil || request != nil && request.Context().Value(configReadLockContextKey{}) == true {
		return func() {}
	}
	cfg.ReadLock()
	return cfg.ReadUnlock
}

func SetBuildInfo(commit, date string) {
	if commit != "" {
		buildCommit = commit
	}
	if date != "" {
		buildDate = date
	}
}

func staticAssetHandler(next http.Handler) http.HandlerFunc {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		stamp := buildAssetStamp()
		assetPath := strings.TrimPrefix(request.URL.Path, "/")
		assetContent, err := staticFS.ReadFile(assetPath)
		assetExists := err == nil
		etagInput := stamp + "\x00" + request.URL.Path
		if err == nil {
			etagInput += "\x00" + string(assetContent)
		}
		etag := `"` + fmt.Sprintf("%x", sha256.Sum256([]byte(etagInput))) + `"`
		writer.Header().Set("ETag", etag)
		if !assetExists || request.URL.Path == "/static/css/runtime.css" || request.URL.Query().Get("v") != stamp {
			writer.Header().Set("Cache-Control", "no-cache")
			if assetExists && request.Header.Get("If-None-Match") == etag {
				writer.WriteHeader(http.StatusNotModified)
				return
			}
		} else {
			writer.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		next.ServeHTTP(writer, request)
	})
}

// New creates a new HTTP server
func New(cfg *config.ServerConfig, version string) *http.Server {
	return NewWithStore(cfg, version, nil)
}

func NewWithStore(cfg *config.ServerConfig, version string, store *database.Store) *http.Server {
	return NewWithEmailManager(cfg, version, store, nil)
}

func requestWithSecurityContext(req *http.Request, cfg *config.ServerConfig, store *database.Store) *http.Request {
	ctx := context.WithValue(req.Context(), csrfConfigContextKey{}, cfg)
	if store != nil {
		ctx = context.WithValue(ctx, csrfStoreContextKey{}, store)
	}
	return req.WithContext(ctx)
}

func NewWithEmailManager(cfg *config.ServerConfig, version string, store *database.Store, mail *email.Manager) *http.Server {
	ConfigureURLResolver(cfg)
	serverVersion = version
	registerWebhookRuntime(cfg, store)
	healthConfig.Store(cfg)
	if err := parseShell(); err != nil {
		panic(err)
	}

	mux := chi.NewRouter()
	r := &headAwareRouter{Router: mux, heads: make(map[string]struct{})}
	graphqlAPIHandler := graphqlHandlerWithAPI(r, configuredAPIVersion(cfg))
	r.Use(failedAuthenticationTimingMiddleware)
	metricRegistry := metrics.New(metrics.Options{Namespace: metrics.DefaultNamespace, Version: version, Commit: buildCommit, BuildDate: buildDate, IncludeSystem: cfg.Server.Metrics.IncludeSystem, IncludeRuntime: cfg.Server.Metrics.IncludeRuntime})
	SetMetricsRegistry(metricRegistry)
	if store != nil {
		store.SetMetricsObserver(metricRegistry)
		if store.DatabaseDegraded() {
			log.Printf("security secret validation deferred while the remote database is degraded")
		} else if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
			log.Printf("security secrets could not be initialized")
		}
	}
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, requestWithSecurityContext(req, cfg, store))
		})
	})
	r.Use(seoRobotsMiddleware(cfg))
	r.Use(metricRegistry.HTTPMiddleware)
	statsCollector, statsErr := health.NewStatsCollector(context.Background(), store)
	if statsErr != nil {
		log.Printf("health request statistics could not be loaded")
		statsCollector, _ = health.NewStatsCollector(context.Background(), nil)
	}
	healthStatsMu.Lock()
	healthStats = statsCollector
	healthStatsMu.Unlock()
	r.Use(statsCollector.Middleware)
	r.Use(databaseSyncMiddleware(store))
	r.Use(MaintenanceMiddleware)
	RefreshCoreHealthChecks(context.Background(), store)
	health.Refresh(context.Background())

	// Middleware
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Context().Value(configReadLockContextKey{}) == true {
				request := req.WithContext(i18n.WithDefaultLanguage(req.Context(), cfg.Server.I18N.DefaultLanguage))
				next.ServeHTTP(w, request)
				return
			}
			cfg.ReadLock()
			defer cfg.ReadUnlock()
			requestContext := i18n.WithDefaultLanguage(req.Context(), cfg.Server.I18N.DefaultLanguage)
			request := req.WithContext(context.WithValue(requestContext, configReadLockContextKey{}, true))
			next.ServeHTTP(w, request)
		})
	})
	r.Use(clientIPMiddleware(cfg))
	r.Use(baseURLPathMiddleware(cfg))
	r.Use(middleware.RequestID)
	r.Use(debugRequestLog(cfg))
	r.Use(middleware.RequestLogger(newConfiguredAccessLogFormatter(currentAccessLogOutput(), cfg)))
	r.Use(middleware.Compress(5))
	r.Use(middleware.GetHead)
	r.Use(securityHeaders(cfg))
	r.Use(requestBodyLimit(1 << 20))
	r.Use(allowlistMiddleware(cfg))
	r.Use(blockedIPMiddleware(cfg, store))
	r.Use(blocklistMiddleware(cfg))
	r.Use(newDynamicRateLimitMiddleware(cfg, store))
	r.Use(tokenScopeMiddleware(cfg, store))
	r.Use(geoIPMiddleware(cfg))
	var corsMutex sync.Mutex
	var cachedCORSOrigin string
	var cachedCORSMiddleware func(http.Handler) http.Handler
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			configureDomainLearning(cfg.Server.URLDetection)
			origins := append([]string(nil), cfg.Server.CORS.AllowedOrigins...)
			if len(origins) == 0 {
				origins = strings.Split(cfg.WebSecurity.CORS, ",")
			}
			for index := range origins {
				origins[index] = strings.TrimSpace(origins[index])
			}
			originSet := make(map[string]struct{}, len(origins)+2*len(configuredDomains())+2)
			for _, origin := range origins {
				originSet[origin] = struct{}{}
			}
			appendOrigin := func(origin string) {
				if _, exists := originSet[origin]; exists {
					return
				}
				originSet[origin] = struct{}{}
				origins = append(origins, origin)
			}
			for _, domain := range configuredDomains() {
				appendOrigin("http://" + domain)
				appendOrigin("https://" + domain)
			}
			wildcard := ""
			if domains := configuredDomains(); len(domains) > 1 || cfg.Server.URLDetection.Learning && cfg.Server.URLDetection.LiveReload {
				wildcard = GetWildcardDomain()
				if cfg.Server.URLDetection.Learning && cfg.Server.URLDetection.LiveReload {
					for _, domain := range learnedDomainHosts() {
						appendOrigin("http://" + domain)
						appendOrigin("https://" + domain)
					}
				}
			}
			if wildcard != "" {
				for _, scheme := range []string{"http", "https"} {
					appendOrigin(scheme + "://" + wildcard)
				}
			}
			origin := strings.Join(origins, ",")
			corsMutex.Lock()
			if cachedCORSMiddleware == nil || cachedCORSOrigin != origin {
				cachedCORSOrigin = origin
				cachedCORSMiddleware = cors.Handler(cors.Options{
					AllowedOrigins:   origins,
					AllowedMethods:   []string{"GET", "HEAD", "POST", "OPTIONS"},
					AllowedHeaders:   []string{"Accept", "Content-Type", "Authorization", "MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"},
					AllowCredentials: false,
					MaxAge:           300,
				})
			}
			applyCORS := cachedCORSMiddleware
			corsMutex.Unlock()
			applyCORS(next).ServeHTTP(w, req)
		})
	})
	r.Use(frontendNegotiationMiddleware(cfg))
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(requestAwareWriter{ResponseWriter: w, request: req}, req)
		})
	})
	r.NotFound(func(w http.ResponseWriter, req *http.Request) {
		if registeredSitemapChildRoute(cfg, req.Method, req.URL.Path) {
			http.NotFound(w, req)
			return
		}
		if strings.HasPrefix(req.URL.Path, "/api") || req.URL.Path == "/mcp" {
			writeAPIErrorKey(w, req, http.StatusNotFound, "error.not_found", nil)
			return
		}
		req = requestWithSecurityContext(req, cfg, store)
		pageError(w, cfg, req, http.StatusNotFound, "error.not_found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, "/server/tor/") {
			http.NotFound(w, req)
			return
		}
		if strings.HasPrefix(req.URL.Path, "/api") || req.URL.Path == "/mcp" {
			setAllowedMethods(w, req, mux)
			writeAPIErrorKey(w, req, http.StatusMethodNotAllowed, "error.method_not_allowed", nil)
			return
		}
		setAllowedMethods(w, req, mux)
		req = requestWithSecurityContext(req, cfg, store)
		pageError(w, cfg, req, http.StatusMethodNotAllowed, "error.bad_request")
	})

	// Static files
	staticFiles := http.FileServer(http.FS(staticFS))
	r.Get("/static/css/runtime.css", runtimeCSSHandler(cfg))
	r.Head("/static/css/runtime.css", runtimeCSSHandler(cfg))
	r.Get("/static/*", staticAssetHandler(staticFiles))
	r.Head("/static/*", staticAssetHandler(staticFiles))

	// Web routes share the server-rendered application shell.
	registerSSRRoutes(r, cfg, version, store, mail)

	// Special files
	r.Get("/server/tracking.js", trackingScriptHandler(cfg))
	r.Get("/locales/{lang}.json", localeHandler)
	r.Get("/favicon.ico", brandingImageHandler(cfg, "favicon"))
	r.Head("/favicon.ico", brandingImageHandler(cfg, "favicon"))
	r.Get("/branding/logo", brandingImageHandler(cfg, "logo"))
	r.Head("/branding/logo", brandingImageHandler(cfg, "logo"))
	r.Get("/branding/og-image", brandingImageHandler(cfg, "og-image"))
	r.Head("/branding/og-image", brandingImageHandler(cfg, "og-image"))
	r.Get("/robots.txt", robotsHandler(cfg))
	r.Head("/robots.txt", headOnly(robotsHandler(cfg)))
	r.Get("/sitemap.xml", sitemapHandler(cfg))
	r.Head("/sitemap.xml", headOnly(sitemapHandler(cfg)))
	r.Get("/feed.xml", feedHandler(cfg))
	r.Head("/feed.xml", headOnly(feedHandler(cfg)))
	r.Get("/rss.xml", feedHandler(cfg))
	r.Head("/rss.xml", headOnly(feedHandler(cfg)))
	r.Get("/.well-known/llms.txt", llmsHandler(cfg))
	r.Head("/.well-known/llms.txt", headOnly(llmsHandler(cfg)))
	r.Get("/llms.txt", llmsHandler(cfg))
	r.Get("/.well-known/security.txt", securityHandler(cfg, store))
	r.Head("/.well-known/security.txt", headOnly(securityHandler(cfg, store)))
	r.Get("/.well-known/pgp-key.asc", pgpPublicKeyHandler)
	r.Head("/.well-known/pgp-key.asc", headOnly(http.HandlerFunc(pgpPublicKeyHandler)))
	r.Get("/.well-known/openpgpkey/hu/{hash}", webKeyDirectoryHandler(cfg, false))
	r.Get("/.well-known/openpgpkey/policy", webKeyDirectoryHandler(cfg, true))
	r.Get("/manifest.json", manifestHandler(cfg))
	r.Get("/sw.js", serviceWorkerHandler(cfg))
	r.Get("/api/swagger", swaggerJSONHandler(cfg))
	r.Get("/api/graphql", graphqlAPIHandler)
	r.Post("/api/graphql", graphqlAPIHandler)
	r.Get("/api/healthz", healthHandler(cfg, version, store))
	r.Get("/api/autodiscover", autodiscoverHandler(cfg, version))
	metricsHandlers := NewMetricsHandlers(cfg, metricRegistry)
	registerMetricsRoutes(r, cfg, metricsHandlers)
	registerTorControlRoutes(r, cfg)

	// API v1 routes
	func() {
		apiVersion := configuredAPIVersion(cfg)
		r := prefixedRouter{Router: r, prefix: "/api/" + apiVersion}
		r.Get("/cli/binaries/{binary}", cliBinaryHandler(cfg, store))
		r.Get("", apiRootHandler(cfg))
		r.Get("/", apiRootRoute(cfg))
		r.Post("/server/preferences/tokens/primary", ownerTokenIssueAPI(cfg, store))
		r.Post("/server/preferences/tokens/primary/reveal", ownerTokenRevealAPI(cfg, store))
		r.Post("/server/preferences/tokens/primary/rotate", ownerTokenRotateAPI(cfg, store))
		r.Delete("/server/preferences/tokens/primary", ownerTokenRevokeAPI(cfg, store))
		r.Get("/server/preferences/tokens", ownerTokenListAPI(cfg, store))
		r.Post("/server/preferences/tokens", ownerTokenLinkedCreateAPI(cfg, store))
		r.Post("/server/preferences/tokens/{id}/reveal", ownerTokenLinkedRevealAPI(cfg, store))
		r.Post("/server/preferences/tokens/{id}/rotate", ownerTokenLinkedRotateAPI(cfg, store))
		r.Patch("/server/preferences/tokens/{id}", ownerTokenLinkedUpdateAPI(cfg, store))
		r.Delete("/server/preferences/tokens/{id}", ownerTokenLinkedRevokeAPI(cfg, store))
		r.Get("/server/healthz", healthHandler(cfg, version, store))
		r.Get("/homepage", homepageAPIHandler(cfg))
		r.Get("/server/healthz.txt", healthHandler(cfg, version, store))
		r.Get("/server/auth/check", authCheckAPIHandler(cfg, store))
		r.Get("/server/about", aboutAPIHandler(cfg))
		r.Get("/server/help", helpAPIHandler(cfg))
		r.Get("/server/help/mcp", mcpHelpAPIHandler(cfg))
		r.Get("/server/privacy", privacyAPIHandler(cfg))
		r.Get("/server/terms", termsAPIHandler(cfg))
		r.Get("/server/swagger", swaggerJSONHandler(cfg))
		r.Get("/server/contact", contactAPIHandler(cfg, store, version, mail))
		r.Post("/server/contact", contactAPIHandler(cfg, store, version, mail))
		r.Get("/server/preferences", preferencesAPIHandler(cfg))
		r.Post("/server/preferences", preferencesAPIHandler(cfg))
		r.Get("/server/preferences/sync", syncAPIHandler(cfg))
		r.Get("/server/preferences/sync/import", syncAPIImportHandler(cfg))
		r.Get("/server/dpo", dpoAPIHandler(cfg))
		r.Get("/server/security", apiSecurityHandler(cfg, store))
		r.Post("/server/reports/{name}", browserReportHandler(cfg, store))
		r.Get("/server/security/policy", apiSecurityPolicyHandler(cfg))
		r.Get("/server/security/thanks", apiSecurityThanksHandler(store))
		r.Get("/server/graphql", graphqlAPIHandler)
		r.Post("/server/graphql", graphqlAPIHandler)

		// Random words
		r.Get("/random", apiRandomHandler)
		r.Get("/random/{count}", apiRandomHandler)
		r.Get("/random.txt", apiRandomTextHandler)
		r.Get("/random/{count}.txt", apiRandomTextHandler)

		// Passphrase generation
		r.Get("/passphrase", apiPassphraseHandler)
		r.Get("/passphrase/{count}", apiPassphraseHandler)
		r.Get("/passphrase.txt", apiPassphraseTextHandler)
		r.Get("/passphrase/{count}.txt", apiPassphraseTextHandler)

		// Search
		r.Get("/search/{query}", apiSearchHandler)
		r.Get("/search/{query}.txt", apiSearchTextHandler)

		// Browse
		r.Get("/words", apiAllWordsHandler)
		r.Get("/words.txt", apiAllWordsTextHandler)
		r.Get("/dice/{code}", apiByDiceCodeHandler)
		r.Get("/dice/{code}.txt", apiByDiceCodeTextHandler)
		r.Get("/letters/{letter}", apiByLetterHandler)
		r.Get("/letters/{letter}.txt", apiByLetterTextHandler)
		r.Get("/lengths/{length}", apiByLengthHandler)
		r.Get("/lengths/{length}.txt", apiByLengthTextHandler)

		// Stats
		r.Get("/stats", apiStatsHandler)
		r.Get("/letters", apiLettersHandler)
		r.Get("/count", apiCountHandler)
		r.Get("/count.txt", apiCountTextHandler)
	}()
	mcp := mcpHandler(cfg, store, r)
	r.Post("/api/"+configuredAPIVersion(cfg)+"/server/mcp", mcp)
	r.Post("/api/mcp", mcp)
	r.Post("/mcp", mcp)
	if mode.ShouldShowDebugEndpoints() {
		r.Mount("/debug", debugRouter(cfg, store, r))
	}

	server := &http.Server{
		Addr:              net.JoinHostPort(strings.Trim(cfg.Server.Address, "[]"), cfg.Server.Port),
		Handler:           routeInspectableHandler{routes: mux, handler: headOnly(recoverMiddleware(headOnly(mux)))},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	startTrustedProxyDNSRefresh(cfg, server)
	return server
}

func headOnly(next http.Handler) http.HandlerFunc {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(&headResponseWriter{ResponseWriter: w}, r)
	})
}

type headResponseWriter struct {
	http.ResponseWriter
	wroteHeader      bool
	bodyLength       int
	setContentLength bool
}

func (w *headResponseWriter) WriteHeader(status int) {
	w.Header().Del("Set-Cookie")
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *headResponseWriter) Write(body []byte) (int, error) {
	w.bodyLength += len(body)
	if w.Header().Get("Content-Length") == "" || w.setContentLength {
		w.setContentLength = true
		w.Header().Set("Content-Length", strconv.Itoa(w.bodyLength))
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return len(body), nil
}

type routeInspectableHandler struct {
	routes  chi.Router
	handler http.Handler
}

type headAwareRouter struct {
	chi.Router
	mu    sync.Mutex
	heads map[string]struct{}
}

func (r *headAwareRouter) Get(pattern string, handler http.HandlerFunc) {
	r.Router.Get(pattern, handler)
	r.Head(pattern, headOnly(handler))
}

func (r *headAwareRouter) Head(pattern string, handler http.HandlerFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.heads[pattern]; exists {
		return
	}
	r.heads[pattern] = struct{}{}
	r.Router.Head(pattern, handler)
}

type prefixedRouter struct {
	chi.Router
	prefix string
}

func (r prefixedRouter) Get(pattern string, handler http.HandlerFunc) {
	r.Router.Get(r.prefix+pattern, handler)
}

func (r prefixedRouter) Post(pattern string, handler http.HandlerFunc) {
	r.Router.Post(r.prefix+pattern, handler)
}

func (r prefixedRouter) Patch(pattern string, handler http.HandlerFunc) {
	r.Router.Patch(r.prefix+pattern, handler)
}

func (r prefixedRouter) Delete(pattern string, handler http.HandlerFunc) {
	r.Router.Delete(r.prefix+pattern, handler)
}

func setAllowedMethods(w http.ResponseWriter, req *http.Request, router *chi.Mux) {
	routePath := req.URL.Path
	if routeContext := chi.RouteContext(req.Context()); routeContext != nil && routeContext.RoutePath != "" {
		routePath = routeContext.RoutePath
	}
	methods := []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	allowed := make([]string, 0, len(methods))
	getAllowed := router.Match(chi.NewRouteContext(), http.MethodGet, routePath)
	for _, method := range methods {
		if router.Match(chi.NewRouteContext(), method, routePath) || (method == http.MethodHead && getAllowed) {
			allowed = append(allowed, method)
		}
	}
	w.Header().Set("Allow", strings.Join(allowed, ", "))
}

func configuredAPIVersion(cfg *config.ServerConfig) string {
	if cfg != nil && (cfg.Server.APIVersion == "v1" || cfg.Server.APIVersion == "v2") {
		return cfg.Server.APIVersion
	}
	return "v1"
}

func (h routeInspectableHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.handler.ServeHTTP(w, r)
}

func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buffered := &bufferedHTTPResponseWriter{header: make(http.Header), original: w}
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("panic recovered\n%s", debug.Stack())
				renderFallbackError(w, r.Header.Get("Accept"), http.StatusInternalServerError)
				return
			}
			if buffered.hijacked {
				return
			}
			for key, values := range buffered.header {
				w.Header()[key] = append([]string(nil), values...)
			}
			if buffered.status != 0 {
				w.WriteHeader(buffered.status)
			}
			_, _ = w.Write(buffered.body.Bytes())
		}()
		next.ServeHTTP(buffered, r)
	})
}

type bufferedHTTPResponseWriter struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	original http.ResponseWriter
	hijacked bool
}

func (w *bufferedHTTPResponseWriter) Header() http.Header { return w.header }

func (w *bufferedHTTPResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *bufferedHTTPResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func (w *bufferedHTTPResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.original.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	connection, buffered, err := hijacker.Hijack()
	if err == nil {
		w.hijacked = true
	}
	return connection, buffered, err
}

func baseURLPathMiddleware(cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			prefix := baseURLPrefix(cfg, r)
			if prefix != "" && (r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/")) {
				copy := r.Clone(r.Context())
				urlCopy := *r.URL
				urlCopy.Path = strings.TrimPrefix(r.URL.Path, prefix)
				if urlCopy.Path == "" {
					urlCopy.Path = "/"
				}
				urlCopy.RawPath = ""
				copy.URL = &urlCopy
				copy.RequestURI = urlCopy.Path
				if urlCopy.RawQuery != "" {
					copy.RequestURI += "?" + urlCopy.RawQuery
				}
				next.ServeHTTP(w, copy)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func apiRootRoute(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, BuildURL(r, "/api/"+configuredAPIVersion(cfg)), http.StatusMovedPermanently)
			return
		}
		apiRootHandler(cfg)(w, r)
	}
}

func apiRootHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		prefix := "/api/" + configuredAPIVersion(cfg)
		jsonResponse(w, map[string]interface{}{
			"service":    "wordList",
			"version":    configuredAPIVersion(cfg),
			"word_count": len(requestWordPool(r)),
			"endpoints": []string{
				prefix + "/homepage", prefix + "/passphrase", prefix + "/random", prefix + "/search/{query}", prefix + "/words", prefix + "/dice/{code}",
				prefix + "/server/healthz", prefix + "/server/auth/check", prefix + "/server/help/mcp", prefix + "/server/mcp",
				prefix + "/server/preferences/tokens/primary", prefix + "/server/preferences/tokens/primary/reveal",
				prefix + "/server/preferences/tokens/primary/rotate", prefix + "/server/preferences/tokens/primary (DELETE)",
				prefix + "/server/swagger", prefix + "/server/graphql",
			},
		})
	}
}

func faviconHandler(w http.ResponseWriter, r *http.Request) {
	data, err := staticFS.ReadFile("static/icons/favicon-32.png")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+buildAssetStamp()+`"`)
	_, _ = w.Write(data)
}

func robotsHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		varyURLResolution(w)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if _, err := fmt.Fprintln(w, "User-agent: *"); err != nil {
			return
		}
		for _, path := range cfg.WebRobots.Allow {
			if _, err := fmt.Fprintf(w, "Allow: %s\n", path); err != nil {
				return
			}
		}
		for _, path := range cfg.WebRobots.Deny {
			if _, err := fmt.Fprintf(w, "Disallow: %s\n", path); err != nil {
				return
			}
		}
		if _, err := fmt.Fprintf(w, "Sitemap: %s\n", BuildURL(r, "/sitemap.xml")); err != nil {
			return
		}
	}
}

func seoRobotsMiddleware(cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			unlockConfig := requestConfigReadLock(cfg, r)
			defer unlockConfig()
			noIndex := cfg.Server.SEO.NoIndex
			pagePath := r.URL.Path
			if prefix := baseURLPrefix(cfg, r); prefix != "" && (pagePath == prefix || strings.HasPrefix(pagePath, prefix+"/")) {
				pagePath = strings.TrimPrefix(pagePath, prefix)
				if pagePath == "" {
					pagePath = "/"
				}
			}
			if noIndex || !seoPublicPath(pagePath) {
				w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			} else {
				w.Header().Set("X-Robots-Tag", "index, follow")
			}
			next.ServeHTTP(w, r)
		})
	}
}

func varyURLResolution(w http.ResponseWriter) {
	for _, header := range []string{"Host", "X-Forwarded-Host", "X-Real-Host", "X-Original-Host", "X-Forwarded-Proto", "X-Forwarded-Ssl", "X-Url-Scheme", "X-Forwarded-Port", "X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
		w.Header().Add("Vary", header)
	}
}

func sitemapHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		varyURLResolution(w)
		pages := []struct {
			path     string
			freq     string
			priority string
		}{
			{path: "/", freq: "daily", priority: "1.0"},
			{path: "/generate", freq: "weekly", priority: "0.8"},
			{path: "/search", freq: "weekly", priority: "0.8"},
			{path: "/server/about", freq: "weekly", priority: "0.8"},
			{path: "/server/help", freq: "weekly", priority: "0.8"},
			{path: "/server/privacy", freq: "weekly", priority: "0.8"},
			{path: "/server/terms", freq: "weekly", priority: "0.8"},
			{path: "/server/dpo", freq: "weekly", priority: "0.8"},
			{path: "/server/security", freq: "weekly", priority: "0.8"},
			{path: "/server/security/policy", freq: "weekly", priority: "0.8"},
			{path: "/server/security/thanks", freq: "weekly", priority: "0.8"},
			{path: "/server/preferences", freq: "weekly", priority: "0.8"},
			{path: "/server/healthz", freq: "weekly", priority: "0.8"},
			{path: "/server/docs/swagger", freq: "weekly", priority: "0.7"},
			{path: "/server/docs/graphql", freq: "weekly", priority: "0.7"},
		}
		excludedHubPages := make(map[string]struct{})
		for _, registered := range registeredHubPages(cfg) {
			switch registered.hub {
			case "help":
				pages = append(pages, struct {
					path     string
					freq     string
					priority string
				}{path: registered.path, freq: "weekly", priority: "0.8"})
			case "preferences":
				excludedHubPages[registered.path] = struct{}{}
			}
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = io.WriteString(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
		maxURLs := cfg.Server.SEO.Sitemap.MaxURLs
		if maxURLs < 1 || maxURLs > 50000 {
			maxURLs = 50000
		}
		written := 0
		for _, page := range pages {
			if written >= maxURLs {
				break
			}
			if _, excluded := excludedHubPages[page.path]; excluded {
				continue
			}
			if cfg.Server.SEO.NoIndex || !seoPublicPath(page.path) {
				continue
			}
			if !robotsAllows(cfg, page.path) {
				continue
			}
			_, _ = fmt.Fprintf(w, "  <url><loc>%s</loc><changefreq>%s</changefreq><priority>%s</priority></url>\n", xmlEscape(BuildURL(r, page.path)), page.freq, page.priority)
			written++
		}
		_, _ = io.WriteString(w, "</urlset>\n")
	}
}

func registeredSitemapChildRoute(cfg *config.ServerConfig, method, path string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	for _, route := range registeredPageRoutes(cfg) {
		if route.path != "/sitemap-{n}.xml" || route.method != http.MethodGet || !routePathMatches(route.path, path) {
			continue
		}
		number := strings.TrimSuffix(strings.TrimPrefix(path, "/sitemap-"), ".xml")
		parsed, err := strconv.ParseUint(number, 10, 64)
		return err == nil && parsed > 0
	}
	return false
}

func robotsAllows(cfg *config.ServerConfig, path string) bool {
	allowed := len(cfg.WebRobots.Allow) == 0
	for _, allowedPath := range cfg.WebRobots.Allow {
		if strings.HasPrefix(path, allowedPath) {
			allowed = true
			break
		}
	}
	for _, denied := range cfg.WebRobots.Deny {
		if strings.HasPrefix(path, denied) {
			return false
		}
	}
	return allowed
}

func xmlEscape(value string) string {
	var out strings.Builder
	clean := strings.Map(func(character rune) rune {
		if character == '\t' || character == '\n' || character == '\r' || character >= 0x20 && character <= 0xD7FF || character >= 0xE000 && character <= 0xFFFD || character >= 0x10000 && character <= 0x10FFFF {
			return character
		}
		return -1
	}, value)
	_ = xml.EscapeText(&out, []byte(clean))
	return out.String()
}

func feedHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		varyURLResolution(w)
		base := xmlEscape(publicBaseURL(r))
		feedTitle := strings.TrimSpace(cfg.Server.SEO.Feed.Title)
		if feedTitle == "" {
			feedTitle = cfgSiteTitle(cfg)
		}
		feedTitle = xmlEscape(feedTitle)
		feedDescription := xmlEscape(cfgSiteDescription(cfg, i18n.LanguageFromRequest(r)))
		etag := fmt.Sprintf(`"%x"`, sha256.Sum256([]byte(base+r.URL.Path+feedTitle+feedDescription+serverStartedAt.UTC().Format(time.RFC3339))))
		w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
		if r.URL.Path == "/rss.xml" {
			w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
		}
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("ETag", etag)
		w.Header().Set("Last-Modified", serverStartedAt.UTC().Format(http.TimeFormat))
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if r.URL.Path == "/rss.xml" {
			_, _ = io.WriteString(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\"><channel><title>"+feedTitle+"</title><description>"+feedDescription+"</description><link>"+xmlEscape(BuildURL(r, "/"))+"</link></channel></rss>\n")
			return
		}
		feedURL := xmlEscape(BuildURL(r, "/feed.xml"))
		_, _ = io.WriteString(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<feed xmlns=\"http://www.w3.org/2005/Atom\"><title>"+feedTitle+"</title><id>"+feedURL+"</id><updated>"+serverStartedAt.UTC().Format(time.RFC3339)+"</updated><link href=\""+feedURL+"\"/></feed>\n")
	}
}

func llmsHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		varyURLResolution(w)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		if body, exists, err := readWellKnownOverride("llms.txt"); err != nil {
			log.Printf("WARN: unable to read llms.txt override: %v", err)
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.api_spec_unavailable"), http.StatusInternalServerError)
			return
		} else if exists {
			_, _ = w.Write(body)
			return
		}
		var spec struct {
			Paths map[string]map[string]json.RawMessage `json:"paths"`
		}
		openAPISpecData, err := servedOpenAPISpecForLanguage(i18n.LanguageFromRequest(r), cfg)
		if err != nil {
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.api_spec_unavailable"), http.StatusInternalServerError)
			return
		}
		if err := json.Unmarshal(openAPISpecData, &spec); err != nil {
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.api_spec_unavailable"), http.StatusInternalServerError)
			return
		}
		title := cfgSiteTitle(cfg)
		description := cfgSiteDescription(cfg, i18n.LanguageFromRequest(r))
		if description == "" {
			description = "The EFF Large Wordlist and Diceware passphrase generation service."
		}
		if _, err := fmt.Fprintf(w, "# %s\n\n%s\n\n", title, description); err != nil {
			return
		}
		if _, err := fmt.Fprintf(w, "## API\n\n- OpenAPI: %s\n- GraphQL: %s\n- Health: %s\n- Autodiscover: %s\n",
			BuildURL(r, "/api/"+configuredAPIVersion(cfg)+"/server/swagger"),
			BuildURL(r, "/api/"+configuredAPIVersion(cfg)+"/server/graphql"),
			BuildURL(r, "/api/"+configuredAPIVersion(cfg)+"/server/healthz"),
			BuildURL(r, "/api/autodiscover")); err != nil {
			return
		}
		paths := make([]string, 0, len(spec.Paths))
		for path := range spec.Paths {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		if _, err := fmt.Fprintln(w, "\n## Endpoints"); err != nil {
			return
		}
		methods := []string{"get", "post", "put", "patch", "delete"}
		for _, path := range paths {
			pathPrefix := "/api/" + configuredAPIVersion(cfg)
			var pathServers []struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(spec.Paths[path]["servers"], &pathServers); err == nil && len(pathServers) > 0 && pathServers[0].URL == "/" {
				pathPrefix = ""
			}
			for _, method := range methods {
				if raw, ok := spec.Paths[path][method]; ok {
					var operation struct {
						Summary string `json:"summary"`
					}
					if err := json.Unmarshal(raw, &operation); err != nil || operation.Summary == "" {
						continue
					}
					endpoint := BuildURL(r, pathPrefix+path)
					if _, err := fmt.Fprintf(w, "- %s %s: %s\n", strings.ToUpper(method), endpoint, operation.Summary); err != nil {
						return
					}
				}
			}
		}
	}
}

func securityHandler(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if body, exists, err := readWellKnownOverride("security.txt"); err != nil {
			log.Printf("WARN: unable to read security.txt override: %v", err)
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.security_contact_unavailable"), http.StatusInternalServerError)
			return
		} else if exists {
			varyURLResolution(w)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write(body)
			return
		}
		if store == nil {
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.security_contact_unavailable"), http.StatusServiceUnavailable)
			return
		}
		secret, err := store.InstallationSecret(r.Context())
		if err != nil {
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.security_contact_unavailable"), http.StatusInternalServerError)
			return
		}
		varyURLResolution(w)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		now := time.Now().UTC()
		securityID := rotatingSecurityID(secret, now.Unix())
		lines := make([]string, 0, 4)
		if !IsTorRequest(r) && strings.TrimSpace(cfg.WebSecurity.ReportURL) != "" {
			lines = append(lines, "Contact: "+strings.TrimSpace(cfg.WebSecurity.ReportURL)+"\n")
		}
		lines = append(lines, "Contact: "+BuildURL(r, "/server/contact?security_id="+securityID)+"\n")
		securityEmail := strings.TrimSpace(cfg.Server.Contact.Security.Email)
		if IsTorRequest(r) {
			securityEmail = strings.TrimSpace(cfg.Server.Tor.ContactEmail)
		}
		if email := securityEmail; email != "" {
			lines = append(lines, "Contact: mailto:"+email+"\n")
		}
		if !IsTorRequest(r) && !IsI2PRequest(r) {
			if preferred := securityPreferredLanguages(cfg); preferred != "" {
				lines = append(lines, "Preferred-Languages: "+preferred+"\n")
			}
		}
		lines = append(lines,
			"Policy: "+BuildURL(r, "/server/security/policy")+"\n",
			"Expires: "+securityExpiry(cfg, now).Format(time.RFC3339)+"\n",
		)
		if files := activePGPFiles(); files != nil {
			if publicKey, keyErr := files.LoadPublic(); keyErr == nil && len(publicKey) > 0 {
				lines = append(lines, "Encryption: "+BuildURL(r, "/.well-known/pgp-key.asc")+"\n")
			}
		}
		for _, line := range lines {
			if _, err := io.WriteString(w, line); err != nil {
				return
			}
		}
	}
}

func securityPreferredLanguages(cfg *config.ServerConfig) string {
	if cfg == nil {
		return ""
	}
	languages := append([]string(nil), cfg.Server.I18N.AvailableLanguages...)
	if len(languages) == 0 {
		languages = i18n.Codes()
	}
	defaultLanguage := strings.ToLower(strings.TrimSpace(cfg.Server.I18N.DefaultLanguage))
	if !i18n.IsSupported(defaultLanguage) {
		defaultLanguage = "en"
	}
	ordered := make([]string, 0, len(languages))
	seen := make(map[string]struct{}, len(languages))
	for _, language := range append([]string{defaultLanguage}, languages...) {
		language = strings.ToLower(strings.TrimSpace(language))
		if !i18n.IsSupported(language) {
			continue
		}
		if _, exists := seen[language]; exists {
			continue
		}
		seen[language] = struct{}{}
		ordered = append(ordered, language)
	}
	if len(ordered) <= 1 {
		return ""
	}
	return strings.Join(ordered, ", ")
}

func readWellKnownOverride(name string) ([]byte, bool, error) {
	if name != "security.txt" && name != "llms.txt" {
		return nil, false, fmt.Errorf("unsupported well-known override %q", name)
	}
	dataDir := paths.DataDir()
	for _, directory := range []string{filepath.Join(dataDir, "web"), filepath.Join(dataDir, "web", ".well-known")} {
		info, err := os.Lstat(directory)
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, fmt.Errorf("inspect override directory: %w", err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, false, errors.New("override directories must be real directories")
		}
	}
	path := filepath.Join(dataDir, "web", ".well-known", name)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("inspect override: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false, errors.New("override must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false, fmt.Errorf("open override: %w", err)
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, false, errors.New("override changed while opening")
	}
	body, err := io.ReadAll(file)
	if err != nil {
		return nil, false, fmt.Errorf("read override: %w", err)
	}
	return body, true, nil
}

func securityExpiry(cfg *config.ServerConfig, now time.Time) time.Time {
	if cfg != nil {
		value := strings.TrimSpace(cfg.Web.Security.Expires)
		if value != "" && value != "{1year}" {
			if expires, err := time.Parse(time.RFC3339, value); err == nil {
				return expires.UTC()
			}
		}
	}
	return now.UTC().AddDate(1, 0, 0)
}

func pgpPublicKeyHandler(w http.ResponseWriter, r *http.Request) {
	files := activePGPFiles()
	if files == nil {
		http.NotFound(w, r)
		return
	}
	publicKey, err := files.LoadPublic()
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.public_key_unavailable"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(publicKey)
}

func rotatingSecurityID(secret []byte, unixSeconds int64) string {
	window := unixSeconds / 172800
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "%d", window)
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

func manifestHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		varyURLResolution(w)
		prefix := baseURLPrefix(cfg, r)
		startURL := relativePath(prefix, "/")
		iconSizes := []int{72, 96, 128, 144, 152, 192, 384, 512}
		icons := make([]map[string]string, 0, len(iconSizes)+2)
		for _, size := range iconSizes {
			icons = append(icons, map[string]string{
				"src":   assetURL(prefix, fmt.Sprintf("/static/icons/icon-%d.png", size)),
				"sizes": fmt.Sprintf("%dx%d", size, size),
				"type":  "image/png",
			})
		}
		for _, size := range []int{192, 512} {
			icons = append(icons, map[string]string{
				"src":     assetURL(prefix, fmt.Sprintf("/static/icons/icon-maskable-%d.png", size)),
				"sizes":   fmt.Sprintf("%dx%d", size, size),
				"type":    "image/png",
				"purpose": "maskable",
			})
		}
		w.Header().Set("Content-Type", "application/manifest+json")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Add("Vary", "Accept-Language")
		etag := `"` + fmt.Sprintf("%x", sha256.Sum256([]byte(buildAssetStamp()+"\x00"+prefix+"\x00"+i18n.LanguageFromRequest(r)))) + `"`
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]interface{}{
			"name":             wordListAppName,
			"short_name":       wordListAppName,
			"description":      cfgSiteDescription(cfg, i18n.LanguageFromRequest(r)),
			"start_url":        startURL,
			"scope":            startURL,
			"display":          "standalone",
			"orientation":      "any",
			"background_color": "#ffffff",
			"theme_color":      "#000000",
			"categories":       []string{"utilities"},
			"icons":            icons,
			"shortcuts": []map[string]interface{}{
				{
					"name": "Preferences",
					"url":  relativePath(prefix, "/server/preferences?source=shortcut"),
					"icons": []map[string]string{{
						"src":   assetURL(prefix, "/static/icons/shortcut-preferences.png"),
						"sizes": "96x96",
					}},
				},
			},
		}); err != nil {
			return
		}
	}
}

// API response helper
func jsonResponse(w http.ResponseWriter, data interface{}) {
	if aware, ok := w.(interface{ Request() *http.Request }); ok {
		req := aware.Request()
		if strings.HasPrefix(req.URL.Path, "/api") && prefersPlainText(req) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, apiText(data))
			return
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	writeJSON(w, map[string]interface{}{"ok": true, "data": data})
}

func jsonPaginatedResponse(w http.ResponseWriter, r *http.Request, data, pagination interface{}) {
	if strings.HasPrefix(r.URL.Path, "/api") && prefersPlainText(r) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if object, ok := data.(map[string]interface{}); ok {
			list, ok := object["words"].([]string)
			if !ok {
				list, ok = object["letters"].([]string)
			}
			if ok {
				_, _ = io.WriteString(w, strings.Join(list, "\n")+"\n")
				return
			}
		}
		_, _ = io.WriteString(w, apiText(data))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	writeJSON(w, map[string]interface{}{"ok": true, "data": data, "pagination": pagination})
}

type requestAwareWriter struct {
	http.ResponseWriter
	request *http.Request
}

func (w requestAwareWriter) Request() *http.Request { return w.request }

func (w requestAwareWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func prefersPlainText(r *http.Request) bool {
	if strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), ".txt") {
		return true
	}
	accept := r.Header.Get("Accept")
	if commonhttp.AcceptsExplicit(accept, "application/json") {
		return false
	}
	if commonhttp.AcceptsExplicit(accept, "text/plain") {
		return true
	}
	return commonhttp.IsNonInteractiveClient(r) || commonhttp.IsTextBrowser(r)
}

func isTextBrowser(r *http.Request) bool {
	return commonhttp.IsTextBrowser(r)
}

func apiText(data interface{}) string {
	encoded, err := json.Marshal(data)
	if err != nil {
		return "\n"
	}
	var object map[string]interface{}
	if json.Unmarshal(encoded, &object) == nil {
		if phrase, ok := object["passphrase"].(string); ok {
			return phrase + "\n"
		}
		if list, ok := object["words"].([]interface{}); ok {
			values := make([]string, 0, len(list))
			for _, item := range list {
				values = append(values, fmt.Sprint(item))
			}
			return strings.Join(values, "\n") + "\n"
		}
		if count, ok := object["count"]; ok {
			return fmt.Sprint(count) + "\n"
		}
	}
	var formatted bytes.Buffer
	if json.Indent(&formatted, encoded, "", "  ") == nil {
		return formatted.String() + "\n"
	}
	return string(encoded) + "\n"
}

func writeJSON(w http.ResponseWriter, data interface{}) {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(data)
}

func textResponse(w http.ResponseWriter, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, strings.TrimRight(text, "\r\n")+"\n")
}

// API handlers

func requestCount(w http.ResponseWriter, r *http.Request, key string, fallback, minimum, maximum int) (int, bool) {
	value := chi.URLParam(r, key)
	if value == "" {
		value = r.URL.Query().Get(key)
	}
	if value == "" {
		return fallback, true
	}
	count, err := strconv.Atoi(value)
	if err != nil || count < minimum || count > maximum {
		writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.count_range", map[string]string{"minimum": strconv.Itoa(minimum), "maximum": strconv.Itoa(maximum)})
		return 0, false
	}
	return count, true
}

func writeAPIError(w http.ResponseWriter, status int, message string) {
	writeAPIErrorCode(w, status, "REQUEST_FAILED", message)
}

func writeAPIErrorKey(w http.ResponseWriter, r *http.Request, status int, key string, args map[string]string) {
	language := i18n.LanguageFromRequest(r)
	w.Header().Set("Content-Language", language)
	message := i18n.Translate(language, key)
	if len(args) > 0 {
		message = i18n.TranslateFormat(language, key, args)
	}
	writeAPIErrorLiteral(w, status, message)
}

func writeTextErrorKey(w http.ResponseWriter, r *http.Request, status int, key string) {
	language := i18n.LanguageFromRequest(r)
	w.Header().Set("Content-Language", language)
	writeTextErrorLiteral(w, status, i18n.Translate(language, key))
}

func writeTextErrorFormatKey(w http.ResponseWriter, r *http.Request, status int, key string, args map[string]string) {
	language := i18n.LanguageFromRequest(r)
	w.Header().Set("Content-Language", language)
	writeTextErrorLiteral(w, status, i18n.TranslateFormat(language, key, args))
}

func writeAPIErrorCode(w http.ResponseWriter, status int, code, message string) {
	language := w.Header().Get("Content-Language")
	if !i18n.IsSupported(language) {
		language = "en"
	}
	message = localizedAPIErrorMessage(language, status, code, message)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	writeJSON(w, map[string]interface{}{"ok": false, "error": code, "message": message})
}

func writeAPIErrorLiteral(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	writeJSON(w, map[string]interface{}{"ok": false, "error": "REQUEST_FAILED", "message": message})
}

func localizedAPIErrorMessage(language string, status int, code, message string) string {
	if strings.HasPrefix(message, "length must be between ") {
		var minimum, maximum int
		if _, err := fmt.Sscanf(message, "length must be between %d and %d", &minimum, &maximum); err == nil {
			return i18n.TranslateFormat(language, "error.length_range", map[string]string{
				"minimum": strconv.Itoa(minimum), "maximum": strconv.Itoa(maximum),
			})
		}
	}
	if translated, ok := i18n.TranslateMessage(language, message); ok {
		return translated
	}
	return i18n.Translate(language, apiErrorFallbackKey(status, code))
}

func apiErrorFallbackKey(status int, code string) string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "NOT_FOUND":
		return "error.not_found"
	case "METHOD_NOT_ALLOWED":
		return "error.method_not_allowed"
	case "UNAUTHORIZED":
		return "errors.unauthorized"
	case "FORBIDDEN":
		return "errors.forbidden"
	case "VALIDATION_FAILED":
		return "error.validation"
	case "RATE_LIMITED":
		return "contact.rate_limited"
	}
	switch status {
	case http.StatusUnauthorized:
		return "errors.unauthorized"
	case http.StatusForbidden:
		return "errors.forbidden"
	case http.StatusNotFound:
		return "error.not_found"
	case http.StatusMethodNotAllowed:
		return "error.method_not_allowed"
	case http.StatusTooManyRequests:
		return "contact.rate_limited"
	default:
		return "error.bad_request"
	}
}

func writeContactValidationError(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, store *database.Store, fields map[string]string) {
	language := i18n.LanguageFromRequest(r)
	details := map[string]interface{}{"fields": localizeContactValidationFields(language, fields)}
	message := i18n.Translate(language, "error.contact_invalid_fields")
	if fields["message"] == i18n.Translate("en", "contact.content_rejected") {
		message = i18n.Translate(language, "contact.content_rejected")
	}
	if descriptor, err := contactCaptchaDescriptor(r.Context(), cfg, r, store, language); err == nil {
		details["captcha"] = descriptor
	}
	if token, err := issueContactFormToken(r.Context(), store, time.Now()); err == nil {
		details["form_token"] = token
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	writeJSON(w, map[string]interface{}{
		"ok":      false,
		"error":   "VALIDATION_FAILED",
		"message": message,
		"details": details,
	})
}

func localizeContactValidationFields(language string, fields map[string]string) map[string]string {
	translations := map[string]string{
		"Your message could not be sent":       "contact.content_rejected",
		"public host could not be resolved":    "contact.public_host_unavailable",
		"links are not accepted in this field": "contact.links_not_accepted",
		"links must point to this site":        "contact.links_same_site",
	}
	localized := make(map[string]string, len(fields))
	for field, value := range fields {
		if key, ok := translations[value]; ok {
			value = i18n.Translate(language, key)
		}
		localized[field] = value
	}
	return localized
}

func writeContactCaptchaError(w http.ResponseWriter, r *http.Request, descriptor map[string]interface{}, formToken string) {
	language := i18n.LanguageFromRequest(r)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	writeJSON(w, map[string]interface{}{
		"ok": false, "error": "VALIDATION_FAILED", "message": i18n.Translate(language, "error.contact_invalid_fields"),
		"details": map[string]interface{}{"fields": map[string]string{"captcha": i18n.Translate(language, "error.captcha")}, "captcha": descriptor, "form_token": formToken},
	})
}

func writeContactCaptchaUnavailable(w http.ResponseWriter, r *http.Request, descriptor map[string]interface{}, formToken string) {
	language := i18n.LanguageFromRequest(r)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	writeJSON(w, map[string]interface{}{
		"ok": false, "error": "SERVICE_UNAVAILABLE", "message": i18n.Translate(language, "error.contact_unavailable"),
		"details": map[string]interface{}{"retryable": true, "captcha": descriptor, "form_token": formToken},
	})
}

func writeContactRateLimitError(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, store *database.Store, reason string, retry time.Duration) {
	details := map[string]interface{}{"reason": reason, "retry_after_seconds": max(1, int(retry.Seconds()))}
	if descriptor, err := contactCaptchaDescriptor(r.Context(), cfg, r, store, i18n.LanguageFromRequest(r)); err == nil {
		details["captcha"] = descriptor
	}
	if token, err := issueContactFormToken(r.Context(), store, time.Now()); err == nil {
		details["form_token"] = token
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(retry.Seconds()))))
	w.WriteHeader(http.StatusTooManyRequests)
	writeJSON(w, map[string]interface{}{"ok": false, "error": "RATE_LIMITED", "message": i18n.Translate(i18n.LanguageFromRequest(r), "contact.rate_limited"), "details": details})
}

func writeContactDeliveryError(w http.ResponseWriter, status int, message, formToken string, r *http.Request, cfg *config.ServerConfig, store *database.Store) {
	details := map[string]interface{}{"form_token": formToken}
	if descriptor, err := contactCaptchaDescriptor(r.Context(), cfg, r, store, i18n.LanguageFromRequest(r)); err == nil {
		details["captcha"] = descriptor
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	writeJSON(w, map[string]interface{}{
		"ok": false, "error": "CONTACT_UNAVAILABLE", "message": message,
		"details": details,
	})
}

func writeTextError(w http.ResponseWriter, status int, message string) {
	language := w.Header().Get("Content-Language")
	if !i18n.IsSupported(language) {
		language = "en"
	}
	message = localizedAPIErrorMessage(language, status, "REQUEST_FAILED", message)
	writeTextErrorLiteral(w, status, message)
}

func writeTextErrorLiteral(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(message + "\n"))
}

func apiRandomHandler(w http.ResponseWriter, r *http.Request) {
	count, ok := requestCount(w, r, "count", 6, 1, 100)
	if !ok {
		return
	}
	pool := requestWordPool(r)
	if len(pool) == 0 {
		writeAPIErrorCode(w, http.StatusServiceUnavailable, "CONTENT_UNAVAILABLE", "No words are available under the current content policy.")
		return
	}
	randomWords, err := words.RandomSecureFrom(count, pool)
	if err != nil {
		writeAPIErrorKey(w, r, http.StatusInternalServerError, "error.random", nil)
		return
	}
	recordWordLookupMetric()
	jsonResponse(w, map[string]interface{}{
		"count": len(randomWords),
		"words": randomWords,
	})
}

func apiRandomTextHandler(w http.ResponseWriter, r *http.Request) {
	count, ok := requestCount(w, r, "count", 6, 1, 100)
	if !ok {
		return
	}
	pool := requestWordPool(r)
	if len(pool) == 0 {
		writeTextErrorKey(w, r, http.StatusServiceUnavailable, "error.content_unavailable")
		return
	}
	randomWords, err := words.RandomSecureFrom(count, pool)
	if err != nil {
		writeTextErrorKey(w, r, http.StatusInternalServerError, "error.random")
		return
	}
	recordWordLookupMetric()
	textResponse(w, strings.Join(randomWords, "\n"))
}

func apiPassphraseHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	count, ok := requestCount(w, r, "count", 6, 1, 20)
	if !ok {
		return
	}

	separator := "-"
	if r.URL.Query().Has("separator") {
		separator = r.URL.Query().Get("separator")
	}
	if len(separator) > 8 {
		writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.separator_too_long", nil)
		return
	}

	capitalize, err := config.ParseBool(r.URL.Query().Get("capitalize"), true)
	if err != nil {
		writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.capitalize_invalid", nil)
		return
	}

	pool := requestWordPool(r)
	if len(pool) == 0 {
		writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "error.content_unavailable", nil)
		return
	}
	passphrase, err := words.PassphraseSecureFrom(count, separator, capitalize, pool)
	if err != nil {
		writeAPIErrorKey(w, r, http.StatusInternalServerError, "error.random", nil)
		return
	}
	recordPassphraseGeneratedMetric()
	passphraseWords := strings.Split(passphrase, separator)

	jsonResponse(w, map[string]interface{}{
		"passphrase":   passphrase,
		"entropy_bits": words.EntropyBitsFor(count, len(pool)),
		"words":        passphraseWords,
		"word_count":   count,
		"separator":    separator,
		"capitalized":  capitalize,
	})
}

func apiPassphraseTextHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	count, ok := requestCount(w, r, "count", 6, 1, 20)
	if !ok {
		return
	}

	separator := "-"
	if r.URL.Query().Has("separator") {
		separator = r.URL.Query().Get("separator")
	}
	if len(separator) > 8 {
		writeTextErrorKey(w, r, http.StatusBadRequest, "errors.separator_too_long")
		return
	}

	capitalize, err := config.ParseBool(r.URL.Query().Get("capitalize"), true)
	if err != nil {
		writeTextErrorKey(w, r, http.StatusBadRequest, "errors.capitalize_invalid")
		return
	}

	pool := requestWordPool(r)
	if len(pool) == 0 {
		writeTextErrorKey(w, r, http.StatusServiceUnavailable, "error.content_unavailable")
		return
	}
	passphrase, err := words.PassphraseSecureFrom(count, separator, capitalize, pool)
	if err != nil {
		writeTextErrorKey(w, r, http.StatusInternalServerError, "error.random")
		return
	}
	recordPassphraseGeneratedMetric()
	textResponse(w, passphrase)
}

func apiSearchHandler(w http.ResponseWriter, r *http.Request) {
	query := chi.URLParam(r, "query")
	if query == "" || len(query) > 100 {
		writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.search_query_length", nil)
		return
	}

	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "prefix"
	}
	if mode != "prefix" && mode != "contains" {
		writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.search_mode_invalid", nil)
		return
	}
	var results []string

	if mode == "contains" {
		results = words.SearchContains(query)
	} else {
		results = words.Search(query)
	}
	results = filterRestrictedWords(r, results)
	total := len(results)
	pageWords, pagination, ok := paginateList(w, r, results)
	if !ok {
		return
	}
	recordWordLookupMetric()

	jsonPaginatedResponse(w, r, map[string]interface{}{
		"query":   query,
		"mode":    mode,
		"count":   len(pageWords),
		"total":   total,
		"words":   pageWords,
		"limited": total > pagination["limit"].(int),
	}, pagination)
}

func apiSearchTextHandler(w http.ResponseWriter, r *http.Request) {
	query := chi.URLParam(r, "query")
	if query == "" || len(query) > 100 {
		writeTextErrorKey(w, r, http.StatusBadRequest, "errors.search_query_length")
		return
	}

	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "prefix"
	}
	if mode != "prefix" && mode != "contains" {
		writeTextErrorKey(w, r, http.StatusBadRequest, "errors.search_mode_invalid")
		return
	}
	var results []string

	if mode == "contains" {
		results = words.SearchContains(query)
	} else {
		results = words.Search(query)
	}
	results = filterRestrictedWords(r, results)
	pageWords, _, ok := paginateList(w, r, results)
	if !ok {
		return
	}

	recordWordLookupMetric()
	textResponse(w, strings.Join(pageWords, "\n"))
}

func apiAllWordsHandler(w http.ResponseWriter, r *http.Request) {
	allWords := requestWordPool(r)

	pageWords, pagination, ok := paginateList(w, r, allWords)
	if !ok {
		return
	}
	recordWordLookupMetric()

	jsonPaginatedResponse(w, r, map[string]interface{}{
		"words": pageWords,
		"count": len(pageWords),
		"total": len(allWords),
	}, pagination)
}

func paginateList(w http.ResponseWriter, r *http.Request, items []string) ([]string, map[string]interface{}, bool) {
	page := 1
	limit := 250
	if value := r.URL.Query().Get("page"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.page_positive", nil)
			return nil, nil, false
		}
		page = parsed
	}
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 250 {
			writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.limit_range", nil)
			return nil, nil, false
		}
		limit = parsed
	}
	total := len(items)
	pages := (total + limit - 1) / limit
	if pages == 0 {
		pages = 1
	}
	start := total
	if page <= pages {
		start = (page - 1) * limit
	}
	end := min(start+limit, total)
	return items[start:end], map[string]interface{}{
		"page": page, "limit": limit, "total": total, "pages": pages,
	}, true
}

func apiAllWordsTextHandler(w http.ResponseWriter, r *http.Request) {
	allWords := requestWordPool(r)
	pageWords, _, ok := paginateList(w, r, allWords)
	if !ok {
		return
	}
	recordWordLookupMetric()
	textResponse(w, strings.Join(pageWords, "\n"))
}

func apiByDiceCodeHandler(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "code")
	if contentWordRestricted(r, code) {
		writeAPIErrorKey(w, r, http.StatusNotFound, "errors.dice_code_not_found", nil)
		return
	}
	word, ok := words.ByDiceCode(code)
	if !ok {
		writeAPIErrorKey(w, r, http.StatusNotFound, "errors.dice_code_not_found", nil)
		return
	}
	recordWordLookupMetric()
	jsonResponse(w, map[string]string{"dice": code, "word": word})
}

func apiByDiceCodeTextHandler(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "code")
	code = strings.TrimSuffix(code, ".txt")
	if contentWordRestricted(r, code) {
		writeTextErrorKey(w, r, http.StatusNotFound, "errors.dice_code_not_found")
		return
	}
	word, ok := words.ByDiceCode(code)
	if !ok {
		writeTextErrorKey(w, r, http.StatusNotFound, "errors.dice_code_not_found")
		return
	}
	recordWordLookupMetric()
	textResponse(w, word)
}

func apiByLetterHandler(w http.ResponseWriter, r *http.Request) {
	letter := chi.URLParam(r, "letter")
	if len(letter) != 1 || (letter[0] < 'a' || letter[0] > 'z') && (letter[0] < 'A' || letter[0] > 'Z') {
		writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.letter_ascii", nil)
		return
	}
	result := filterRestrictedWords(r, words.ByLetter(letter))
	pageWords, pagination, ok := paginateList(w, r, result)
	if !ok {
		return
	}
	recordWordLookupMetric()

	jsonPaginatedResponse(w, r, map[string]interface{}{
		"letter": letter,
		"count":  len(pageWords),
		"total":  len(result),
		"words":  pageWords,
	}, pagination)
}

func apiByLetterTextHandler(w http.ResponseWriter, r *http.Request) {
	letter := chi.URLParam(r, "letter")
	if len(letter) != 1 || (letter[0] < 'a' || letter[0] > 'z') && (letter[0] < 'A' || letter[0] > 'Z') {
		writeTextErrorKey(w, r, http.StatusBadRequest, "errors.letter_ascii")
		return
	}
	result := filterRestrictedWords(r, words.ByLetter(letter))
	pageWords, _, ok := paginateList(w, r, result)
	if !ok {
		return
	}
	recordWordLookupMetric()
	textResponse(w, strings.Join(pageWords, "\n"))
}

func apiByLengthHandler(w http.ResponseWriter, r *http.Request) {
	length, err := strconv.Atoi(chi.URLParam(r, "length"))
	if err != nil || length < 1 || length > 100 {
		writeAPIErrorKey(w, r, http.StatusBadRequest, "error.length_range", map[string]string{"minimum": "1", "maximum": "100"})
		return
	}

	result := filterRestrictedWords(r, words.ByLength(length))
	pageWords, pagination, ok := paginateList(w, r, result)
	if !ok {
		return
	}
	recordWordLookupMetric()

	jsonPaginatedResponse(w, r, map[string]interface{}{
		"length": length,
		"count":  len(pageWords),
		"total":  len(result),
		"words":  pageWords,
	}, pagination)
}

func apiByLengthTextHandler(w http.ResponseWriter, r *http.Request) {
	length, err := strconv.Atoi(chi.URLParam(r, "length"))
	if err != nil || length < 1 || length > 100 {
		writeTextErrorFormatKey(w, r, http.StatusBadRequest, "error.length_range", map[string]string{"minimum": "1", "maximum": "100"})
		return
	}

	result := filterRestrictedWords(r, words.ByLength(length))
	pageWords, _, ok := paginateList(w, r, result)
	if !ok {
		return
	}
	recordWordLookupMetric()
	textResponse(w, strings.Join(pageWords, "\n"))
}

func apiStatsHandler(w http.ResponseWriter, r *http.Request) {
	recordWordLookupMetric()
	jsonResponse(w, words.StatsFor(requestWordPool(r)))
}

func apiLettersHandler(w http.ResponseWriter, r *http.Request) {
	recordWordLookupMetric()
	letters := words.LettersFor(requestWordPool(r))
	pageLetters, pagination, ok := paginateList(w, r, letters)
	if !ok {
		return
	}
	jsonPaginatedResponse(w, r, map[string]interface{}{"letters": pageLetters, "count": len(pageLetters), "total": len(letters)}, pagination)
}

func apiCountHandler(w http.ResponseWriter, r *http.Request) {
	recordWordLookupMetric()
	jsonResponse(w, map[string]interface{}{
		"count": len(requestWordPool(r)),
	})
}

func apiCountTextHandler(w http.ResponseWriter, r *http.Request) {
	recordWordLookupMetric()
	textResponse(w, strconv.Itoa(len(requestWordPool(r))))
}

func recordPassphraseGeneratedMetric() {
	if registry := metricsRegistry(); registry != nil {
		registry.RecordPassphraseGenerated()
	}
}

func recordWordLookupMetric() {
	if registry := metricsRegistry(); registry != nil {
		registry.RecordWordLookup()
	}
}

func requestBodyLimit(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}

type rateWindow struct {
	start time.Time
	count int
}

func newRateLimitMiddleware(limit int, window time.Duration) func(http.Handler) http.Handler {
	return rateLimitMiddleware(nil, nil, func() config.RateLimitConfig {
		return config.RateLimitConfig{Read: config.RateLimitClassConfig{Requests: limit, Window: int(window.Seconds())}}
	})
}

func newDynamicRateLimitMiddleware(cfg *config.ServerConfig, store *database.Store) func(http.Handler) http.Handler {
	rateLimiter := rateLimitMiddleware(cfg, store, nil)
	authFailure := authFailureMiddleware(cfg, store)
	cacheReadLimiter := rateLimitMiddleware(cfg, nil, nil)
	return func(next http.Handler) http.Handler {
		normal := authFailure(rateLimiter(next))
		cachedRead := cacheReadLimiter(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isCachedReadMaintenanceRequest(r) {
				cachedRead.ServeHTTP(w, r)
				return
			}
			normal.ServeHTTP(w, r)
		})
	}
}

func rateLimitMiddleware(cfg *config.ServerConfig, store *database.Store, testSettings func() config.RateLimitConfig) func(http.Handler) http.Handler {
	var mu sync.Mutex
	clients := make(map[string]rateWindow)
	alerted := make(map[string]time.Time)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsTorRequest(r) {
				if registry := metricsRegistry(); registry != nil {
					registry.RecordTorRequest()
				}
			}
			if IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			if r.Context().Value(mcpDispatchContextKey{}) == true {
				next.ServeHTTP(w, r)
				return
			}
			settings := config.RateLimitConfig{}
			abuse := config.AbuseDetectionConfig{}
			if testSettings != nil {
				settings = testSettings()
			} else if cfg != nil {
				unlockConfig := requestConfigReadLock(cfg, r)
				settings = cfg.Server.RateLimit
				abuse = cfg.Server.Security.AbuseDetection
				unlockConfig()
			}
			identity := rateLimitIdentity(cfg, store, r)
			if identity == "" {
				next.ServeHTTP(w, r)
				return
			}
			class, classSettings := rateLimitClass(cfg, r, settings)
			buckets := []struct {
				name string
				conf config.RateLimitClassConfig
			}{{class, classSettings}}
			if testSettings == nil && settings.GlobalBurst > 0 {
				buckets = append(buckets, struct {
					name string
					conf config.RateLimitClassConfig
				}{"global", config.RateLimitClassConfig{Requests: settings.GlobalBurst, Window: 60}})
			}
			now := time.Now().UTC()
			var retryAfter int64
			for _, bucket := range buckets {
				if bucket.conf.Requests <= 0 || bucket.conf.Window <= 0 {
					continue
				}
				var count, start int64
				var err error
				if store != nil {
					count, start, err = store.IncrementRateLimit(r.Context(), bucket.name+":"+identity, now.Unix(), int64(bucket.conf.Window))
				} else {
					mu.Lock()
					var accepted bool
					count, start, accepted = incrementInMemoryRateLimit(clients, bucket.name+":"+identity, now, time.Duration(bucket.conf.Window)*time.Second)
					mu.Unlock()
					if !accepted {
						w.Header().Set("Retry-After", strconv.Itoa(max(1, bucket.conf.Window)))
						writeAPIErrorKey(w, r, http.StatusTooManyRequests, "errors.request_capacity_unavailable", nil)
						return
					}
				}
				if err != nil {
					writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.rate_limiter_unavailable", nil)
					return
				}
				metricLimit := "per_ip"
				if bucket.name == "global" {
					metricLimit = "global"
				} else if strings.HasPrefix(identity, "token:") {
					metricLimit = "per_user"
				}
				metricStatus := "allowed"
				if count > int64(bucket.conf.Requests) {
					metricStatus = "limited"
				}
				if registry := metricsRegistry(); registry != nil {
					registry.RecordRateLimit(metricLimit, metricStatus)
				}
				if metricStatus == "limited" {
					remaining := start + int64(bucket.conf.Window) - now.Unix()
					if remaining > retryAfter {
						retryAfter = remaining
					}
				}
			}
			if store != nil && testSettings == nil && strings.HasPrefix(identity, "token:") {
				if err := detectAPIAbuse(r.Context(), store, r, identity, class, classSettings, abuse, now, &mu, alerted); err != nil {
					writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.abuse_detection_unavailable", nil)
					return
				}
			}
			if store != nil && testSettings == nil && cfg != nil && !IsAllowlisted(r.Context()) {
				if err := detectRequestFlood(r.Context(), cfg, store, r, class, classSettings, settings, abuse, now, &mu, alerted); err != nil {
					writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.abuse_detection_unavailable", nil)
					return
				}
			}
			if retryAfter > 0 {
				w.Header().Set("Retry-After", strconv.FormatInt(max(int64(1), retryAfter), 10))
				recordSecurityAudit(r, "security.rate_limit_exceeded", map[string]any{"endpoint": r.URL.Path, "class": class, "limit": classSettings.Requests}, "request rate limit exceeded")
				writeAPIErrorKey(w, r, http.StatusTooManyRequests, "errors.too_many_requests", nil)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func rateLimitIdentity(cfg *config.ServerConfig, store *database.Store, r *http.Request) string {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		provided := sha256.Sum256([]byte(parts[1]))
		if cfg != nil && cfg.Secrets.OperatorTokenValid() {
			operator := sha256.Sum256([]byte(cfg.Secrets.Server.Token))
			if hmac.Equal(provided[:], operator[:]) {
				return "token:operator:" + hex.EncodeToString(provided[:])
			}
		}
		if store != nil {
			if token, err := store.AuthenticateToken(r.Context(), parts[1]); err == nil {
				return "token:" + token.ID
			}
		}
	}
	if IsTorRequest(r) {
		if strings.HasPrefix(r.RemoteAddr, "tor:") {
			return r.RemoteAddr
		}
		return "tor"
	}
	if IsI2PRequest(r) {
		return "i2p"
	}
	if ip, ok := requestClientIP(cfg, r); ok {
		return "ip:" + ip.String()
	}
	return "ip:unknown"
}

func rateLimitClass(cfg *config.ServerConfig, r *http.Request, settings config.RateLimitConfig) (string, config.RateLimitClassConfig) {
	method := r.Method
	path := r.URL.Path
	if isMCPTransportPath(path) {
		switch r.Header.Get("Mcp-Method") {
		case "tools/list", "ping":
			method = http.MethodGet
			path = ""
		case "tools/call":
			name, valid := mcpHeaderName(r.Header.Get("Mcp-Name"))
			if valid {
				tools, err := mcpTools(cfg)
				if err == nil {
					for _, tool := range tools {
						if tool.Name == name {
							method = tool.Method
							path = tool.Path
							break
						}
					}
				}
			}
		}
	}
	if path == "/healthz" || strings.HasSuffix(path, "/server/healthz") || strings.HasSuffix(path, "/healthz") {
		return "health", settings.Health
	}
	if method == http.MethodGet || method == http.MethodHead {
		return "read", settings.Read
	}
	return "write", settings.Write
}

func incrementInMemoryRateLimit(clients map[string]rateWindow, key string, now time.Time, window time.Duration) (int64, int64, bool) {
	if len(clients) >= 10000 {
		for existingKey, value := range clients {
			if now.Sub(value.start) >= window {
				delete(clients, existingKey)
			}
		}
	}
	entry, exists := clients[key]
	if !exists && len(clients) >= 10000 {
		return 0, now.Unix(), false
	}
	if entry.start.IsZero() || now.Sub(entry.start) >= window {
		entry = rateWindow{start: now}
	}
	entry.count++
	clients[key] = entry
	return int64(entry.count), entry.start.Unix(), true
}

func swaggerJSONHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		varyURLResolution(w)
		var document map[string]interface{}
		openAPISpecData, err := servedOpenAPISpecForLanguage(i18n.LanguageFromRequest(r), cfg)
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusInternalServerError, "errors.api_spec_unavailable", nil)
			return
		}
		if err := json.Unmarshal(openAPISpecData, &document); err != nil {
			writeAPIErrorKey(w, r, http.StatusInternalServerError, "errors.api_spec_unavailable", nil)
			return
		}
		document["servers"] = []map[string]string{{"url": BuildURL(r, "/api/"+configuredAPIVersion(cfg))}}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		writeJSON(w, document)
	}
}

type graphQLRequest struct {
	Query         string          `json:"query"`
	Variables     json.RawMessage `json:"variables"`
	OperationName string          `json:"operationName"`
}

func graphqlHandlerWithAPI(api http.Handler, apiVersion string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		graphqlHandlerWithResolver(w, r, api, apiVersion)
	}
}

func graphqlHandlerWithResolver(w http.ResponseWriter, r *http.Request, api http.Handler, apiVersion string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		writeAPIErrorKey(w, r, http.StatusMethodNotAllowed, "errors.graphql_method_not_allowed", nil)
		return
	}
	var request graphQLRequest
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		values := r.URL.Query()
		request.Query = values.Get("query")
		request.OperationName = values.Get("operationName")
		if variables := values.Get("variables"); variables != "" {
			request.Variables = json.RawMessage(variables)
		}
		if strings.TrimSpace(request.Query) == "" {
			writeGraphQLJSON(w, http.StatusOK, map[string]string{"message": i18n.Translate(i18n.LanguageFromRequest(r), "graphql.errors.query_hint")})
			return
		}
	} else if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request); err != nil {
			writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.graphql_json_query_required", nil)
			return
		}
	} else {
		if err := r.ParseForm(); err != nil {
			writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.graphql_query_required", nil)
			return
		}
		request.Query = r.FormValue("query")
	}
	if len(request.Query) > 4096 || strings.TrimSpace(request.Query) == "" {
		writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.graphql_query_length", nil)
		return
	}
	variables := make(map[string]interface{})
	if len(request.Variables) > 0 {
		if err := json.Unmarshal(request.Variables, &variables); err != nil || variables == nil {
			writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.graphql_variables_object", nil)
			return
		}
	}
	language := i18n.LanguageFromRequest(r)
	graphqlContext := r.Context()
	if api != nil {
		graphqlContext = graphqlapi.WithOperationResolver(graphqlContext, graphqlOperationResolver(api, apiVersion, r))
		w.Header().Set("Cache-Control", "public, max-age=60")
	}
	result, err := graphqlapi.Execute(graphqlContext, request.Query, request.OperationName, variables, language)
	if err != nil {
		writeGraphQLError(w, "GRAPHQL_SCHEMA_ERROR", i18n.Translate(language, "graphql.errors.schema_unavailable"))
		return
	}
	if language != "en" {
		for index := range result.Errors {
			if translated, ok := i18n.TranslateMessage(language, result.Errors[index].Message); ok {
				result.Errors[index].Message = translated
			} else {
				result.Errors[index].Message = i18n.Translate(language, "graphql.errors.validation")
			}
		}
	}
	writeGraphQLJSON(w, http.StatusOK, result)
}

func serviceWorkerHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		file, err := staticFS.Open("static/sw.js")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer func() {
			if err := file.Close(); err != nil {
				log.Printf("close embedded service worker: %v", err)
			}
		}()
		content, err := io.ReadAll(file)
		if err != nil {
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.service_worker_unavailable"), http.StatusInternalServerError)
			return
		}
		assetStamp := buildAssetStamp()
		content = []byte(strings.ReplaceAll(string(content), "__PROJECT_VERSION__", assetStamp))
		if cfg.Server.Mode == "development" && r.URL.Query().Get("e2e-waiting-handover") == "1" {
			content = append(content, []byte("\n// E2E update handover fixture\n")...)
		}
		prefix := baseURLPrefix(cfg, r)
		stamp := fmt.Sprintf("%x", sha256.Sum256(append(content, []byte(prefix)...)))
		etag := `"` + stamp + `"`
		varyURLResolution(w)
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Service-Worker-Allowed", relativePath(prefix, "/"))
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write(content)
	}
}

func localeHandler(w http.ResponseWriter, r *http.Request) {
	locale, ok := i18n.LocaleJSON(chi.URLParam(r, "lang"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(locale)
}

func aboutAPIHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.LanguageFromRequest(r)
		format, content, ok := cfg.OperatorContent("about", lang)
		if !ok {
			format = "markdown"
			content = "## " + i18n.Translate(lang, "page.about_description") + "\n\n" + cfgSiteDescription(cfg, lang) + "\n\n## " + i18n.Translate(lang, "page.about_features") + "\n\n- " + i18n.Translate(lang, "page.about_feature_list") + "\n- " + fmt.Sprintf("%d · EFF Large Wordlist", words.Count()) + "\n- " + i18n.Translate(lang, "page.about_feature_cli") + "\n\n## " + i18n.Translate(lang, "page.about_attribution") + "\n\n" + i18n.Translate(lang, "page.about_attribution_body")
			content = "> " + cfgSiteTagline(cfg, lang) + "\n\n" + content
		} else {
			format = operatorAPIFormat(format)
		}
		jsonResponse(w, map[string]string{"title": cfgSiteTitle(cfg), "content": content, "format": format})
	}
}

func operatorAPIFormat(format string) string {
	switch format {
	case "md":
		return "markdown"
	case "txt":
		return "text"
	default:
		return format
	}
}

func termsAPIHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.LanguageFromRequest(r)
		if format, content, ok := cfg.OperatorContent("terms", lang); ok {
			jsonResponse(w, map[string]string{
				"title": i18n.Translate(lang, "page.terms_title"), "content": content, "format": operatorAPIFormat(format),
			})
			return
		}
		sections := [][2]string{
			{i18n.Translate(lang, "page.terms_acceptance_title"), i18n.Translate(lang, "page.terms_acceptance_body")},
			{i18n.Translate(lang, "page.terms_acceptable_use_title"), i18n.Translate(lang, "page.terms_acceptable_use_body")},
			{i18n.Translate(lang, "page.terms_liability_title"), i18n.Translate(lang, "page.terms_liability_body")},
			{i18n.Translate(lang, "page.terms_changes_title"), i18n.Translate(lang, "page.terms_changes_body")},
			{i18n.Translate(lang, "page.terms_governing_law_title"), i18n.Translate(lang, "page.terms_governing_law_body")},
		}
		var content strings.Builder
		for _, section := range sections {
			if content.Len() > 0 {
				content.WriteString("\n\n")
			}
			content.WriteString("## ")
			content.WriteString(section[0])
			content.WriteString("\n\n")
			content.WriteString(section[1])
		}
		jsonResponse(w, map[string]string{
			"title":   i18n.Translate(lang, "page.terms_title"),
			"content": content.String(),
			"format":  "markdown",
		})
	}
}

func helpAPIHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.LanguageFromRequest(r)
		links := hubLinks(cfg, lang, "help")
		pages := make([]map[string]string, 0, len(links))
		for _, link := range links {
			pages = append(pages, map[string]string{"title": link.Title, "path": link.URL})
		}
		w.Header().Set("Cache-Control", "no-store")
		jsonResponse(w, map[string]interface{}{
			"title":   i18n.Translate(lang, "page.help_title"),
			"content": helpAPIContent(cfg, r, lang, activeTorSnapshot(), activeI2PSnapshot()),
			"format":  "markdown",
			"pages":   pages,
		})
	}
}

func apiSecurityHandler(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.security_information_unavailable", nil)
			return
		}
		secret, err := store.InstallationSecret(r.Context())
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusInternalServerError, "errors.security_information_unavailable", nil)
			return
		}
		varyURLResolution(w)
		now := time.Now().UTC()
		contacts := []map[string]string{}
		if reportURL := strings.TrimSpace(cfg.WebSecurity.ReportURL); reportURL != "" && !IsTorRequest(r) {
			contacts = append(contacts, map[string]string{"type": "github", "value": reportURL})
		}
		contacts = append(contacts, map[string]string{
			"type":  "contact_form",
			"value": BuildURL(r, "/server/contact?security_id="+rotatingSecurityID(secret, now.Unix())),
		})
		securityEmail := strings.TrimSpace(cfg.Server.Contact.Security.Email)
		if IsTorRequest(r) {
			securityEmail = strings.TrimSpace(cfg.Server.Tor.ContactEmail)
		}
		if email := securityEmail; email != "" {
			contacts = append(contacts, map[string]string{"type": "email", "value": "mailto:" + email})
		}
		fingerprint, err := store.AppSecret(r.Context(), "pgp.fingerprint")
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusInternalServerError, "errors.security_information_unavailable", nil)
			return
		}
		pgpInfo := map[string]interface{}{"available": false, "url": nil, "fingerprint": nil}
		if fingerprint != "" {
			pgpInfo["fingerprint"] = fingerprint
		}
		if files := activePGPFiles(); files != nil {
			if publicKey, keyErr := files.LoadPublic(); keyErr == nil {
				if fingerprint, fingerprintErr := openpgp.Fingerprint(publicKey); fingerprintErr == nil {
					pgpInfo = map[string]interface{}{"available": true, "url": BuildURL(r, "/.well-known/pgp-key.asc"), "fingerprint": fingerprint}
				}
			}
		}
		thanks, err := store.ListSecurityThanks(r.Context())
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusInternalServerError, "errors.security_acknowledgments_unavailable", nil)
			return
		}
		jsonResponse(w, map[string]interface{}{
			"contacts":   contacts,
			"expires":    securityExpiry(cfg, now).Format(time.RFC3339),
			"pgp":        pgpInfo,
			"thanks":     thanks,
			"policy_url": BuildURL(r, "/server/security/policy"),
			"thanks_url": BuildURL(r, "/server/security/thanks"),
			"report_url": BuildURL(r, "/server/contact"),
		})
	}
}

func apiSecurityPolicyHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]string{"policy": securityPolicyMarkdown(cfg, r)})
	}
}

func apiSecurityThanksHandler(store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.security_acknowledgments_unavailable", nil)
			return
		}
		entries, err := store.ListSecurityThanks(r.Context())
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusInternalServerError, "errors.security_acknowledgments_unavailable", nil)
			return
		}
		jsonResponse(w, map[string]interface{}{"entries": entries})
	}
}

func dpoAPIHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		varyURLResolution(w)
		name := strings.TrimSpace(cfg.Server.Contact.DPO.Name)
		email := strings.TrimSpace(cfg.Server.Contact.DPO.Email)
		if IsTorRequest(r) {
			name = ""
			email = strings.TrimSpace(cfg.Server.Tor.ContactEmail)
		} else if email == "" {
			email = strings.TrimSpace(cfg.Server.Contact.General.Email)
		}
		jsonResponse(w, map[string]string{
			"name":        name,
			"email":       email,
			"privacy_url": BuildURL(r, "/server/privacy"),
		})
	}
}

func privacyAPIHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lang := i18n.LanguageFromRequest(r)
		privacy := cfg.Server.Privacy
		retention := strings.TrimSpace(privacy.Retention.Period)
		if retention == "" {
			retention = i18n.Translate(lang, "page.privacy_retention_default")
		}
		analyticsDescription := privacy.GetAnalyticsDescription()
		if strings.TrimSpace(privacy.Cookies.Analytics.Description) == "" {
			analyticsDescription = strings.TrimSpace(i18n.Translate(lang, "page.privacy_cookie_analytics") + " " + analyticsDescription)
		}
		optedOut := false
		if cookie, err := r.Cookie("ccpa_opt_out"); err == nil {
			optedOut = cookie.Value == "true"
		}
		consentMessage := privacy.GetConsentMessage()
		usageKey := "page.privacy_usage"
		if privacy.Data.Sold {
			usageKey = "page.privacy_usage_sold"
		}
		if strings.TrimSpace(consentMessage) == "" {
			consentMessage = i18n.Translate(lang, "privacy.consent.message")
		}
		operatorFormat, operatorContent, hasOperatorContent := cfg.OperatorContent("privacy", lang)
		if !hasOperatorContent {
			operatorFormat, operatorContent = "", ""
		}
		sharing := privacy.Data.Sharing
		if sharing == nil {
			sharing = []config.PrivacySharingEntry{}
		}
		services := trackingPrivacyServices(lang, cfg.Server.Tracking, privacy.ThirdParty.Services)
		trackingName := trackingTypeName(cfg.Server.Tracking.Type)
		jsonResponse(w, map[string]interface{}{
			"summary": map[string]bool{
				"data_stored_on_server": privacy.Data.StoredOnServer,
				"data_sold":             privacy.Data.Sold,
				"user_control":          true,
			},
			"cookies": map[string]interface{}{
				"essential":   map[string]interface{}{"enabled": privacy.Cookies.Essential.Enabled, "description": privacy.Cookies.Essential.Description},
				"preferences": map[string]interface{}{"enabled": privacy.Cookies.Preferences.Enabled, "description": privacy.Cookies.Preferences.Description},
				"analytics":   map[string]interface{}{"enabled": privacy.Cookies.Analytics.Enabled, "description": analyticsDescription},
			},
			"data": map[string]interface{}{
				"sold": privacy.Data.Sold, "stored_on_server": privacy.Data.StoredOnServer, "sharing": sharing,
			},
			"tracking": map[string]interface{}{"enabled": trackingName != "", "type": cfg.Server.Tracking.Type, "type_name": trackingName},
			"retention": map[string]interface{}{
				"period": retention, "export_available": privacy.Retention.ExportAvailable, "deletion_available": privacy.Retention.DeletionAvailable,
			},
			"third_party": map[string]interface{}{"services": services},
			"ccpa": map[string]interface{}{
				"applicable": privacy.IsCCPAApplicable(), "opt_out_url": "/server/privacy#ccpa-opt-out", "user_opted_out": optedOut,
			},
			"content": map[string]string{
				"consent_message":    consentMessage,
				"data_collection":    i18n.Translate(lang, "page.privacy_collection_body"),
				"data_usage":         i18n.Translate(lang, usageKey),
				"data_security":      i18n.Translate(lang, "page.privacy_security_body"),
				"operator_extension": operatorContent,
				"operator_format":    operatorFormat,
			},
		})
	}
}

func contactAPIHandler(cfg *config.ServerConfig, store *database.Store, version string, mail *email.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || !cfg.Server.Pages.Contact.Enabled {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			writeAPIErrorKey(w, r, http.StatusMethodNotAllowed, "error.method_not_allowed", nil)
			return
		}
		if store == nil {
			writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.contact_token_storage_unavailable", nil)
			return
		}
		if r.Method == http.MethodPost {
			contactAPIPost(w, r, cfg, store, version, mail)
			return
		}
		if r.Method == http.MethodHead {
			contentType := "application/json; charset=utf-8"
			if prefersPlainText(r) {
				contentType = "text/plain; charset=utf-8"
			}
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(http.StatusOK)
			return
		}
		formToken, err := issueContactFormToken(r.Context(), store, time.Now())
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.contact_form_unavailable", nil)
			return
		}
		lang := i18n.LanguageFromRequest(r)
		captcha, err := contactCaptchaDescriptor(r.Context(), cfg, r, store, lang)
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.contact_captcha_unavailable", nil)
			return
		}
		types := []string{"abuse", "dmca", "privacy"}
		if supplied := strings.TrimSpace(r.URL.Query().Get("security_id")); validSecurityID(r.Context(), store, supplied, time.Now().Unix()) {
			types = append(types, "security")
		}
		abuseEmail := strings.TrimSpace(cfg.Server.Contact.Abuse.Email)
		if IsTorRequest(r) {
			abuseEmail = strings.TrimSpace(cfg.Server.Tor.ContactEmail)
		} else if abuseEmail == "" {
			abuseEmail = strings.TrimSpace(cfg.Server.Contact.General.Email)
		}
		jsonResponse(w, map[string]interface{}{
			"types":        types,
			"fields":       contactAPIDescriptors(types),
			"captcha":      captcha,
			"form_token":   formToken,
			"security_url": BuildURL(r, "/server/security"),
			"abuse_email":  abuseEmail,
		})
	}
}

func contactAPIDescriptors(types []string) []map[string]interface{} {
	when := func(field string, values ...string) map[string]interface{} {
		return map[string]interface{}{"field": field, "in": values}
	}
	field := func(name, kind string, required bool, maxLength interface{}) map[string]interface{} {
		return map[string]interface{}{"name": name, "type": kind, "required": required, "max_length": maxLength}
	}
	fields := []map[string]interface{}{
		field("name", "text", true, 100),
		field("email", "email", true, 254),
		{"name": "type", "type": "enum", "required": true, "max_length": nil, "values": types},
		{"name": "reported_url", "type": "url", "required": false, "max_length": 2048, "required_when": when("type", "abuse", "dmca")},
		{"name": "reason", "type": "enum", "required": false, "max_length": nil, "required_when": map[string]interface{}{"field": "type", "equals": "abuse"}, "values": []string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}},
		{"name": "copyrighted_work", "type": "text", "required": false, "max_length": 2000, "required_when": map[string]interface{}{"field": "type", "equals": "dmca"}},
		{"name": "good_faith", "type": "boolean", "required": false, "max_length": nil, "required_when": map[string]interface{}{"field": "type", "equals": "dmca"}},
		{"name": "accuracy", "type": "boolean", "required": false, "max_length": nil, "required_when": map[string]interface{}{"field": "type", "equals": "dmca"}},
		{"name": "signature", "type": "text", "required": false, "max_length": 100, "required_when": map[string]interface{}{"field": "type", "equals": "dmca"}},
		{"name": "request_kind", "type": "enum", "required": false, "max_length": nil, "required_when": map[string]interface{}{"field": "type", "equals": "privacy"}, "values": []string{"access", "export", "deletion", "correction", "opt_out", "other"}},
		{"name": "subject", "type": "text", "required": false, "max_length": 200, "required_when": when("type", "abuse", "dmca", "privacy")},
		{"name": "message", "type": "textarea", "required": false, "max_length": 5000, "required_when": when("type", "abuse", "dmca", "privacy")},
		{"name": "researcher_gpg", "type": "text", "required": false, "max_length": 16384, "max_length_when": []map[string]interface{}{{"prefix": "https://", "max_length": 2048}}},
		{"name": "component", "type": "text", "required": false, "max_length": 255, "required_when": map[string]interface{}{"field": "type", "equals": "security"}},
		{"name": "endpoint", "type": "text", "required": false, "max_length": 2048},
		{"name": "severity", "type": "enum", "required": false, "max_length": nil, "required_when": map[string]interface{}{"field": "type", "equals": "security"}, "values": []string{"critical", "high", "medium", "low", "informational"}},
		{"name": "vulnerability_summary", "type": "text", "required": false, "max_length": 200, "required_when": map[string]interface{}{"field": "type", "equals": "security"}},
		{"name": "steps", "type": "textarea", "required": false, "max_length": 10000, "required_when": map[string]interface{}{"field": "type", "equals": "security"}},
		{"name": "impact", "type": "textarea", "required": false, "max_length": 5000, "required_when": map[string]interface{}{"field": "type", "equals": "security"}},
		{"name": "suggested_fix", "type": "textarea", "required": false, "max_length": 5000},
		{"name": "cve_requested", "type": "boolean", "required": false, "max_length": nil},
		{"name": "timeline_days", "type": "integer", "required": false, "max_length": nil, "default": 90},
		{"name": "credit_preference", "type": "enum", "required": false, "max_length": nil, "required_when": map[string]interface{}{"field": "type", "equals": "security"}, "values": []string{"name", "handle", "no", "anon"}},
		{"name": "credit_handle", "type": "text", "required": false, "max_length": 100, "required_when": map[string]interface{}{"field": "credit_preference", "equals": "handle"}},
		{"name": "coordinated_disclosure", "type": "boolean", "required": false, "max_length": nil, "required_when": map[string]interface{}{"field": "type", "equals": "security"}},
		{"name": "app_version", "type": "hidden", "required": false, "max_length": 64, "required_when": map[string]interface{}{"field": "type", "equals": "security"}},
		{"name": "commit_hash", "type": "hidden", "required": false, "max_length": 64, "required_when": map[string]interface{}{"field": "type", "equals": "security"}},
		{"name": "timestamp", "type": "hidden", "required": false, "max_length": 40, "required_when": map[string]interface{}{"field": "type", "equals": "security"}},
		{"name": "request_user_agent", "type": "hidden", "required": false, "max_length": 512, "required_when": map[string]interface{}{"field": "type", "equals": "security"}},
		{"name": "security_id", "type": "hidden", "required": false, "max_length": 16, "required_when": map[string]interface{}{"field": "type", "equals": "security"}},
	}
	if len(types) < 4 {
		securityOnly := map[string]bool{"researcher_gpg": true, "component": true, "endpoint": true, "severity": true, "vulnerability_summary": true, "steps": true, "impact": true, "suggested_fix": true, "cve_requested": true, "timeline_days": true, "credit_preference": true, "credit_handle": true, "coordinated_disclosure": true}
		filtered := fields[:0]
		for _, descriptor := range fields {
			if !securityOnly[descriptor["name"].(string)] {
				filtered = append(filtered, descriptor)
			}
		}
		fields = filtered
	}
	return fields
}

func decodeContactJSONObject(body []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, errors.New("contact JSON body must be an object")
	}
	payload := make(map[string]json.RawMessage)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, errors.New("contact JSON field name is invalid")
		}
		if _, exists := payload[key]; exists {
			return nil, fmt.Errorf("duplicate contact JSON field %q", key)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		payload[key] = value
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return nil, errors.New("contact JSON object is incomplete")
	}
	var extra interface{}
	if decoder.Decode(&extra) != io.EOF {
		return nil, errors.New("contact JSON body has trailing data")
	}
	return payload, nil
}

func contactAPIPost(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, store *database.Store, version string, mail *email.Manager) {
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	if !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		writeAPIErrorKey(w, r, http.StatusUnsupportedMediaType, "errors.contact_json_required", nil)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || !utf8.Valid(body) {
		recordContactBlock(cfg, r, "shape", false)
		writeContactValidationError(w, r, cfg, store, map[string]string{"body": "invalid contact submission"})
		return
	}
	payload, err := decodeContactJSONObject(body)
	if err != nil || payload == nil {
		recordContactBlock(cfg, r, "shape", false)
		writeContactValidationError(w, r, cfg, store, map[string]string{"body": "invalid contact submission"})
		return
	}
	values := make(url.Values, len(payload))
	for key, raw := range payload {
		if key == "website" {
			recordContactBlock(cfg, r, "shape", false)
			writeContactValidationError(w, r, cfg, store, map[string]string{"website": "unknown field"})
			return
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			var boolean bool
			if err := json.Unmarshal(raw, &boolean); err == nil {
				value = strconv.FormatBool(boolean)
			} else {
				var number json.Number
				if err := json.Unmarshal(raw, &number); err == nil {
					value = number.String()
				} else if string(raw) == "null" {
					value = ""
				} else {
					recordContactBlock(cfg, r, "shape", false)
					writeContactValidationError(w, r, cfg, store, map[string]string{key: "must be a scalar value"})
					return
				}
			}
		}
		values.Set(key, value)
	}
	step := values.Get("step")
	if step == "" {
		step = "submit"
		values.Set("step", step)
	}
	if step == "edit" {
		writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.contact_submit_confirm_required", nil)
		return
	}
	if step == "submit" && (values.Has("review_token") || values.Has("confirmed")) {
		recordContactBlock(cfg, r, "shape", false)
		writeContactValidationError(w, r, cfg, store, map[string]string{"step": "invalid protocol fields"})
		return
	}
	if step == "submit" {
		if values.Get("type") == "security" {
			values.Set("app_version", version)
			values.Set("commit_hash", buildCommit)
			values.Set("timestamp", time.Now().UTC().Format(time.RFC3339))
			values.Set("request_user_agent", truncateContactText(r.UserAgent(), 512))
		}
		fieldErrors := contactShapeErrors(values.Get("type"), values)
		if len(fieldErrors) != 0 || !validContactShape(values.Get("type"), values) {
			reason := "shape"
			recordContactBlock(cfg, r, reason, false)
			if len(fieldErrors) == 0 {
				fieldErrors["content"] = "invalid contact fields"
			}
			writeContactValidationError(w, r, cfg, store, fieldErrors)
			return
		}
		if valid, reason := consumeContactFormTokenForConfig(r.Context(), store, values.Get("form_token"), time.Now(), cfg); !valid {
			recordContactBlock(cfg, r, reason, reason == "replay")
			writeContactValidationError(w, r, cfg, store, map[string]string{"form_token": "Please wait a moment and submit again"})
			return
		}
		nextFormToken, err := issueContactFormToken(r.Context(), store, time.Now())
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.contact_form_token_unavailable", nil)
			return
		}
		captchaValid, captchaUnavailable := validateContactCaptcha(r.Context(), cfg, r, store, values, time.Now())
		if !captchaValid {
			recordContactBlock(cfg, r, "captcha", true)
			captcha, err := contactCaptchaDescriptor(r.Context(), cfg, r, store, i18n.LanguageFromRequest(r))
			if err != nil {
				writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.contact_captcha_unavailable", nil)
				return
			}
			if captchaUnavailable {
				writeContactCaptchaUnavailable(w, r, captcha, nextFormToken)
			} else {
				writeContactCaptchaError(w, r, captcha, nextFormToken)
			}
			return
		}
		if reason, retry := checkContactRate(cfg, r, values.Get("email"), time.Now(), false); reason != "" {
			recordContactBlock(cfg, r, reason, false)
			writeContactRateLimitError(w, r, cfg, store, reason, retry)
			return
		}
		contentErrors := validateContactContent(cfg, r, values.Get("type"), values)
		if len(contentErrors) != 0 {
			reason := "content"
			if _, ok := contentErrors["markup"]; ok {
				reason = "markup"
			}
			recordContactBlock(cfg, r, reason, true)
			writeContactValidationError(w, r, cfg, store, map[string]string{"message": "Your message could not be sent"})
			return
		}
		if values.Get("type") == "security" && !validSecurityID(r.Context(), store, values.Get("security_id"), time.Now().Unix()) {
			writeContactValidationError(w, r, cfg, store, map[string]string{"security_id": "invalid or expired"})
			return
		}
		token, err := issueContactReviewToken(r.Context(), store, values, values.Get("website") != "", time.Now())
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.contact_review_unavailable", nil)
			return
		}
		subject := contactReviewSubject(values.Get("type"), contactValues(values))
		jsonResponse(w, map[string]interface{}{
			"review":                map[string]string{"type": values.Get("type"), "email": values.Get("email"), "subject": subject},
			"review_token":          token,
			"confirm_after_seconds": int(contactReviewMinimumAge / time.Second),
			"form_token":            nextFormToken,
		})
		return
	}
	if step != "confirm" {
		writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.contact_step_invalid", nil)
		return
	}
	valid, discard, reviewReason := consumeContactReviewTokenForConfig(r.Context(), store, values.Get("review_token"), values, time.Now(), cfg)
	if !valid || values.Get("confirmed") != "true" {
		if reviewReason == "" {
			reviewReason = "review"
		}
		recordContactBlock(cfg, r, reviewReason, reviewReason == "replay")
		writeContactValidationError(w, r, cfg, store, map[string]string{"review_token": "Please read the details and confirm"})
		return
	}
	nextFormToken, err := issueContactFormToken(r.Context(), store, time.Now())
	if err != nil {
		writeAPIErrorKey(w, r, http.StatusServiceUnavailable, "errors.contact_form_token_unavailable", nil)
		return
	}
	clean := cloneContactValues(values)
	for _, field := range []string{"step", "review_token", "confirmed", "csrf_token", "form_token", "captcha_id", "captcha_answer", "captcha_response", "g-recaptcha-response", "h-captcha-response"} {
		clean.Del(field)
	}
	if clean.Get("type") == "security" {
		clean.Set("app_version", version)
		clean.Set("commit_hash", buildCommit)
		clean.Set("timestamp", contactReviewTimestamp(values.Get("review_token")))
		clean.Set("request_user_agent", truncateContactText(r.UserAgent(), 512))
	}
	if !validContactShape(clean.Get("type"), clean) {
		recordContactBlock(cfg, r, "shape", false)
		writeContactValidationError(w, r, cfg, store, contactShapeErrors(clean.Get("type"), clean))
		return
	}
	if discard {
		recordContactBlock(cfg, r, "honeypot", true)
		jsonResponse(w, map[string]interface{}{"form_token": nextFormToken})
		return
	}
	if reason, retry := checkContactRate(cfg, r, values.Get("email"), time.Now(), true); reason != "" {
		recordContactBlock(cfg, r, reason, false)
		writeContactRateLimitError(w, r, cfg, store, reason, retry)
		return
	}
	if clean.Get("type") != "security" {
		duplicate, finishDelivery, available := reserveContactSubmission(cfg, clean, time.Now())
		if duplicate {
			recordContactBlock(cfg, r, "duplicate", true)
			jsonResponse(w, map[string]string{"form_token": nextFormToken, "message": i18n.Translate(i18n.LanguageFromRequest(r), "contact.submission_received")})
			return
		}
		if !available {
			writeContactDeliveryError(w, http.StatusServiceUnavailable, i18n.Translate(i18n.LanguageFromRequest(r), "error.contact_unavailable"), nextFormToken, r, cfg, store)
			return
		}
		defer finishDelivery(false)
		if err := sendContactReport(r.Context(), cfg, r, mail, clean.Get("type"), clean, i18n.LanguageFromRequest(r)); err != nil {
			message := i18n.Translate(i18n.LanguageFromRequest(r), "error.contact_unavailable")
			if errors.Is(err, email.ErrNotConfigured) || errors.Is(err, email.ErrUnavailable) {
				message = i18n.Translate(i18n.LanguageFromRequest(r), "error.smtp_required")
			}
			writeContactDeliveryError(w, http.StatusServiceUnavailable, message, nextFormToken, r, cfg, store)
			return
		}
		finishDelivery(true)
		jsonResponse(w, map[string]string{"form_token": nextFormToken, "message": i18n.Translate(i18n.LanguageFromRequest(r), "contact.submission_received")})
		return
	}
	if !validContactShape("security", clean) {
		writeContactValidationError(w, r, cfg, store, contactShapeErrors("security", clean))
		return
	}
	if !validSecurityID(r.Context(), store, clean.Get("security_id"), time.Now().Unix()) {
		writeContactValidationError(w, r, cfg, store, map[string]string{"security_id": "invalid or expired"})
		return
	}
	trackingID, acknowledged, err := saveConfirmedSecurityReport(r.Context(), cfg, r, store, mail, clean)
	if err != nil {
		writeContactDeliveryError(w, http.StatusServiceUnavailable, "security report storage is unavailable", nextFormToken, r, cfg, store)
		return
	}
	data := map[string]interface{}{"tracking_id": trackingID, "form_token": nextFormToken}
	if acknowledged {
		data["message"] = "We received your report. Your tracking ID is " + trackingID + ". A confirmation email is on its way."
	} else {
		data["message"] = "We received your report. Your tracking ID is " + trackingID + "."
	}
	jsonResponse(w, data)
}

func preferencesAPIHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			jsonResponse(w, preferenceSnapshot(r, cfg))
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		}
		values := make(url.Values)
		if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
			var payload map[string]json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload == nil {
				writeAPIErrorCode(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid JSON preferences")
				return
			}
			for key, raw := range payload {
				var value string
				if json.Unmarshal(raw, &value) != nil {
					value = ""
				}
				values.Set(key, value)
			}
		} else if err := r.ParseForm(); err != nil {
			writeAPIErrorCode(w, http.StatusBadRequest, "VALIDATION_FAILED", "invalid preference form")
			return
		} else {
			values = r.Form
		}
		for _, key := range []string{"code", "csrf_token", "redirect", "action", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out"} {
			values.Del(key)
		}
		updates, invalid := validatePreferenceUpdates(values)
		if len(updates) == 0 {
			writeAPIErrorCode(w, http.StatusBadRequest, "VALIDATION_FAILED", "no valid preference values supplied")
			return
		}
		result := preferenceApplyResult{Applied: []string{}, Ignored: invalid, Values: make(map[string]string)}
		if !preferenceConsentAllows(r, cfg) {
			result.ConsentRequired = true
			for name := range updates {
				result.Ignored = append(result.Ignored, name)
			}
		} else {
			for name, value := range updates {
				writePreferenceCookie(w, r, cfg, name, value)
				result.Applied = append(result.Applied, name)
				result.Values[name] = value
			}
		}
		sort.Strings(result.Applied)
		sort.Strings(result.Ignored)
		jsonResponse(w, preferenceResponse(r, cfg, result))
	}
}

func syncAPIHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		varyURLResolution(w)
		fullURL, code := syncExport(r, cfg)
		response := preferenceSnapshot(r, cfg)
		response["url"], response["code"] = fullURL, code
		jsonResponse(w, response)
	}
}

func syncAPIImportHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		result := applySyncValues(w, r, cfg, r.URL.Query().Get("code"))
		jsonResponse(w, preferenceResponse(r, cfg, result))
	}
}

func preferenceResponse(r *http.Request, cfg *config.ServerConfig, result preferenceApplyResult) map[string]interface{} {
	response := preferenceSnapshot(r, cfg)
	if result.Values != nil {
		if theme, ok := result.Values["theme"]; ok {
			response["theme"] = theme
		}
		if lang, ok := result.Values["lang"]; ok {
			response["lang"] = lang
		}
		prefs := response["prefs"].(map[string]string)
		for name, value := range result.Values {
			if key, ok := preferenceCookieKey(name); ok {
				prefs[key] = value
			}
		}
	}
	response["applied"] = result.Applied
	response["ignored"] = result.Ignored
	if result.ConsentRequired {
		response["consent_required"] = true
	}
	return response
}
