package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/apimgr/wordList/src/audit"
	commonformat "github.com/apimgr/wordList/src/common/format"
	commonhttp "github.com/apimgr/wordList/src/common/httputil"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/email"
	graphtheme "github.com/apimgr/wordList/src/graphql"
	"github.com/apimgr/wordList/src/paths"
	openpgp "github.com/apimgr/wordList/src/pgp"
	swaggertheme "github.com/apimgr/wordList/src/swagger"
	"github.com/apimgr/wordList/src/words"
	"github.com/go-chi/chi/v5"
)

type shellPage struct {
	Request                     *http.Request
	TorExpose                   bool
	ConfiguredBaseURL           string
	TextBrowser                 bool
	TorOrigin                   string
	TorContactEmail             string
	AppName                     string
	Version                     string
	BuildDate                   string
	TorEnabled                  bool
	TorRunning                  bool
	OnionAddress                string
	I2PEnabled                  bool
	I2PRunning                  bool
	I2PAddress                  string
	SiteTitle                   string
	BrandingLogoURL             string
	FaviconURL                  string
	RuntimeCSSURL               string
	ToastPosition               string
	ToastDuration               int
	ToastWarningDuration        int
	SwaggerOperations           []swaggerOperation
	BaseURL                     string
	APIVersion                  string
	Canonical                   string
	SEOTitle                    string
	SEODescription              string
	SEOKeywords                 string
	SEOAuthor                   string
	SEOImage                    string
	SEOOpenGraph                bool
	SEOOpenGraphType            string
	SEOOpenGraphSiteName        string
	SEOTwitter                  bool
	SEOTwitterCard              string
	SEOTwitterSite              string
	SEOTwitterCreator           string
	SEOMetaTags                 []seoMetaTag
	SEOVerification             []seoMetaTag
	StructuredData              template.JS
	TrackingScripts             template.HTML
	TrackingNoscript            template.HTML
	Lang                        string
	Dir                         string
	Theme                       string
	OfflineVariant              string
	NextTheme                   string
	Current                     string
	Title                       string
	Lead                        string
	HealthPage                  bool
	HealthContent               template.HTML
	Breadcrumb                  string
	BreadcrumbPath              string
	CSRFToken                   string
	FormToken                   string
	Notice                      string
	ConsentRequired             bool
	Error                       string
	HomepageActions             []homepageAction
	Cards                       []pageCard
	FormKind                    string
	WordCount                   int
	Separator                   string
	GenerateAction              string
	Capitalize                  bool
	Passphrase                  string
	Entropy                     float64
	Query                       string
	SearchMode                  string
	Limit                       int
	Results                     []string
	ContactType                 string
	ContactSecurityMode         bool
	ContactHost                 string
	NoIndex                     bool
	StatusCode                  int
	Accept                      string
	SyncURL                     string
	SyncCode                    string
	SyncCodeInput               string
	CaptchaID                   string
	CaptchaQuestion             string
	ContactCaptchaProvider      string
	ContactCaptchaSiteKey       string
	SecurityID                  string
	ContactStep                 string
	ContactReviewToken          string
	ContactReviewEmail          string
	ContactReviewSubject        string
	ContactReviewFields         []contactReviewField
	ContactReviewType           string
	ContactValues               map[string]string
	ContactInvalidFields        map[string]bool
	ContactAppVersion           string
	ContactCommitHash           string
	ContactTimestamp            string
	ContactUserAgent            string
	GraphQLQuery                string
	MCPURL                      string
	MCPAliases                  []string
	MCPClaudeCommand            string
	MCPGenericConfig            string
	MCPCurlRequest              string
	MCPProject                  template.HTML
	MCPTools                    []mcpPageTool
	MCPOperatorTools            bool
	OperatorHeaderContent       template.HTML
	OperatorFooterContent       template.HTML
	FooterHubLinks              []pageLink
	Languages                   []i18n.Language
	ActiveLanguage              string
	Cacheable                   bool
	TokenHasOwner               bool
	TokenMasked                 string
	TokenRevealed               string
	TokenLast4                  string
	TokenLinkedCount            int
	TokenResourceCount          int
	LinkedTokens                []linkedTokenPage
	CCPAApplicable              bool
	CCPAOptedOut                bool
	PrivacyOperatorContent      template.HTML
	PrivacyContactURL           string
	PrivacyContactTitle         string
	HasConsentCookie            bool
	ShowConsentBanner           bool
	ConsentMessage              string
	ConsentPolicyURL            string
	ConsentPolicyText           string
	ConsentDeclineText          string
	ConsentAcceptText           string
	ShowConsentPreferences      bool
	ConsentPreferencesText      string
	Redirect                    string
	ConsentPreferences          bool
	ConsentAnalytics            bool
	ConsentPreferencesAvailable bool
	ConsentAnalyticsAvailable   bool
	Announcements               []pageAnnouncement
	CurrentPath                 string
}

type pageAnnouncement struct {
	ID          string
	Type        string
	Title       string
	Message     string
	Dismissible bool
	Role        string
}

type seoMetaTag struct {
	Name     string
	Property string
	Content  string
}

//go:embed templates
var pageTemplates embed.FS

type contactReviewField struct {
	Name  string
	Value string
}

type pageCard struct {
	ID        string
	TitleID   string
	Title     string
	Body      string
	Component string
	Content   template.HTML
	List      []string
	Links     []pageLink
}

type pageLink struct {
	ID          string
	URL         string
	Title       string
	Description string
}

func publicPrivacyContact(cfg *config.ServerConfig, r *http.Request, lang, basePath string) pageLink {
	email := strings.TrimSpace(cfg.Server.Contact.DPO.Email)
	if IsTorRequest(r) {
		email = strings.TrimSpace(cfg.Server.Tor.ContactEmail)
	} else if email == "" {
		email = strings.TrimSpace(cfg.Server.Contact.General.Email)
	}
	if email != "" {
		return pageLink{URL: (&url.URL{Scheme: "mailto", Opaque: email}).String(), Title: email}
	}
	return pageLink{URL: relativePath(basePath, "/server/security"), Title: i18n.Translate(lang, "page.security_title")}
}

type linkedTokenPage struct {
	ID         string
	Name       string
	Masked     string
	Status     string
	StatusCode string
	Created    string
	LastUsed   string
	Expires    string
	Revealed   string
	ExpiresOn  string
}

type mcpPageTool struct {
	Name        string
	Description template.HTML
}

func hubLinks(cfg *config.ServerConfig, lang, hub string) []pageLink {
	links := make([]pageLink, 0)
	pages := registeredHubPages(cfg)
	sort.SliceStable(pages, func(i, j int) bool { return pages[i].order < pages[j].order })
	for _, page := range pages {
		if page.hub == hub {
			links = append(links, pageLink{URL: page.path, Title: i18n.Translate(lang, page.titleKey), Description: i18n.Translate(lang, page.descKey)})
		}
	}
	return links
}

func footerHubLinks(cfg *config.ServerConfig, lang string) []pageLink {
	hubs := make(map[string]struct{})
	for _, page := range registeredHubPages(cfg) {
		hubs[page.hub] = struct{}{}
	}
	names := make([]string, 0, len(hubs))
	for name := range hubs {
		names = append(names, name)
	}
	sort.Strings(names)
	links := make([]pageLink, 0, len(names))
	for _, name := range names {
		links = append(links, pageLink{URL: "/server/" + name, Title: i18n.Translate(lang, "common."+name)})
	}
	return links
}

var shellTemplate *template.Template

func contactFieldMaxLength(name string, values map[string]string) string {
	for _, descriptor := range contactAPIDescriptors([]string{"abuse", "dmca", "privacy", "security"}) {
		if descriptor["name"] != name {
			continue
		}
		if rules, ok := descriptor["max_length_when"].([]map[string]interface{}); ok {
			for _, rule := range rules {
				prefix, _ := rule["prefix"].(string)
				if strings.HasPrefix(strings.TrimSpace(values[name]), prefix) {
					if limit, ok := rule["max_length"].(int); ok {
						return strconv.Itoa(limit)
					}
				}
			}
		}
		if limit, ok := descriptor["max_length"].(int); ok {
			return strconv.Itoa(limit)
		}
		return ""
	}
	return ""
}

func contactFieldRequired(name, contactType string, values map[string]string) bool {
	for _, descriptor := range contactAPIDescriptors([]string{"abuse", "dmca", "privacy", "security"}) {
		if descriptor["name"] != name {
			continue
		}
		if required, _ := descriptor["required"].(bool); required {
			return true
		}
		conditional, ok := descriptor["required_when"].(map[string]interface{})
		if !ok {
			return false
		}
		formValues := make(url.Values, len(values))
		for field, value := range values {
			formValues.Set(field, value)
		}
		return contactConditionMatches(conditional, contactType, formValues)
	}
	return false
}

func parseShell() error {
	functions := template.FuncMap{
		"t":                 i18n.Translate,
		"path":              relativePath,
		"asset":             assetURL,
		"tp":                i18n.TranslatePlural,
		"number":            commonformat.Decimal,
		"contactMaxLength":  contactFieldMaxLength,
		"contactRequired":   contactFieldRequired,
		"contactFieldAttrs": contactFieldAttrs,
		"trackingScript": func(page shellPage) template.HTML {
			if page.TextBrowser {
				return ""
			}
			return page.TrackingScripts
		},
		"trackingNoscript": func(page shellPage) template.HTML {
			if page.TextBrowser {
				return ""
			}
			return page.TrackingNoscript
		},
		"tf": func(lang, key, name, value string) string {
			return i18n.TranslateFormat(lang, key, map[string]string{name: value})
		},
		"tf2": func(lang, key, first, firstValue, second, secondValue string) string {
			return i18n.TranslateFormat(lang, key, map[string]string{first: firstValue, second: secondValue})
		},
	}
	parsed, err := template.New("shell.html").Funcs(functions).ParseFS(pageTemplates,
		"templates/layout/public.tmpl",
		"templates/layout/text.tmpl",
		"templates/partial/head.tmpl",
		"templates/partial/scripts.tmpl",
		"templates/partial/public/header.tmpl",
		"templates/partial/public/nav.tmpl",
		"templates/partial/public/nav-drawer.tmpl",
		"templates/partial/public/footer.tmpl",
		"templates/page/content.tmpl",
		"templates/page/privacy.tmpl",
		"templates/page/mcp.tmpl",
		"templates/page/generate.tmpl",
		"templates/page/search.tmpl",
		"templates/page/contact.tmpl",
		"templates/page/preferences.tmpl",
		"templates/page/tokens.tmpl",
		"templates/page/sync.tmpl",
		"templates/page/swagger.tmpl",
		"templates/page/graphql.tmpl",
		"templates/page/error.tmpl",
	)
	if err != nil {
		return fmt.Errorf("parse page shell: %w", err)
	}
	shellTemplate = parsed
	return nil
}

func registerSSRRoutes(r interface {
	Get(string, http.HandlerFunc)
	Post(string, http.HandlerFunc)
}, cfg *config.ServerConfig, version string, store *database.Store, mail *email.Manager) {
	r = submissionGuardRouter{routes: r}
	r.Get("/", homePage(cfg))
	r.Post("/", homePage(cfg))
	r.Get("/generate", generatePage(cfg))
	r.Post("/generate", generatePage(cfg))
	r.Get("/search", searchPage(cfg))
	r.Get("/server", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/about"), http.StatusMovedPermanently)
	})
	r.Get("/server/about", serverPage(cfg, "/server/about", "page.about_title", "page.about_lead", version))
	r.Get("/server/help", serverPage(cfg, "/server/help", "page.help_title", "page.help_lead"))
	r.Get("/server/privacy", serverPage(cfg, "/server/privacy", "page.privacy_title", "page.privacy_lead"))
	r.Post("/server/ccpa", ccpaPost(cfg))
	r.Post("/server/consent", consentPost(cfg))
	r.Post("/server/announcements/dismiss", announcementDismiss(cfg))
	r.Get("/server/terms", serverPage(cfg, "/server/terms", "page.terms_title", "page.terms_lead"))
	r.Get("/server/contact", contactPage(cfg, store, version, mail))
	r.Post("/server/contact", contactPage(cfg, store, version, mail))
	r.Get("/server/dpo", dpoPage(cfg))
	r.Get("/server/security", serverSecurityPage(cfg, store))
	r.Get("/server/security/policy", serverPage(cfg, "/server/security/policy", "page.security_policy_title", "page.security_policy_lead"))
	r.Get("/server/security/thanks", securityThanksPage(cfg, store))
	r.Get("/server/security/report/{tracking_id}", securityReportStatusPage(cfg, store))
	r.Get("/server/preferences", preferencesPage(cfg))
	r.Post("/server/preferences", preferencesSave(cfg))
	r.Get("/server/preferences/tokens", ownerTokensPage(cfg, store))
	r.Post("/server/preferences/token/create", ownerTokenCreate(cfg, store))
	r.Post("/server/preferences/token/restore", ownerTokenRestore(cfg, store))
	r.Post("/server/preferences/token/reveal", ownerTokenReveal(cfg, store))
	r.Post("/server/preferences/token/rotate", ownerTokenRotate(cfg, store))
	r.Post("/server/preferences/token/revoke", ownerTokenRevoke(cfg, store))
	r.Post("/server/preferences/token/forget", ownerTokenForget(cfg, store))
	r.Post("/server/preferences/tokens", ownerTokenLinkedCreate(cfg, store))
	r.Post("/server/preferences/tokens/{id}/reveal", ownerTokenLinkedReveal(cfg, store))
	r.Post("/server/preferences/tokens/{id}/rotate", ownerTokenLinkedRotate(cfg, store))
	r.Post("/server/preferences/tokens/{id}/update", ownerTokenLinkedUpdate(cfg, store))
	r.Post("/server/preferences/tokens/{id}/revoke", ownerTokenLinkedRevoke(cfg, store))
	for _, item := range registeredHubPages(cfg) {
		if item.path == "/server/preferences/tokens" {
			continue
		} else if item.path == "/server/preferences/sync" {
			r.Get(item.path, syncPage(cfg))
		} else {
			r.Get(item.path, serverPage(cfg, item.path, item.titleKey, item.descKey))
		}
	}
	r.Post("/server/preferences/sync", syncPost(cfg))
	r.Get("/server/preferences/sync/import", syncImport(cfg))
	healthz := healthPage(cfg, version, store)
	r.Get("/server/healthz", healthz)
	if cfg.Server.Healthz.Root.Enabled {
		r.Get("/healthz", healthz)
	}
	r.Get("/server/docs/swagger", apiDocsPage(cfg))
	r.Get("/server/docs/graphql", serverPage(cfg, "/server/docs/graphql", "common.graphql_docs", "page.graphql_lead"))
	r.Get("/static/css/swagger-theme.css", staticAssetHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeThemeCSS(w, swaggertheme.CSS()) })))
	r.Get("/static/css/graphql-theme.css", staticAssetHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeThemeCSS(w, graphtheme.CSS()) })))
	r.Get("/static/graphql-themes.json", staticAssetHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		writeJSON(w, graphtheme.MonacoThemes())
	})))
}

func securityThanksPage(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := makeShellPage(w, cfg, r, r.URL.Path, "page.security_thanks_title", "page.security_thanks_lead")
		if store != nil {
			entries, err := store.ListSecurityThanks(r.Context())
			if err != nil {
				pageError(w, cfg, r, http.StatusServiceUnavailable, "error.service_unavailable")
				return
			}
			if len(entries) > 0 {
				lines := make([]string, 0, len(entries))
				for _, entry := range entries {
					year := entry.DisclosedOn
					if parsed, parseErr := time.Parse("2006-01-02", entry.DisclosedOn); parseErr == nil {
						year = strconv.Itoa(parsed.Year())
					}
					lines = append(lines, fmt.Sprintf("%s — %s — %s", entry.Credit, entry.Severity, year))
				}
				page.Cards = []pageCard{{ID: "security-thanks", Title: i18n.Translate(page.Lang, "page.security_thanks_title"), List: lines}}
			}
		}
		page.render(w)
	}
}

func securityReportStatusPage(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "error.service_unavailable")
			return
		}
		trackingID := chi.URLParam(r, "tracking_id")
		status, err := store.ConsumeSecurityReportStatus(r.Context(), trackingID, r.URL.Query().Get("token"), time.Now())
		if err != nil {
			pageError(w, cfg, r, http.StatusNotFound, "error.not_found")
			return
		}
		page := makeShellPage(w, cfg, r, r.URL.Path, "page.security_report", "page.security_report_body")
		page.NoIndex = true
		items := []string{i18n.Translate(page.Lang, "page.security_report_status_label") + ": " + securityReportStatusLabel(page.Lang, status.Status)}
		if status.ResearcherComment != "" {
			items = append(items, i18n.Translate(page.Lang, "page.security_report_maintainer_update")+": "+status.ResearcherComment)
		}
		if status.DisclosureDate != "" {
			items = append(items, i18n.Translate(page.Lang, "page.security_report_disclosure_date")+": "+status.DisclosureDate)
		}
		page.Cards = []pageCard{{ID: "security-report-status", Title: i18n.Translate(page.Lang, "page.security_report"), List: items}}
		page.render(w)
	}
}

func securityReportStatusLabel(lang, status string) string {
	keys := map[string]string{
		"received": "page.security_status_received", "triaged": "page.security_status_triaged", "confirmed": "page.security_status_confirmed",
		"patching": "page.security_status_patching", "disclosed": "page.security_status_disclosed", "wont_fix": "page.security_status_wont_fix",
	}
	if key, ok := keys[status]; ok {
		return i18n.Translate(lang, key)
	}
	return i18n.Translate(lang, "page.security_status_unknown")
}

func makeShellPage(w http.ResponseWriter, cfg *config.ServerConfig, r *http.Request, path, titleKey, leadKey string) shellPage {
	varyURLResolution(w)
	consentGranted := preferenceConsentAllows(r, cfg)
	lang := i18n.AcceptLanguageWithDefault(r.Header.Get("Accept-Language"), cfg.Server.I18N.DefaultLanguage)
	if consentGranted {
		lang = i18n.LanguageFromRequestWithDefault(r, cfg.Server.I18N.DefaultLanguage)
	}
	if requestedLanguage := strings.TrimSpace(r.URL.Query().Get("lang")); requestedLanguage != "" {
		if selected := normalizePreferenceLanguage(requestedLanguage); selected != "" {
			lang = selected
			if consentGranted {
				setPreferenceCookie(w, r, cfg, "lang", selected)
			}
		}
	}
	requestedTheme := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("theme")))
	if requestedTheme == "light" || requestedTheme == "dark" || requestedTheme == "auto" {
		if consentGranted {
			setPreferenceCookie(w, r, cfg, "theme", requestedTheme)
		} else {
			requestedTheme = ""
		}
	}
	theme := requestedTheme
	if cookie, err := r.Cookie("theme"); consentGranted && err == nil && theme == "" {
		theme = cookie.Value
	}
	if theme != "light" && theme != "dark" && theme != "auto" {
		if cfg.WebUI.Theme == "light" {
			theme = "light"
		} else {
			theme = "dark"
		}
	}
	csrf := csrfCookie(w, r, cfg)
	consent := cfg.Server.Privacy.Consent
	consentMessage := consent.Message
	if cfg.Server.Privacy.Data.Sold {
		consentMessage = consent.MessageIfSold
	}
	if consentMessage == "" {
		consentMessage = i18n.Translate(lang, "privacy.consent.message")
	}
	consentState, hasConsent := readConsentCookie(r)
	dismissed := dismissedAnnouncementIDs(r)
	announcements := activeAnnouncements(cfg.Web.Announcements, time.Now().UTC(), dismissed)
	torSnapshot := activeTorSnapshot()
	i2pSnapshot := activeI2PSnapshot()
	page := shellPage{
		Request:                     r,
		TorExpose:                   cfg.Server.Tor.Expose,
		TorOrigin:                   map[bool]string{true: publicBaseURL(r)}[IsTorRequest(r)],
		TorContactEmail:             map[bool]string{true: strings.TrimSpace(cfg.Server.Tor.ContactEmail)}[IsTorRequest(r)],
		AppName:                     wordListAppName,
		Version:                     serverVersion,
		BuildDate:                   buildDate,
		TorEnabled:                  torSnapshot.Enabled,
		TorRunning:                  torSnapshot.Running,
		OnionAddress:                torSnapshot.Hostname,
		I2PEnabled:                  cfg.Server.I2P.Enabled,
		I2PRunning:                  i2pSnapshot.Running,
		I2PAddress:                  i2pSnapshot.Address,
		SiteTitle:                   cfgSiteTitle(cfg),
		BrandingLogoURL:             relativePath(baseURLPrefix(cfg, r), "/branding/logo?size=200"),
		FaviconURL:                  relativePath(baseURLPrefix(cfg, r), "/favicon.ico"),
		ToastPosition:               cfg.Server.Notifications.WebUI.Position,
		ToastDuration:               cfg.Server.Notifications.WebUI.Duration,
		ToastWarningDuration:        cfg.Server.Notifications.WebUI.WarningDuration,
		Accept:                      r.Header.Get("Accept"),
		BaseURL:                     baseURLPrefix(cfg, r),
		APIVersion:                  configuredAPIVersion(cfg),
		Canonical:                   BuildURL(r, path),
		ConfiguredBaseURL:           cfg.Server.BaseURL,
		Lang:                        lang,
		Dir:                         i18n.Direction(lang),
		Theme:                       theme,
		NextTheme:                   nextTheme(theme),
		Current:                     path,
		CurrentPath:                 path,
		Title:                       i18n.Translate(lang, titleKey),
		Lead:                        i18n.Translate(lang, leadKey),
		ConsentRequired:             r.URL.Query().Get("consent_required") == "1",
		CSRFToken:                   csrf,
		WordCount:                   6,
		Separator:                   "-",
		GenerateAction:              "/generate",
		Capitalize:                  true,
		SearchMode:                  "prefix",
		Limit:                       100,
		Languages:                   i18n.Supported(),
		ActiveLanguage:              i18n.NativeName(lang),
		OperatorHeaderContent:       operatorHTML(cfg, r, "header"),
		OperatorFooterContent:       operatorHTML(cfg, r, "footer"),
		FooterHubLinks:              footerHubLinks(cfg, lang),
		HasConsentCookie:            hasConsent,
		CCPAApplicable:              cfg.Server.Privacy.Data.Sold,
		ShowConsentBanner:           consent.ShowUntilAcknowledged && !hasConsent && path != "/server/preferences",
		ConsentMessage:              consentMessage,
		ConsentPolicyURL:            consent.Policy.URL,
		ConsentPolicyText:           consent.Policy.Text,
		ConsentDeclineText:          consent.Buttons.Decline,
		ConsentAcceptText:           consent.Buttons.Accept,
		ShowConsentPreferences:      consent.ShowPreferences,
		ConsentPreferencesText:      consent.PreferencesText,
		Redirect:                    r.URL.RequestURI(),
		ConsentPreferences:          consentState.Preferences,
		ConsentAnalytics:            consentState.Analytics,
		ConsentPreferencesAvailable: cfg.Server.Privacy.Cookies.Preferences.Enabled,
		ConsentAnalyticsAvailable:   cfg.Server.Privacy.Cookies.Analytics.Enabled,
		CCPAOptedOut:                cookieEquals(r, "ccpa_opt_out", "true"),
		Announcements:               announcements,
	}
	page.ConsentPolicyText = strings.TrimSpace(page.ConsentPolicyText)
	if page.ConsentPolicyText == "" {
		page.ConsentPolicyText = i18n.Translate(lang, "privacy.consent.policy_label")
	}
	if page.ConsentAcceptText == "" {
		page.ConsentAcceptText = i18n.Translate(lang, "privacy.consent.accept")
	}
	if page.ConsentDeclineText == "" {
		page.ConsentDeclineText = i18n.Translate(lang, "privacy.consent.decline")
	}
	if page.ConsentPreferencesText == "" {
		page.ConsentPreferencesText = i18n.Translate(lang, "privacy.consent.preferences")
	}
	if !isTextBrowser(r) {
		page.TrackingScripts, page.TrackingNoscript = trackingPageMarkup(cfg, r, page.BaseURL)
	}
	if _, stamp, ok := runtimeCSS(cfg); ok {
		page.RuntimeCSSURL = assetURL(baseURLPrefix(cfg, r), "/static/css/runtime.css?v="+buildAssetStamp()+"&h="+stamp)
	}
	applySEOPage(cfg, r, &page, path)
	return page
}

func activeAnnouncements(cfg config.AnnouncementsConfig, now time.Time, dismissed map[string]struct{}) []pageAnnouncement {
	if !cfg.Enabled {
		return nil
	}
	active := make([]pageAnnouncement, 0, len(cfg.Messages))
	for _, item := range cfg.Messages {
		if _, exists := dismissed[item.ID]; exists {
			continue
		}
		start, startErr := time.Parse(time.RFC3339, item.Start)
		end, endErr := time.Parse(time.RFC3339, item.End)
		if startErr != nil || endErr != nil || now.Before(start) || !now.Before(end) {
			continue
		}
		role := "status"
		if item.Type == "warning" || item.Type == "error" {
			role = "alert"
		}
		active = append(active, pageAnnouncement{
			ID: item.ID, Type: item.Type, Title: item.Title, Message: item.Message,
			Dismissible: item.Dismissible, Role: role,
		})
	}
	return active
}

func dismissedAnnouncementIDs(r *http.Request) map[string]struct{} {
	ids := make(map[string]struct{})
	cookie, err := r.Cookie("dismissed_announcements")
	if err != nil {
		return ids
	}
	for _, id := range strings.Split(cookie.Value, ",") {
		if announcementCookieIDPattern.MatchString(id) {
			ids[id] = struct{}{}
		}
	}
	return ids
}

var announcementCookieIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func announcementDismiss(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		id := r.FormValue("id")
		active := activeAnnouncements(cfg.Web.Announcements, time.Now().UTC(), map[string]struct{}{})
		allowed := false
		for _, item := range active {
			if item.ID == id && item.Dismissible {
				allowed = true
				break
			}
		}
		if !allowed {
			pageError(w, cfg, r, http.StatusBadRequest, "error.invalid_request")
			return
		}
		ids := dismissedAnnouncementIDs(r)
		ids[id] = struct{}{}
		values := make([]string, 0, len(ids))
		for existing := range ids {
			values = append(values, existing)
		}
		sort.Strings(values)
		value := strings.Join(values, ",")
		if len(value) > 3800 {
			value = id
		}
		http.SetCookie(w, &http.Cookie{
			Name: "dismissed_announcements", Value: value, Path: "/", MaxAge: 365 * 24 * 60 * 60,
			SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(cfg, r), HttpOnly: true,
		})
		targetRequest := r.Clone(r.Context())
		targetRequest.Form = url.Values{"redirect": {r.FormValue("return_to")}}
		redirect := safeRedirect(cfg, targetRequest, "/")
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), redirect), http.StatusSeeOther)
	}
}

func cookieEquals(r *http.Request, name, expected string) bool {
	cookie, err := r.Cookie(name)
	return err == nil && cookie.Value == expected
}

type consentState struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

func readConsentCookie(r *http.Request) (consentState, bool) {
	cookie, err := r.Cookie("cookie_consent")
	if err != nil {
		return consentState{}, false
	}
	value, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return consentState{}, false
	}
	var state consentState
	if json.Unmarshal([]byte(value), &state) != nil || !state.Essential || state.Timestamp <= 0 || state.Timestamp > time.Now().Add(5*time.Minute).Unix() {
		return consentState{}, false
	}
	return state, true
}

func cfgSiteTitle(cfg *config.ServerConfig) string {
	if strings.TrimSpace(cfg.Server.Branding.Title) != "" {
		return strings.TrimSpace(cfg.Server.Branding.Title)
	}
	return "wordList"
}

const wordListAppName = "WordList API"

func cfgSiteTagline(cfg *config.ServerConfig, lang string) string {
	if value := strings.TrimSpace(cfg.Server.Branding.Tagline); value != "" {
		return value
	}
	return i18n.Translate(lang, "page.about_lead")
}

func cfgSiteDescription(cfg *config.ServerConfig, lang string) string {
	if value := strings.TrimSpace(cfg.Server.Branding.Description); value != "" {
		return value
	}
	return i18n.Translate(lang, "page.about_body")
}

func applySEOPage(cfg *config.ServerConfig, r *http.Request, page *shellPage, pagePath string) {
	if cfg == nil || page == nil {
		return
	}
	seo := cfg.Server.SEO
	page.NoIndex = page.NoIndex || seo.NoIndex || !seoPublicPath(pagePath)
	separator := seo.TitleSeparator
	if separator == "" || len([]rune(separator)) > 8 {
		separator = " - "
	}
	page.SEOTitle = page.SiteTitle
	tagline := strings.TrimSpace(cfg.Server.Branding.Tagline)
	if tagline != "" {
		page.SEOTitle += separator + tagline
	}
	page.SEODescription = strings.TrimSpace(cfg.Server.Branding.Description)
	if page.SEODescription == "" {
		page.SEODescription = tagline
	}
	if page.SEODescription == "" {
		page.SEODescription = strings.TrimSpace(page.Lead)
	}
	page.SEOKeywords = strings.Join(seo.Keywords, ", ")
	page.SEOAuthor = strings.TrimSpace(seo.Author)
	page.SEOImage = ""
	if strings.TrimSpace(seo.OGImage) != "" {
		page.SEOImage = BuildURL(r, "/branding/og-image?size=1200x630")
	}
	page.SEOOpenGraph = seo.OpenGraph.Enabled
	page.SEOOpenGraphType = seo.OpenGraph.Type
	if page.SEOOpenGraphType == "" {
		page.SEOOpenGraphType = "website"
	}
	page.SEOOpenGraphSiteName = strings.TrimSpace(seo.OpenGraph.SiteName)
	if page.SEOOpenGraphSiteName == "" {
		page.SEOOpenGraphSiteName = page.SiteTitle
	}
	page.SEOTwitter = seo.Twitter.Enabled
	page.SEOTwitterCard = seo.Twitter.Card
	if page.SEOTwitterCard == "" {
		page.SEOTwitterCard = "summary_large_image"
	}
	page.SEOTwitterSite = strings.TrimSpace(seo.TwitterHandle)
	page.SEOTwitterCreator = strings.TrimSpace(seo.Twitter.Creator)
	page.Canonical = seoCanonicalURL(cfg, r, pagePath, seo.Canonical)

	metaNames := make([]string, 0, len(seo.MetaTags))
	for name := range seo.MetaTags {
		metaNames = append(metaNames, name)
	}
	sort.Strings(metaNames)
	for _, name := range metaNames {
		page.SEOMetaTags = append(page.SEOMetaTags, seoMetaTag{Name: name, Content: seo.MetaTags[name]})
	}
	verification := seo.Verification
	for _, item := range []seoMetaTag{
		{Name: "google-site-verification", Content: verification.Google},
		{Name: "msvalidate.01", Content: verification.Bing},
		{Name: "yandex-verification", Content: verification.Yandex},
		{Name: "baidu-site-verification", Content: verification.Baidu},
		{Name: "p:domain_verify", Content: verification.Pinterest},
		{Property: "fb:domain_verification", Content: verification.Facebook},
	} {
		if item.Content != "" {
			page.SEOVerification = append(page.SEOVerification, item)
		}
	}
	for _, item := range verification.Custom {
		page.SEOVerification = append(page.SEOVerification, seoMetaTag{Name: item.Name, Property: item.Property, Content: item.Content})
	}
	structured, err := json.Marshal(struct {
		Context     string `json:"@context"`
		Type        string `json:"@type"`
		Name        string `json:"name"`
		Description string `json:"description"`
		URL         string `json:"url"`
	}{"https://schema.org", "WebSite", page.SiteTitle, page.SEODescription, page.Canonical})
	if err == nil {
		page.StructuredData = template.JS(structured)
	}
}

func seoPublicPath(pagePath string) bool {
	pagePath = path.Clean("/" + strings.TrimLeft(pagePath, "/"))
	switch pagePath {
	case "/", "/generate", "/search", "/server/about", "/server/dpo", "/server/privacy", "/server/terms", "/server/help", "/server/security", "/server/security/policy", "/server/docs/swagger", "/server/docs/graphql":
		return true
	default:
		return strings.HasPrefix(pagePath, "/server/help/")
	}
}

func seoCanonicalURL(cfg *config.ServerConfig, r *http.Request, pagePath, override string) string {
	if strings.TrimSpace(override) == "" {
		return BuildURL(r, pagePath)
	}
	base, err := url.Parse(strings.TrimRight(override, "/"))
	if err != nil {
		return BuildURL(r, pagePath)
	}
	prefix := baseURLPrefix(cfg, r)
	base.Path = strings.TrimRight(base.Path, "/") + "/" + strings.TrimLeft(strings.TrimRight(prefix, "/")+"/"+strings.TrimLeft(pagePath, "/"), "/")
	return base.String()
}

func nextTheme(theme string) string {
	switch theme {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

func (p shellPage) render(w http.ResponseWriter) {
	var rendered bytes.Buffer
	templateName := "shell.html"
	if (p.Request != nil && p.Request.Method != http.MethodGet && p.Request.Method != http.MethodHead) || p.StatusCode >= http.StatusBadRequest {
		p.NoIndex = true
	}
	p.TextBrowser = isTextBrowser(p.Request)
	w.Header().Add("Vary", "User-Agent")
	if p.TextBrowser {
		templateName = "text.html"
	}
	status := p.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	offlineEligible := p.Request != nil && !p.TextBrowser && (p.Request.Method == http.MethodGet || p.Request.Method == http.MethodHead) && status >= http.StatusOK && status < http.StatusMultipleChoices && offlinePageIsPublic(p.Request) && p.FormKind == "" && !p.NoIndex
	if offlineEligible {
		p.OfflineVariant = offlineVariant(p)
	}
	if err := shellTemplate.ExecuteTemplate(&rendered, templateName, p); err != nil {
		log.Printf("render server page: %v", err)
		renderFallbackError(w, p.Accept, http.StatusInternalServerError)
		return
	}
	if p.Request != nil && IsTorRequest(p.Request) {
		rendered = stripExternalHTMLLinks(rendered.Bytes(), p.TorOrigin, p.TorContactEmail)
	} else if manager := torManager(); manager != nil && !p.TextBrowser {
		if advertisement := onionLocationValue(p.Request, p.StatusCode, p.TorExpose, manager.OnionAddress(), p.ConfiguredBaseURL); advertisement != "" {
			w.Header().Set("Onion-Location", advertisement)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	setHTMLDocumentHeaders(w, p.Request, status)
	if offlineEligible {
		w.Header().Set("X-Offline-Cache", "public")
		w.Header().Set("X-Offline-Variant", p.OfflineVariant)
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Accept-Language")
		w.Header().Set("Cache-Control", "no-store")
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	if p.NoIndex {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	}
	w.WriteHeader(status)
	_, _ = w.Write(rendered.Bytes())
}

func offlineVariant(page shellPage) string {
	consent, hasConsent := readConsentCookie(page.Request)
	consentState := fmt.Sprintf("%t:%t:%t:%t:%t", hasConsent, consent.Essential, consent.Preferences, consent.Analytics, cookieEquals(page.Request, "ccpa_opt_out", "true"))
	sum := sha256.Sum256([]byte(consentState))
	return page.Theme + "." + strings.ToLower(page.Lang) + "." + hex.EncodeToString(sum[:8])
}

func onionLocationEligible(request *http.Request, status int) bool {
	if request == nil || request.Method != http.MethodGet || IsTorRequest(request) || !isTopLevelNavigation(request) {
		return false
	}
	return status == 0 || status >= http.StatusOK && status < http.StatusMultipleChoices
}

func onionLocationValue(request *http.Request, status int, expose bool, onion, baseURL string) string {
	if !expose || onion == "" || !onionLocationEligible(request, status) {
		return ""
	}
	return buildOnionLocation(request, onion, baseURL)
}

func buildOnionLocation(request *http.Request, onion, baseURL string) string {
	if request == nil || request.URL == nil || onion == "" {
		return ""
	}
	ctx := context.WithValue(request.Context(), urlOriginOverrideKey{}, urlOriginOverride{proto: "http", host: onion, baseURL: baseURL})
	onionRequest := request.Clone(ctx)
	onionRequest.Host = onion
	return BuildURL(onionRequest, request.URL.RequestURI())
}

func isTopLevelNavigation(request *http.Request) bool {
	destination := request.Header.Get("Sec-Fetch-Dest")
	mode := request.Header.Get("Sec-Fetch-Mode")
	return (destination == "" && mode == "") || destination == "document" && mode == "navigate"
}

func setHTMLDocumentHeaders(writer http.ResponseWriter, request *http.Request, status int) {
	writer.Header().Set("Cache-Control", "no-store")
	stamp := buildAssetStamp()
	writer.Header().Set("ETag", `"`+stamp+`"`)
	if request == nil || request.Method != http.MethodGet || status < http.StatusOK || status >= http.StatusMultipleChoices || !isTopLevelNavigation(request) {
		return
	}
	if cookie, err := request.Cookie("wordList_build"); err == nil && cookie.Value != stamp {
		writer.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	}
	buildCookie := &http.Cookie{Name: "wordList_build", Value: stamp, Path: "/", MaxAge: 31536000, SameSite: http.SameSiteLaxMode}
	if !IsI2PRequest(request) {
		buildCookie.Secure = true
	}
	http.SetCookie(writer, buildCookie)
}

func renderFallbackError(w http.ResponseWriter, accept string, status int) {
	if commonhttp.AcceptsExplicit(accept, "application/json") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "{\"ok\":false,\"error\":\"SERVER_ERROR\",\"message\":%q}\n", http.StatusText(status))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	setHTMLDocumentHeaders(w, nil, status)
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!doctype html><html><body><h1>%d %s</h1></body></html>\n", status, http.StatusText(status))
}

func offlinePageIsPublic(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return false
	}
	for _, cookie := range r.Cookies() {
		switch cookie.Name {
		case "csrf_token", "theme", "lang", "cookie_consent":
		case "wordList_build":
			if cookie.Value != buildAssetStamp() {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func csrfCookie(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig) string {
	if r.Method == http.MethodHead {
		if cookie, err := r.Cookie("csrf_token"); err == nil {
			return cookie.Value
		}
		return strings.Repeat("0", 86)
	}
	if cfg != nil && cfg.Server.CSRF.Enabled != nil && !*cfg.Server.CSRF.Enabled {
		return ""
	}
	store, _ := r.Context().Value(csrfStoreContextKey{}).(*database.Store)
	if store == nil {
		return ""
	}
	current, previous, err := store.HMACSecretsForValidation(r.Context(), "csrf_token_secret", time.Now().UTC())
	if err != nil {
		return ""
	}
	secrets := [][]byte{current}
	if len(previous) == 32 {
		secrets = append(secrets, previous)
	}
	owner := ownerTokenCookieValue(r)
	if cookie, err := r.Cookie("csrf_token"); err == nil && validCSRFCookie(cookie.Value, secrets, owner) {
		return cookie.Value
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return ""
	}
	tokenBytes := append(nonce, csrfTokenMAC(current, owner, nonce)...)
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	secure := requestIsHTTPS(cfg, r)
	if cfg != nil {
		switch cfg.Server.CSRF.Secure {
		case "true":
			secure = true
		case "false":
			secure = false
		}
	}
	http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: token, Path: "/", MaxAge: 86400, SameSite: http.SameSiteStrictMode, Secure: secure, HttpOnly: false})
	return token
}

type csrfStoreContextKey struct{}
type csrfConfigContextKey struct{}

func ownerTokenCookieValue(r *http.Request) string {
	if cookie, err := r.Cookie(ownerTokenCookieName); err == nil {
		return cookie.Value
	}
	return ""
}

func csrfTokenMAC(secret []byte, owner string, nonce []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("csrf-v1\x00"))
	writeLengthPrefixed := func(value []byte) {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		_, _ = mac.Write(length[:])
		_, _ = mac.Write(value)
	}
	writeLengthPrefixed([]byte(owner))
	writeLengthPrefixed(nonce)
	return mac.Sum(nil)
}

func validCSRFCookie(token string, secrets [][]byte, owner string) bool {
	if len(token) != 86 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 64 || base64.RawURLEncoding.EncodeToString(decoded) != token {
		return false
	}
	nonce, suppliedMAC := decoded[:32], decoded[32:]
	valid := 0
	for _, secret := range secrets {
		if len(secret) == 32 {
			valid |= subtle.ConstantTimeCompare(suppliedMAC, csrfTokenMAC(secret, owner, nonce))
		}
	}
	return valid == 1
}

func csrfValid(r *http.Request) bool {
	if r == nil || strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" ||
		r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions ||
		strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Authorization"))), "bearer ") {
		return true
	}
	if cfg, _ := r.Context().Value(csrfConfigContextKey{}).(*config.ServerConfig); cfg != nil {
		if cfg.Server.CSRF.Enabled != nil && !*cfg.Server.CSRF.Enabled {
			return true
		}
		for _, pattern := range cfg.Server.CSRF.ExemptPaths {
			if matched, _ := path.Match(pattern, r.URL.Path); matched {
				return true
			}
		}
	}
	fail := func(reason string) bool {
		recordSecurityAudit(r, "security.csrf_failure", map[string]any{
			"endpoint":       r.URL.Path,
			"failure_reason": reason,
		}, "CSRF token validation failed")
		return false
	}
	cookie, err := r.Cookie("csrf_token")
	if err != nil {
		return fail("missing cookie")
	}
	if err := r.ParseForm(); err != nil {
		return fail("malformed form")
	}
	posted := r.Header.Get("X-CSRF-Token")
	if posted == "" {
		posted = r.FormValue("csrf_token")
	}
	if len(cookie.Value) != len(posted) || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(posted)) != 1 {
		return fail("token mismatch")
	}
	store, _ := r.Context().Value(csrfStoreContextKey{}).(*database.Store)
	if store == nil {
		return fail("secret unavailable")
	}
	current, previous, err := store.HMACSecretsForValidation(r.Context(), "csrf_token_secret", time.Now().UTC())
	if err != nil {
		return fail("secret unavailable")
	}
	secrets := [][]byte{current}
	if len(previous) == 32 {
		secrets = append(secrets, previous)
	}
	if !validCSRFCookie(cookie.Value, secrets, ownerTokenCookieValue(r)) {
		return fail("invalid signature")
	}
	return true
}

func pageError(w http.ResponseWriter, cfg *config.ServerConfig, r *http.Request, status int, key string) {
	if key == "error.csrf" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "{\"ok\":false,\"error\":\"CSRF_FAILED\",\"message\":%q}\n", i18n.Translate(i18n.LanguageFromRequest(r), "errors.csrf_validation_failed"))
		return
	}
	page := makeShellPage(w, cfg, r, r.URL.Path, "error.not_found", "page.error_lead")
	page.FormKind = "error"
	page.Error = i18n.Translate(page.Lang, key)
	page.StatusCode = status
	page.render(w)
}

func homePage(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
		}
		page := makeShellPage(w, cfg, r, "/", "home.title", "home.lead")
		content := homepageContent(page.Lang)
		if err := validateHomepageContent(content); err != nil {
			pageError(w, cfg, r, http.StatusInternalServerError, "error.internal")
			return
		}
		page.Title = content.Title
		page.Lead = content.Description
		page.HomepageActions = content.Actions
		page.GenerateAction = "/"
		page.Cards = make([]pageCard, 0, len(content.Sections))
		for _, section := range content.Sections {
			card := pageCard{ID: "homepage-section-" + section.ID, TitleID: "homepage-section-title-" + section.ID, Title: section.Title, Body: section.Description, Component: section.Component, Links: make([]pageLink, 0, len(section.Items))}
			for _, item := range section.Items {
				card.Links = append(card.Links, pageLink{ID: "homepage-item-" + section.ID + "-" + item.ID, Title: item.Label, URL: item.URL, Description: item.Description})
			}
			page.Cards = append(page.Cards, card)
		}
		if r.Method == http.MethodPost {
			status := generatePassphraseFromRequest(w, r, &page)
			if status == http.StatusForbidden {
				pageError(w, cfg, r, status, "error.csrf")
				return
			}
			if status != http.StatusOK {
				w.WriteHeader(status)
			}
		}
		page.render(w)
	}
}

func generatePage(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		page := makeShellPage(w, cfg, r, "/generate", "generate.title", "generate.lead")
		page.FormKind = "generate"
		if r.Method == http.MethodPost {
			status := generatePassphraseFromRequest(w, r, &page)
			if status == http.StatusForbidden {
				pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
				return
			}
			if status != http.StatusOK {
				w.WriteHeader(status)
			}
		}
		page.render(w)
	}
}

func generatePassphraseFromRequest(w http.ResponseWriter, request *http.Request, page *shellPage) int {
	request.Body = http.MaxBytesReader(w, request.Body, 256*1024)
	if err := request.ParseForm(); err != nil {
		page.Error = i18n.Translate(page.Lang, "error.validation")
		return http.StatusBadRequest
	}
	if !csrfValid(request) {
		return http.StatusForbidden
	}
	count, err := strconv.Atoi(request.FormValue("count"))
	page.WordCount = count
	page.Separator = request.FormValue("separator")
	var capitalizeErr error
	page.Capitalize, capitalizeErr = config.ParseBool(request.FormValue("capitalize"), false)
	if err != nil || capitalizeErr != nil || count < 1 || count > 20 || len(page.Separator) > 8 {
		page.Error = i18n.Translate(page.Lang, "error.validation")
		return http.StatusBadRequest
	}
	pool := requestWordPool(request)
	if len(pool) == 0 {
		page.Error = i18n.Translate(page.Lang, "error.content_unavailable")
		return http.StatusServiceUnavailable
	}
	passphrase, err := words.PassphraseSecureFrom(count, page.Separator, page.Capitalize, pool)
	if err != nil {
		page.Error = i18n.Translate(page.Lang, "error.random")
		return http.StatusInternalServerError
	}
	page.Passphrase = passphrase
	page.Entropy = words.EntropyBitsFor(count, len(pool))
	recordPassphraseGeneratedMetric()
	return http.StatusOK
}

func searchPage(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := makeShellPage(w, cfg, r, "/search", "search.title", "search.lead")
		page.FormKind = "search"
		page.Query = strings.TrimSpace(r.URL.Query().Get("q"))
		if mode := r.URL.Query().Get("mode"); mode == "contains" {
			page.SearchMode = mode
		}
		if limit, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && limit >= 1 && limit <= 1000 {
			page.Limit = limit
		}
		if len(page.Query) > 100 {
			page.Error = i18n.Translate(page.Lang, "error.validation")
			w.WriteHeader(http.StatusBadRequest)
		} else if page.Query != "" {
			recordWordLookupMetric()
			if page.SearchMode == "contains" {
				page.Results = filterRestrictedWords(r, words.SearchContains(page.Query))
			} else {
				page.Results = filterRestrictedWords(r, words.Search(page.Query))
			}
			if len(page.Results) > page.Limit {
				page.Results = page.Results[:page.Limit]
			}
		}
		page.render(w)
	}
}

func serverSecurityPage(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return serverPageWithStore(cfg, "/server/security", "page.security_title", "page.security_lead", store)
}

func serverPage(cfg *config.ServerConfig, path, titleKey, leadKey string, versions ...string) http.HandlerFunc {
	return serverPageWithStore(cfg, path, titleKey, leadKey, nil, versions...)
}

func serverPageWithStore(cfg *config.ServerConfig, path, titleKey, leadKey string, store *database.Store, versions ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if path == "/server/help" && commonhttp.AcceptsExplicit(r.Header.Get("Accept"), "application/json") {
			helpAPIHandler(cfg)(w, r)
			return
		}
		page := makeShellPage(w, cfg, r, path, titleKey, leadKey)
		version := serverVersion
		if len(versions) > 0 && strings.TrimSpace(versions[0]) != "" {
			version = versions[0]
		}
		page.Breadcrumb, page.BreadcrumbPath = breadcrumb(page.Lang, path)
		if path == "/server/privacy" {
			page.FormKind = "privacy"
			page.CCPAApplicable = cfg.Server.Privacy.Data.Sold
			page.PrivacyOperatorContent = operatorHTML(cfg, r, "privacy")
			privacyContact := publicPrivacyContact(cfg, r, page.Lang, page.BaseURL)
			page.PrivacyContactURL, page.PrivacyContactTitle = privacyContact.URL, privacyContact.Title
			if cookie, err := r.Cookie("ccpa_opt_out"); err == nil {
				page.CCPAOptedOut = cookie.Value == "true"
			}
		}
		switch path {
		case "/server/help":
			torState, i2pState := activeTorSnapshot(), activeI2PSnapshot()
			page.Cards = []pageCard{{ID: "help-start", Title: i18n.Translate(page.Lang, "page.help_start"), Body: i18n.Translate(page.Lang, "page.help_start_body")}, {ID: "help-features", Title: i18n.Translate(page.Lang, "page.help_features"), Body: i18n.Translate(page.Lang, "page.help_features_body")}, {ID: "help-api", Title: i18n.Translate(page.Lang, "page.help_api"), Links: []pageLink{{URL: "/server/docs/swagger", Title: i18n.Translate(page.Lang, "common.api_docs")}, {URL: "/server/docs/graphql", Title: i18n.Translate(page.Lang, "common.graphql_docs")}}}, {ID: "more-help", Title: i18n.Translate(page.Lang, "page.more_help"), Content: helpMarkdownToHTML(helpPageContent(cfg, r, page.Lang), page.BaseURL), Links: hubLinks(cfg, page.Lang, "help")}}
			page.Cards = append(page.Cards, helpFAQCards(page.Lang)...)
			page.Cards = append(page.Cards, helpOverlayCards(page.Lang, torState, i2pState)...)
		case "/server/about":
			page.Lead = cfgSiteTagline(cfg, page.Lang)
			page.Cards = []pageCard{{ID: "about-description", Title: i18n.Translate(page.Lang, "page.about_description"), Body: cfgSiteDescription(cfg, page.Lang)}, {ID: "about-features", Title: i18n.Translate(page.Lang, "page.about_features"), List: []string{i18n.Translate(page.Lang, "page.about_feature_list"), i18n.TranslateFormat(page.Lang, "page.about_word_count", map[string]string{"count": fmt.Sprint(words.Count())}), i18n.Translate(page.Lang, "page.about_feature_cli")}}, {ID: "about-attribution", Title: i18n.Translate(page.Lang, "page.about_attribution"), Body: i18n.Translate(page.Lang, "page.about_attribution_body"), Links: []pageLink{{URL: "https://github.com/apimgr/wordList", Title: i18n.Translate(page.Lang, "page.github_source"), Description: i18n.Translate(page.Lang, "page.project_source")}, {URL: "https://apimgr-wordlist.readthedocs.io/en/latest/", Title: i18n.Translate(page.Lang, "common.api_docs")}}}}
			page.Cards = append(page.Cards, pageCard{ID: "about-version", Title: i18n.Translate(page.Lang, "common.version"), Body: version})
			page.Cards = append(page.Cards, pageCard{ID: "geoip-attribution", Title: i18n.Translate(page.Lang, "page.about_attribution"), Links: []pageLink{{URL: "https://db-ip.com/", Title: "IP Geolocation by DB-IP", Description: i18n.Translate(page.Lang, "page.geoip_attribution_description")}}})
			if content := operatorHTML(cfg, r, "about"); content != "" {
				page.Cards = append(page.Cards, pageCard{ID: "about-operator-content", Title: i18n.Translate(page.Lang, "common.about"), Content: content})
			}
		case "/server/privacy":
			privacy := cfg.Server.Privacy
			storageText := "page.privacy_storage_external"
			if privacy.Data.StoredOnServer {
				storageText = "page.privacy_storage_server"
			}
			soldText := "page.privacy_sold_no"
			if privacy.Data.Sold {
				soldText = "page.privacy_sold_yes"
			}
			retention := strings.TrimSpace(privacy.Retention.Period)
			if retention == "" {
				retention = i18n.Translate(page.Lang, "page.privacy_retention_default")
			}
			sharing := make([]string, 0, len(privacy.Data.Sharing))
			for _, entry := range privacy.Data.Sharing {
				sharing = append(sharing, strings.TrimSpace(entry.Condition)+": "+strings.TrimSpace(entry.When)+" — "+strings.TrimSpace(entry.Data))
			}
			cookieDescriptions := []string{
				i18n.Translate(page.Lang, "page.privacy_cookie_essential") + ": " + privacy.Cookies.Essential.Description,
				i18n.Translate(page.Lang, "page.privacy_cookie_preferences") + ": " + privacy.Cookies.Preferences.Description,
			}
			analyticsDescription := privacy.GetAnalyticsDescription()
			if strings.TrimSpace(privacy.Cookies.Analytics.Description) == "" {
				analyticsDescription = strings.TrimSpace(i18n.Translate(page.Lang, "page.privacy_cookie_analytics") + " " + analyticsDescription)
			}
			cookieDescriptions = append(cookieDescriptions, i18n.Translate(page.Lang, "page.privacy_cookie_analytics")+": "+analyticsDescription)
			thirdPartyServices := trackingPrivacyServices(page.Lang, cfg.Server.Tracking, privacy.ThirdParty.Services)
			thirdParty := make([]string, 0, len(thirdPartyServices))
			thirdPartyLinks := make([]pageLink, 0, len(thirdPartyServices))
			for _, service := range thirdPartyServices {
				item := strings.TrimSpace(service.Name)
				if service.Purpose != "" {
					item += " — " + strings.TrimSpace(service.Purpose)
				}
				if service.DataSent != "" {
					item += " — " + strings.TrimSpace(service.DataSent)
				}
				thirdParty = append(thirdParty, item)
				if service.PolicyURL != "" {
					thirdPartyLinks = append(thirdPartyLinks, pageLink{URL: service.PolicyURL, Title: strings.TrimSpace(service.Name)})
				}
			}
			if len(thirdParty) == 0 {
				thirdParty = append(thirdParty, i18n.Translate(page.Lang, "page.privacy_no_third_parties"))
			}
			exportText := i18n.Translate(page.Lang, "page.privacy_no_export")
			if privacy.Retention.ExportAvailable {
				exportText = i18n.Translate(page.Lang, "page.privacy_export")
			}
			deletionText := i18n.Translate(page.Lang, "page.privacy_no_deletion")
			if privacy.Retention.DeletionAvailable {
				deletionText = i18n.Translate(page.Lang, "page.privacy_deletion")
			}
			privacyContact := publicPrivacyContact(cfg, r, page.Lang, page.BaseURL)
			privacyLinks := []pageLink{privacyContact, {URL: "/server/preferences", Title: i18n.Translate(page.Lang, "common.preferences")}}
			page.Cards = []pageCard{
				{ID: "privacy-summary", Title: i18n.Translate(page.Lang, "page.privacy_summary_title"), List: []string{i18n.Translate(page.Lang, storageText), i18n.Translate(page.Lang, soldText)}},
				{ID: "privacy-collection", Title: i18n.Translate(page.Lang, "page.privacy_collection_title"), Body: i18n.Translate(page.Lang, "page.privacy_collection_body")},
				{ID: "privacy-usage", Title: i18n.Translate(page.Lang, "page.privacy_usage_title"), Body: i18n.Translate(page.Lang, map[bool]string{true: "page.privacy_usage_sold", false: "page.privacy_usage"}[privacy.Data.Sold])},
				{ID: "privacy-security", Title: i18n.Translate(page.Lang, "page.privacy_security_title"), Body: i18n.Translate(page.Lang, "page.privacy_security_body")},
				{ID: "privacy-data", Title: i18n.Translate(page.Lang, "page.privacy_storage"), Body: i18n.Translate(page.Lang, storageText)},
				{ID: "privacy-sharing", Title: i18n.Translate(page.Lang, "page.privacy_sharing"), List: sharing},
				{ID: "privacy-retention", Title: i18n.Translate(page.Lang, "page.privacy_retention"), Body: retention},
				{ID: "privacy-third-parties", Title: i18n.Translate(page.Lang, "page.privacy_third_parties"), List: thirdParty, Links: thirdPartyLinks},
				{ID: "privacy-cookies", Title: i18n.Translate(page.Lang, "page.privacy_cookies"), List: cookieDescriptions},
				{ID: "privacy-rights", Title: i18n.Translate(page.Lang, "page.privacy_rights"), List: []string{exportText, deletionText}, Links: privacyLinks},
			}
		case "/server/terms":
			if content := operatorHTML(cfg, r, "terms"); content != "" {
				page.Cards = []pageCard{{ID: "terms-operator-content", Title: i18n.Translate(page.Lang, "page.terms_custom_content"), Content: content}}
			} else {
				page.Cards = []pageCard{
					{ID: "terms-acceptance", Title: i18n.Translate(page.Lang, "page.terms_acceptance_title"), Body: i18n.Translate(page.Lang, "page.terms_acceptance_body")},
					{ID: "terms-acceptable-use", Title: i18n.Translate(page.Lang, "page.terms_acceptable_use_title"), Body: i18n.Translate(page.Lang, "page.terms_acceptable_use_body")},
					{ID: "terms-liability", Title: i18n.Translate(page.Lang, "page.terms_liability_title"), Body: i18n.Translate(page.Lang, "page.terms_liability_body")},
					{ID: "terms-changes", Title: i18n.Translate(page.Lang, "page.terms_changes_title"), Body: i18n.Translate(page.Lang, "page.terms_changes_body")},
					{ID: "terms-governing-law", Title: i18n.Translate(page.Lang, "page.terms_governing_law_title"), Body: i18n.Translate(page.Lang, "page.terms_governing_law_body")},
				}
			}
		case "/server/security":
			securityLinks := []pageLink{{URL: "/.well-known/security.txt", Title: i18n.Translate(page.Lang, "page.contact_title")}}
			if files := activePGPFiles(); files != nil {
				if _, keyErr := files.LoadPublic(); keyErr == nil {
					securityLinks = append(securityLinks, pageLink{URL: "/.well-known/pgp-key.asc", Title: i18n.Translate(page.Lang, "page.security_report")})
				}
			}
			if store != nil {
				if secret, err := store.InstallationSecret(r.Context()); err == nil {
					securityLinks = append(securityLinks, pageLink{URL: BuildURL(r, "/server/contact?security_id="+rotatingSecurityID(secret, time.Now().Unix())), Title: i18n.Translate(page.Lang, "page.security_report")})
				}
			}
			securityLinks = append(securityLinks,
				pageLink{URL: "/server/contact?type=abuse", Title: i18n.Translate(page.Lang, "contact.abuse")},
				pageLink{URL: "/server/contact?type=dmca", Title: i18n.Translate(page.Lang, "contact.dmca")},
				pageLink{URL: "/server/contact?type=privacy", Title: i18n.Translate(page.Lang, "contact.privacy")},
				pageLink{URL: "/server/security/policy", Title: i18n.Translate(page.Lang, "page.security_policy_title")},
				pageLink{URL: "/server/security/thanks", Title: i18n.Translate(page.Lang, "page.security_thanks_title")},
			)
			page.Cards = []pageCard{{ID: "security-policy-link", Title: i18n.Translate(page.Lang, "page.security_policy_title"), Body: i18n.Translate(page.Lang, "page.security_policy_body")}, {ID: "security-report", Title: i18n.Translate(page.Lang, "page.security_report"), Body: i18n.Translate(page.Lang, "page.security_report_body"), Links: securityLinks}, {ID: "security-thanks-link", Title: i18n.Translate(page.Lang, "page.security_thanks_title"), Body: i18n.Translate(page.Lang, "page.security_thanks_empty")}}
		case "/server/docs/graphql":
			page.FormKind = "graphql"
			page.GraphQLQuery = "{ count { count } stats { totalWords } }"
			page.Cards = []pageCard{{ID: "graphql-endpoint", Title: i18n.Translate(page.Lang, "common.graphql_docs"), Links: []pageLink{{URL: "/api/" + configuredAPIVersion(cfg) + "/server/graphql", Title: i18n.Translate(page.Lang, "page.graphql_query"), Description: i18n.Translate(page.Lang, "page.graphql_lead")}}}}
		case "/server/help/mcp":
			page.FormKind = "mcp"
			page.MCPURL = BuildURL(r, "/api/"+configuredAPIVersion(cfg)+"/server/mcp")
			page.MCPAliases = []string{BuildURL(r, "/api/mcp"), BuildURL(r, "/mcp")}
			tools, err := mcpToolsForLanguage(page.Lang, cfg)
			if err != nil {
				http.Error(w, i18n.Translate(page.Lang, "errors.mcp_tools_unavailable"), http.StatusInternalServerError)
				return
			}
			page.MCPOperatorTools = len(filterMCPTools(tools, true)) > len(filterMCPTools(tools, false))
			for _, tool := range filterMCPTools(tools, false) {
				page.MCPTools = append(page.MCPTools, mcpPageTool{Name: tool.Name, Description: markdownToHTML(tool.Description)})
			}
			page.MCPProject = markdownToHTML(mcpProjectHelp(cfg, page.Lang))
			page.MCPClaudeCommand = fmt.Sprintf("claude mcp add --transport http wordList %s --header \"Authorization: Bearer $MCP_TOKEN\"", page.MCPURL)
			genericConfig := map[string]any{"mcpServers": map[string]any{"wordList": map[string]any{"type": "http", "url": page.MCPURL, "headers": map[string]string{"Authorization": "Bearer $MCP_TOKEN"}}}}
			configJSON, err := json.MarshalIndent(genericConfig, "", "  ")
			if err != nil {
				http.Error(w, i18n.Translate(page.Lang, "errors.mcp_config_unavailable"), http.StatusInternalServerError)
				return
			}
			page.MCPGenericConfig = string(configJSON)
			page.MCPCurlRequest = fmt.Sprintf("curl -q -LSsf '%s' \\\n  -H \"Authorization: Bearer $MCP_TOKEN\" \\\n  -H 'Accept: application/json, text/event-stream' \\\n  -H 'Content-Type: application/json' \\\n  -H 'MCP-Protocol-Version: %s' \\\n  -H 'Mcp-Method: tools/list' \\\n  -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"%s\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}'", page.MCPURL, mcpProtocolVersion, mcpProtocolVersion)
		case "/server/security/policy":
			page.Cards = []pageCard{{ID: "security-policy", Title: i18n.Translate(page.Lang, "page.security_policy_title"), Content: markdownToHTML(securityPolicyMarkdown(cfg, r))}}
		case "/server/security/thanks":
			page.Cards = []pageCard{{ID: "security-thanks", Title: i18n.Translate(page.Lang, "page.security_thanks_title"), Body: i18n.Translate(page.Lang, "page.security_thanks_empty")}}
		}
		page.render(w)
	}
}

func breadcrumb(lang, path string) (string, string) {
	if strings.HasPrefix(path, "/server/help/") {
		return "← " + i18n.Translate(lang, "common.help"), "/server/help"
	}
	if strings.HasPrefix(path, "/server/preferences/") {
		return "← " + i18n.Translate(lang, "common.preferences"), "/server/preferences"
	}
	if strings.HasPrefix(path, "/server/security/") {
		return "← " + i18n.Translate(lang, "page.security_title"), "/server/security"
	}
	return "", ""
}

func securityPolicyMarkdown(cfg *config.ServerConfig, r *http.Request) string {
	if policy := strings.TrimSpace(cfg.Web.Security.Policy); policy != "" {
		return policy
	}
	lang := i18n.LanguageFromRequest(r)
	origin, _ := url.Parse(publicBaseURL(r))
	fqdn := origin.Hostname()
	if fqdn == "" {
		fqdn = i18n.Translate(lang, "page.security_policy_this_service")
	}
	appName := strings.NewReplacer("\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "#", "\\#").Replace(cfgSiteTitle(cfg))
	securityURL := BuildURL(r, "/server/security")
	format := func(key string, args ...any) string {
		return fmt.Sprintf(i18n.Translate(lang, "page.security_policy_"+key), args...)
	}
	return fmt.Sprintf("## %s\n%s\n\n## %s\n%s\n\n## %s\n%s\n\n## %s\n%s\n\n## %s\n%s",
		i18n.Translate(lang, "page.security_policy_scope_title"), format("scope_body", appName, fqdn),
		i18n.Translate(lang, "page.security_policy_out_of_scope_title"), i18n.Translate(lang, "page.security_policy_out_of_scope_body"),
		i18n.Translate(lang, "page.security_policy_coordinated_title"), format("coordinated_body", securityURL),
		i18n.Translate(lang, "page.security_policy_safe_harbor_title"), i18n.Translate(lang, "page.security_policy_safe_harbor_body"),
		i18n.Translate(lang, "page.security_policy_reporting_title"), format("reporting_body", securityURL))
}

func contactPage(cfg *config.ServerConfig, store *database.Store, version string, mail *email.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || !cfg.Server.Pages.Contact.Enabled {
			http.NotFound(w, r)
			return
		}
		page := makeShellPage(w, cfg, r, "/server/contact", "page.contact_title", "page.contact_lead")
		page.FormKind = "contact"
		if publicURL, err := url.Parse(BuildURL(r, "/")); err == nil {
			page.ContactHost = publicURL.Hostname()
		}
		page.ContactCaptchaProvider = contactCaptchaProvider(cfg, r)
		page.ContactCaptchaSiteKey = cfg.Server.Pages.Contact.CaptchaSiteKey
		setContactCaptchaCSP(w, page.ContactCaptchaProvider)
		page.NoIndex = true
		page.ContactAppVersion = version
		page.ContactCommitHash = buildCommit
		page.ContactTimestamp = time.Now().UTC().Format(time.RFC3339)
		if r.Method == http.MethodGet && r.URL.Query().Get("submitted") == "1" {
			page.Notice = i18n.Translate(page.Lang, "contact.submission_received")
			if trackingID := strings.TrimSpace(r.URL.Query().Get("tracking_id")); trackingID != "" {
				page.Notice = strings.ReplaceAll(i18n.Translate(page.Lang, "contact.report_received"), "{tracking_id}", trackingID)
				if r.URL.Query().Get("acknowledged") == "1" {
					page.Notice += " " + i18n.Translate(page.Lang, "contact.confirmation_email_sent")
				}
			}
		}
		page.ContactUserAgent = truncateContactText(r.UserAgent(), 512)
		if page.ContactUserAgent == "" {
			page.ContactUserAgent = "unknown"
		}
		selectContactMode(&page, r, store)
		if r.Method == http.MethodHead {
			page.render(w)
			w.Header().Del("Content-Length")
			return
		}
		newChallenge := func() bool {
			id, question, err := newStoredContactChallenge(r.Context(), store, page.Lang)
			if err != nil {
				pageError(w, cfg, r, http.StatusServiceUnavailable, "error.contact_unavailable")
				return false
			}
			page.CaptchaID, page.CaptchaQuestion = id, question
			return true
		}
		if store != nil {
			formToken, err := issueContactFormToken(r.Context(), store, time.Now())
			if err != nil {
				pageError(w, cfg, r, http.StatusServiceUnavailable, "error.contact_unavailable")
				return
			}
			page.FormToken = formToken
		}
		if r.Method == http.MethodPost {
			var err error
			r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
			if !validContactOrigin(cfg, r) {
				recordContactBlock(cfg, r, "origin", true)
				page.Error = i18n.Translate(page.Lang, "error.contact_origin")
				if !newChallenge() {
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				page.render(w)
				return
			}
			if !csrfValid(r) {
				pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
				return
			}
			step := r.FormValue("step")
			if step == "confirm" || step == "edit" {
				if len(r.PostForm["step"]) != 1 || len(r.PostForm["review_token"]) != 1 || step == "confirm" && len(r.PostForm["confirmed"]) != 1 {
					recordContactBlock(cfg, r, "shape", false)
					page.Error = i18n.Translate(page.Lang, "error.validation")
					page.render(w)
					return
				}
				valid, discard, reviewReason := consumeContactReviewTokenForConfig(r.Context(), store, r.FormValue("review_token"), r.PostForm, time.Now(), cfg)
				if !valid || step == "confirm" && r.FormValue("confirmed") != "true" {
					if reviewReason == "" {
						reviewReason = "review"
					}
					recordContactBlock(cfg, r, reviewReason, reviewReason == "replay")
					page.Error = i18n.Translate(page.Lang, "error.validation")
					page.ContactStep = "review"
					page.ContactValues = contactValues(r.PostForm)
					page.ContactReviewEmail = page.ContactValues["email"]
					page.ContactReviewSubject = contactReviewSubject(page.ContactType, page.ContactValues)
					page.ContactReviewFields = contactReviewHiddenFields(r.PostForm)
					if page.ContactType == "security" {
						page.ContactReviewType = i18n.Translate(page.Lang, "contact.security_issues")
					} else {
						page.ContactReviewType = i18n.Translate(page.Lang, "contact."+page.ContactType)
					}
					w.WriteHeader(http.StatusBadRequest)
					page.ContactReviewToken = ""
					if token, err := issueContactReviewToken(r.Context(), store, r.PostForm, page.ContactValues["website"] != "", time.Now()); err == nil {
						page.ContactReviewToken = token
					}
					page.render(w)
					return
				}
				if step == "confirm" {
					confirmed := cloneContactValues(r.PostForm)
					for _, field := range []string{"csrf_token", "form_token", "step", "review_token", "confirmed", "captcha_id", "captcha_answer", "captcha_response", "g-recaptcha-response", "h-captcha-response"} {
						confirmed.Del(field)
					}
					if !validContactShape(page.ContactType, confirmed) {
						recordContactBlock(cfg, r, "shape", false)
						page.Error = i18n.Translate(page.Lang, "error.validation")
						page.ContactInvalidFields = contactShapeInvalidFields(page.ContactType, confirmed)
						page.ContactStep = "review"
						page.ContactValues = contactValues(r.PostForm)
						page.ContactReviewFields = contactReviewHiddenFields(r.PostForm)
						page.ContactReviewEmail = page.ContactValues["email"]
						page.ContactReviewSubject = contactReviewSubject(page.ContactType, page.ContactValues)
						if token, err := issueContactReviewToken(r.Context(), store, r.PostForm, discard, time.Now()); err == nil {
							page.ContactReviewToken = token
						}
						w.WriteHeader(http.StatusBadRequest)
						page.render(w)
						return
					}
					if reason, retry := checkContactRate(cfg, r, r.FormValue("email"), time.Now(), true); reason != "" {
						recordContactBlock(cfg, r, reason, false)
						w.Header().Set("Retry-After", strconv.Itoa(max(1, int(retry.Seconds()))))
						page.Error = i18n.Translate(page.Lang, "contact.rate_limited")
						if err := prepareContactReview(&page, r, store, r.PostForm, discard); err != nil {
							pageError(w, cfg, r, http.StatusServiceUnavailable, "error.contact_unavailable")
							return
						}
						w.WriteHeader(http.StatusTooManyRequests)
						page.render(w)
						return
					}
				}
				if step == "edit" {
					page.ContactValues = contactValues(r.PostForm)
					if !newChallenge() {
						return
					}
					page.render(w)
					return
				}
				if discard {
					recordContactBlock(cfg, r, "honeypot", true)
					http.Redirect(w, r, contactSubmissionURL(r, "", false), http.StatusSeeOther)
					return
				}
				if page.ContactType == "security" {
					values := cloneContactValues(r.PostForm)
					values.Del("csrf_token")
					values.Del("review_token")
					values.Del("confirmed")
					values.Del("step")
					values.Set("app_version", page.ContactAppVersion)
					values.Set("commit_hash", page.ContactCommitHash)
					values.Set("timestamp", contactReviewTimestamp(r.FormValue("review_token")))
					values.Set("request_user_agent", page.ContactUserAgent)
					if !validSecurityID(r.Context(), store, values.Get("security_id"), time.Now().Unix()) || !validContactShape("security", values) {
						page.Error = i18n.Translate(page.Lang, "error.validation")
						page.ContactInvalidFields = contactShapeInvalidFields("security", values)
						now := time.Now()
						if !validSecurityID(r.Context(), store, values.Get("security_id"), now.Unix()) {
							secret, err := store.InstallationSecret(r.Context())
							if err != nil {
								pageError(w, cfg, r, http.StatusServiceUnavailable, "error.contact_unavailable")
								return
							}
							values.Set("security_id", rotatingSecurityID(secret, now.Unix()))
							page.SecurityID = values.Get("security_id")
						}
						if err := prepareContactReview(&page, r, store, values, discard); err != nil {
							pageError(w, cfg, r, http.StatusServiceUnavailable, "error.contact_unavailable")
							return
						}
						w.WriteHeader(http.StatusBadRequest)
						page.render(w)
						return
					}
					trackingID, acknowledged, err := saveConfirmedSecurityReport(r.Context(), cfg, r, store, mail, values)
					if err != nil {
						pageError(w, cfg, r, http.StatusServiceUnavailable, "error.contact_unavailable")
						return
					}
					http.Redirect(w, r, contactSubmissionURL(r, trackingID, acknowledged), http.StatusSeeOther)
					return
				}
				duplicate, finishDelivery, available := reserveContactSubmission(cfg, r.PostForm, time.Now())
				if duplicate {
					recordContactBlock(cfg, r, "duplicate", true)
					http.Redirect(w, r, contactSubmissionURL(r, "", false), http.StatusSeeOther)
					return
				}
				if !available {
					page.Error = i18n.Translate(page.Lang, "error.contact_unavailable")
					w.WriteHeader(http.StatusServiceUnavailable)
					page.render(w)
					return
				}
				defer finishDelivery(false)
				if err := sendContactReport(r.Context(), cfg, r, mail, page.ContactType, r.PostForm, page.Lang); err != nil {
					messageKey := "error.contact_unavailable"
					if errors.Is(err, email.ErrNotConfigured) || errors.Is(err, email.ErrUnavailable) {
						messageKey = "error.smtp_required"
					}
					page.Error = i18n.Translate(page.Lang, messageKey)
					w.WriteHeader(http.StatusServiceUnavailable)
					page.render(w)
					return
				}
				finishDelivery(true)
				http.Redirect(w, r, contactSubmissionURL(r, "", false), http.StatusSeeOther)
				return
			}
			if len(r.PostForm["review_token"]) != 0 || len(r.PostForm["confirmed"]) != 0 {
				recordContactBlock(cfg, r, "shape", false)
				page.Error = i18n.Translate(page.Lang, "error.validation")
				page.ContactValues = contactValues(r.PostForm)
				w.WriteHeader(http.StatusBadRequest)
				page.render(w)
				return
			}
			if page.ContactType == "security" {
				r.PostForm.Set("app_version", page.ContactAppVersion)
				r.PostForm.Set("commit_hash", page.ContactCommitHash)
				r.PostForm.Set("timestamp", page.ContactTimestamp)
				r.PostForm.Set("request_user_agent", page.ContactUserAgent)
			}
			if !validContactShape(page.ContactType, r.PostForm) {
				page.Error = i18n.Translate(page.Lang, "error.validation")
				page.ContactInvalidFields = contactShapeInvalidFields(page.ContactType, r.PostForm)
				page.ContactValues = contactValues(r.PostForm)
				if !newChallenge() {
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				page.render(w)
				return
			}
			if strings.TrimSpace(r.FormValue("website")) != "" {
				recordContactBlock(cfg, r, "honeypot", true)
				page.ContactValues = contactValues(r.PostForm)
				page.ContactReviewEmail = page.ContactValues["email"]
				page.ContactReviewSubject = contactReviewSubject(page.ContactType, page.ContactValues)
				if page.ContactType == "security" {
					page.ContactReviewType = i18n.Translate(page.Lang, "contact.security_issues")
				} else {
					page.ContactReviewType = i18n.Translate(page.Lang, "contact."+page.ContactType)
				}
				page.ContactReviewFields = contactReviewHiddenFields(r.PostForm)
				page.ContactStep = "review"
				page.ContactReviewToken, err = issueContactReviewToken(r.Context(), store, r.PostForm, true, time.Now())
				if err != nil {
					pageError(w, cfg, r, http.StatusServiceUnavailable, "error.contact_unavailable")
					return
				}
				page.render(w)
				return
			}
			formTokenValid, formTokenReason := consumeContactFormTokenForConfig(r.Context(), store, r.FormValue("form_token"), time.Now(), cfg)
			if !formTokenValid {
				recordContactBlock(cfg, r, formTokenReason, formTokenReason == "replay")
				page.Error = i18n.Translate(page.Lang, "error.validation")
				formToken, err := issueContactFormToken(r.Context(), store, time.Now())
				if err != nil {
					pageError(w, cfg, r, http.StatusServiceUnavailable, "error.contact_unavailable")
					return
				}
				page.FormToken = formToken
				if !newChallenge() {
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				page.render(w)
				return
			}
			formToken, err := issueContactFormToken(r.Context(), store, time.Now())
			if err != nil {
				pageError(w, cfg, r, http.StatusServiceUnavailable, "error.contact_unavailable")
				return
			}
			page.FormToken = formToken
			captchaValid, captchaUnavailable := validateContactCaptcha(r.Context(), cfg, r, store, r.PostForm, time.Now())
			if !captchaValid {
				recordContactBlock(cfg, r, "captcha", true)
				if !newChallenge() {
					return
				}
				if captchaUnavailable {
					page.Error = i18n.Translate(page.Lang, "error.contact_unavailable")
					w.WriteHeader(http.StatusServiceUnavailable)
				} else {
					page.Error = i18n.Translate(page.Lang, "error.captcha")
					switch page.ContactCaptchaProvider {
					case "recaptcha":
						page.ContactInvalidFields = map[string]bool{"g-recaptcha-response": true}
					case "hcaptcha":
						page.ContactInvalidFields = map[string]bool{"h-captcha-response": true}
					default:
						page.ContactInvalidFields = map[string]bool{"captcha_answer": true}
					}
					w.WriteHeader(http.StatusBadRequest)
				}
				page.render(w)
				return
			}
			if reason, retry := checkContactRate(cfg, r, r.FormValue("email"), time.Now(), false); reason != "" {
				recordContactBlock(cfg, r, reason, false)
				w.Header().Set("Retry-After", strconv.Itoa(max(1, int(retry.Seconds()))))
				page.Error = i18n.Translate(page.Lang, "contact.rate_limited")
				page.ContactValues = contactValues(r.PostForm)
				if !newChallenge() {
					return
				}
				w.WriteHeader(http.StatusTooManyRequests)
				page.render(w)
				return
			}
			fieldErrors := validateContactContent(cfg, r, page.ContactType, r.PostForm)
			if len(fieldErrors) != 0 {
				reason := "content"
				if _, ok := fieldErrors["markup"]; ok {
					reason = "markup"
				}
				recordContactBlock(cfg, r, reason, true)
				page.Error = i18n.Translate(page.Lang, "contact.content_rejected")
				page.ContactInvalidFields = make(map[string]bool)
				for field := range fieldErrors {
					page.ContactInvalidFields[field] = true
				}
				page.ContactValues = contactValues(r.PostForm)
				if !newChallenge() {
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				page.render(w)
				return
			}
			page.ContactValues = contactValues(r.PostForm)
			page.ContactReviewEmail = page.ContactValues["email"]
			page.ContactReviewSubject = contactReviewSubject(page.ContactType, page.ContactValues)
			if page.ContactType == "security" {
				page.ContactReviewType = i18n.Translate(page.Lang, "contact.security_issues")
			} else {
				page.ContactReviewType = i18n.Translate(page.Lang, "contact."+page.ContactType)
			}
			page.ContactReviewFields = contactReviewHiddenFields(r.PostForm)
			page.ContactStep = "review"
			page.ContactReviewToken, err = issueContactReviewToken(r.Context(), store, r.PostForm, page.ContactValues["website"] != "", time.Now())
			if err != nil {
				pageError(w, cfg, r, http.StatusServiceUnavailable, "error.contact_unavailable")
				return
			}
		} else {
			if page.ContactType == "" {
				abusePointer := i18n.Translate(page.Lang, "contact.abuse_pointer")
				if abuseEmail := publicContactAbuseEmail(cfg); abuseEmail != "" {
					abusePointer = strings.ReplaceAll(i18n.Translate(page.Lang, "contact.abuse_pointer_email"), "{abuse_email}", abuseEmail)
				}
				page.Cards = []pageCard{{ID: "contact-security-pointer", Title: i18n.Translate(page.Lang, "contact.security_issues"), Body: i18n.Translate(page.Lang, "contact.security_pointer"), Links: []pageLink{{URL: "/server/security", Title: i18n.Translate(page.Lang, "page.security_title")}}}, {ID: "contact-abuse-pointer", Title: i18n.Translate(page.Lang, "contact.abuse_reports"), Body: abusePointer}}
			} else {
				page.Cards = []pageCard{{ID: "contact-security-pointer", Title: i18n.Translate(page.Lang, "contact.security_issues"), Body: i18n.Translate(page.Lang, "contact.security_pointer"), Links: []pageLink{{URL: "/server/security", Title: i18n.Translate(page.Lang, "page.security_title")}}}}
			}
			if !newChallenge() {
				return
			}
		}
		page.render(w)
	}
}

func validContactOrigin(cfg *config.ServerConfig, r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	referer := strings.TrimSpace(r.Header.Get("Referer"))
	fetchSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))
	if origin == "" && referer == "" && fetchSite == "" {
		return false
	}
	if fetchSite != "" && !strings.EqualFold(fetchSite, "same-origin") {
		return false
	}
	expected := BuildURL(r, "")
	if origin != "" {
		return contactURLSameOrigin(origin, expected, false)
	}
	if referer != "" {
		return contactURLSameOrigin(referer, expected, true)
	}
	return strings.EqualFold(fetchSite, "same-origin")
}

func contactURLSameOrigin(candidate, expected string, allowPath bool) bool {
	candidateURL, err := url.Parse(candidate)
	if err != nil || candidateURL.User != nil || candidateURL.Host == "" || !allowPath && (candidateURL.RawQuery != "" || candidateURL.Fragment != "") {
		return false
	}
	if !allowPath && candidateURL.Path != "" && candidateURL.Path != "/" {
		return false
	}
	expectedURL, err := url.Parse(expected)
	if err != nil || expectedURL.Host == "" {
		return false
	}
	normalize := func(value *url.URL) (string, string, string, bool) {
		scheme := strings.ToLower(value.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", "", "", false
		}
		host := strings.ToLower(value.Hostname())
		if host == "" {
			return "", "", "", false
		}
		port := value.Port()
		if port == "" {
			if scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		return scheme, host, port, true
	}
	candidateScheme, candidateHost, candidatePort, candidateOK := normalize(candidateURL)
	expectedScheme, expectedHost, expectedPort, expectedOK := normalize(expectedURL)
	return candidateOK && expectedOK && candidateScheme == expectedScheme && candidateHost == expectedHost && candidatePort == expectedPort
}

func validContactShape(contactType string, values url.Values) bool {
	return len(contactShapeErrors(contactType, values)) == 0 && legacyValidContactShape(contactType, values)
}

func contactShapeErrors(contactType string, values url.Values) map[string]string {
	errorsByField := make(map[string]string)
	allowedTypes := []string{"abuse", "dmca", "privacy", "security"}
	descriptors := make(map[string]map[string]interface{})
	securityOnly := map[string]bool{"researcher_gpg": true, "component": true, "endpoint": true, "severity": true, "vulnerability_summary": true, "steps": true, "impact": true, "suggested_fix": true, "cve_requested": true, "timeline_days": true, "credit_preference": true, "credit_handle": true, "coordinated_disclosure": true, "app_version": true, "commit_hash": true, "timestamp": true, "request_user_agent": true, "security_id": true}
	for _, descriptor := range contactAPIDescriptors(allowedTypes) {
		name, ok := descriptor["name"].(string)
		if ok {
			descriptors[name] = descriptor
		}
	}
	protocolFields := map[string]bool{"csrf_token": true, "form_token": true, "captcha_id": true, "captcha_answer": true, "captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true, "website": true, "step": true, "review_token": true, "confirmed": true}
	providerProofs := 0
	if !containsContactValue(contactType, allowedTypes...) || values.Get("type") != contactType || len(values["type"]) != 1 {
		errorsByField["type"] = "invalid value"
	}
	if values.Get("step") != "" && values.Get("step") != "submit" {
		errorsByField["step"] = "invalid value"
	}
	for name, items := range values {
		if protocolFields[name] {
			if name == "captcha_response" || name == "g-recaptcha-response" || name == "h-captcha-response" {
				if strings.TrimSpace(values.Get(name)) != "" {
					providerProofs++
				}
			}
			if len(items) > 1 {
				errorsByField[name] = "repeated protocol field"
			}
			for _, item := range items {
				if hasUnsafeContactUnicode(item) {
					errorsByField[name] = "contains an unsupported character"
				}
			}
			continue
		}
		descriptor, ok := descriptors[name]
		if !ok || len(items) != 1 {
			errorsByField[name] = "unknown or repeated field"
			continue
		}
		if securityOnly[name] && contactType != "security" {
			errorsByField[name] = "field is not available for this report type"
			continue
		}
		conditional, hasConditional := descriptor["required_when"].(map[string]interface{})
		if hasConditional && !contactConditionMatches(conditional, contactType, values) {
			if strings.TrimSpace(items[0]) == "" {
				continue
			}
			errorsByField[name] = "field is not available for this report type"
			continue
		}
		value := strings.TrimSpace(items[0])
		if maxLength, ok := descriptor["max_length"].(int); ok && len([]rune(value)) > maxLength {
			errorsByField[name] = "maximum length exceeded"
			continue
		}
		if rules, ok := descriptor["max_length_when"].([]map[string]interface{}); ok {
			for _, rule := range rules {
				prefix, _ := rule["prefix"].(string)
				maxLength, _ := rule["max_length"].(int)
				if strings.HasPrefix(value, prefix) && len([]rune(value)) > maxLength {
					errorsByField[name] = "maximum length exceeded"
				}
			}
		}
		if valuesList, ok := descriptor["values"].([]string); ok && !containsContactValue(value, valuesList...) {
			errorsByField[name] = "invalid value"
		}
		switch descriptor["type"] {
		case "boolean":
			if value != "true" && value != "false" {
				errorsByField[name] = "invalid value"
			}
		case "integer":
			if value != "" {
				number, err := strconv.Atoi(value)
				if err != nil || number < 1 || number > 365 {
					errorsByField[name] = "invalid value"
				}
			}
		case "url":
			parsed, err := url.Parse(value)
			if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
				errorsByField[name] = "invalid URL"
			}
		case "email":
			if !singleContactEmail(value) {
				errorsByField[name] = "invalid email address"
			}
		}
	}
	if providerProofs > 1 {
		errorsByField["captcha"] = "multiple proofs provided"
	}
	for name, descriptor := range descriptors {
		if securityOnly[name] && contactType != "security" {
			continue
		}
		if conditional, ok := descriptor["required_when"].(map[string]interface{}); ok && !contactConditionMatches(conditional, contactType, values) {
			continue
		}
		required, _ := descriptor["required"].(bool)
		if _, ok := descriptor["required_when"].(map[string]interface{}); ok {
			required = true
		}
		if required && strings.TrimSpace(values.Get(name)) == "" {
			errorsByField[name] = "required"
		}
	}
	if contactType == "security" && values.Get("credit_preference") == "handle" && strings.TrimSpace(values.Get("credit_handle")) == "" {
		errorsByField["credit_handle"] = "required"
	}
	if contactType == "dmca" && values.Get("good_faith") != "true" {
		errorsByField["good_faith"] = "required confirmation"
	}
	if contactType == "dmca" && values.Get("accuracy") != "true" {
		errorsByField["accuracy"] = "required confirmation"
	}
	if contactType == "security" && values.Get("coordinated_disclosure") != "true" {
		errorsByField["coordinated_disclosure"] = "required confirmation"
	}
	for name, items := range values {
		for _, value := range items {
			if hasUnsafeContactUnicode(value) {
				errorsByField[name] = "contains an unsupported character"
			}
		}
	}
	for _, name := range []string{"name", "email", "subject"} {
		for _, value := range values[name] {
			for _, char := range value {
				if unicode.IsControl(char) {
					errorsByField[name] = "contains an unsupported control character"
				}
			}
		}
	}
	return errorsByField
}

func contactConditionMatches(rule map[string]interface{}, contactType string, values url.Values) bool {
	field, _ := rule["field"].(string)
	current := values.Get(field)
	if field == "type" {
		current = contactType
	}
	if equals, ok := rule["equals"].(string); ok {
		return current == equals
	}
	if options, ok := rule["in"].([]string); ok {
		return containsContactValue(current, options...)
	}
	return false
}

func validateContactContent(cfg *config.ServerConfig, request *http.Request, contactType string, values url.Values) map[string]string {
	violations := make(map[string]string)
	if contactType == "security" {
		return violations
	}
	language := i18n.LanguageFromRequest(request)
	options := contactAntispamOptions(cfg)
	for field, items := range values {
		if field == "csrf_token" || field == "form_token" || field == "captcha_id" || field == "captcha_answer" || field == "captcha_response" || field == "g-recaptcha-response" || field == "h-captcha-response" || field == "website" || field == "step" || field == "review_token" || field == "confirmed" {
			continue
		}
		for _, value := range items {
			if options.RejectMarkup && contactTextHasMarkup(value) {
				violations["markup"] = i18n.Translate(language, "contact.content_rejected")
			}
		}
	}
	if contactBlockedValue(cfg, values) {
		violations["content"] = i18n.Translate(language, "contact.content_rejected")
	}
	public, err := url.Parse(BuildURL(request, "/"))
	if err != nil || public.Hostname() == "" {
		violations["content"] = i18n.Translate(language, "contact.public_host_unavailable")
		return violations
	}
	links := 0
	for _, field := range []string{"name", "subject", "reported_url", "copyrighted_work", "message", "signature"} {
		for _, value := range values[field] {
			fieldLinks := contactLinkHosts(value)
			links += len(fieldLinks)
			if (field == "name" || field == "subject") && len(fieldLinks) > 0 {
				violations[field] = i18n.Translate(language, "contact.links_not_accepted")
				continue
			}
			for _, host := range fieldLinks {
				if !contactURLHostAllowed(cfg, request, host) {
					violations[field] = i18n.Translate(language, "contact.links_same_site")
				}
			}
		}
	}
	if options.MaxLinks >= 0 && links > options.MaxLinks {
		violations["content"] = i18n.Translate(language, "contact.content_rejected")
	}
	if contactType == "abuse" || contactType == "dmca" {
		if !contactReportedRouteExists(request, values.Get("reported_url")) {
			violations["content"] = i18n.Translate(language, "contact.content_rejected")
		}
	}
	return violations
}

func contactFieldAttrs(page shellPage, field string) template.HTMLAttr {
	if page.Error == "" || !page.ContactInvalidFields[field] {
		return ""
	}
	autofocus := ""
	if firstInvalidContactField(page) == field {
		autofocus = " autofocus"
	}
	return template.HTMLAttr(`aria-invalid="true" aria-describedby="page-error"` + autofocus)
}

func firstInvalidContactField(page shellPage) string {
	for _, field := range []string{
		"name", "email", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature",
		"request_kind", "component", "endpoint", "severity", "vulnerability_summary", "steps", "impact",
		"suggested_fix", "cve_requested", "timeline_days", "credit_preference", "credit_handle",
		"coordinated_disclosure", "subject", "message", "captcha_answer",
	} {
		if page.ContactInvalidFields[field] {
			return field
		}
	}
	return ""
}

func contactShapeInvalidFields(contactType string, values url.Values) map[string]bool {
	invalid := make(map[string]bool)
	visible := map[string]bool{
		"name": true, "email": true, "subject": true, "message": true,
		"reported_url": true, "reason": true, "copyrighted_work": true,
		"good_faith": true, "accuracy": true, "signature": true,
		"request_kind": true, "component": true, "endpoint": true,
		"severity": true, "vulnerability_summary": true, "steps": true,
		"impact": true, "suggested_fix": true, "cve_requested": true,
		"timeline_days": true, "credit_preference": true, "credit_handle": true,
		"coordinated_disclosure": true,
	}
	mark := func(field string) {
		if visible[field] {
			invalid[field] = true
		}
	}
	required := []string{"name", "email"}
	switch contactType {
	case "abuse":
		required = append(required, "reported_url", "reason", "subject", "message")
	case "dmca":
		required = append(required, "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message")
	case "privacy":
		required = append(required, "request_kind", "subject", "message")
	case "security":
		required = append(required, "component", "severity", "vulnerability_summary", "steps", "impact", "credit_preference", "coordinated_disclosure", "app_version", "commit_hash", "timestamp")
	}
	for _, field := range required {
		if strings.TrimSpace(values.Get(field)) == "" {
			mark(field)
		}
	}
	if values.Get("email") != "" {
		address, err := mail.ParseAddress(strings.TrimSpace(values.Get("email")))
		if err != nil || address.Address != strings.TrimSpace(values.Get("email")) || strings.ContainsAny(values.Get("email"), ",;<>\r\n") {
			mark("email")
		}
	}
	if contactType == "dmca" {
		if values.Get("good_faith") != "true" {
			mark("good_faith")
		}
		if values.Get("accuracy") != "true" {
			mark("accuracy")
		}
	}
	if contactType == "security" && values.Get("coordinated_disclosure") != "true" {
		mark("coordinated_disclosure")
	}
	if contactType == "abuse" && !containsContactValue(values.Get("reason"), "illegal_content", "terms_violation", "harassment", "malware_phishing", "other") {
		mark("reason")
	}
	if contactType == "privacy" && !containsContactValue(values.Get("request_kind"), "access", "export", "deletion", "correction", "opt_out", "other") {
		mark("request_kind")
	}
	if contactType == "security" {
		if !containsContactValue(values.Get("severity"), "critical", "high", "medium", "low", "informational") {
			mark("severity")
		}
		if !containsContactValue(values.Get("credit_preference"), "name", "handle", "no", "anon") {
			mark("credit_preference")
		}
		if values.Get("credit_preference") == "handle" && strings.TrimSpace(values.Get("credit_handle")) == "" {
			mark("credit_handle")
		}
		if days := strings.TrimSpace(values.Get("timeline_days")); days != "" {
			value, err := strconv.Atoi(days)
			if err != nil || value < 1 || value > 365 {
				mark("timeline_days")
			}
		}
	}
	lengths := map[string]int{"name": 100, "email": 254, "subject": 200, "message": 5000, "reported_url": 2048, "copyrighted_work": 2000, "signature": 100, "vulnerability_summary": 200, "steps": 10000, "impact": 5000, "component": 255, "endpoint": 2048, "suggested_fix": 5000, "credit_handle": 100}
	for field, maximum := range lengths {
		if len([]rune(strings.TrimSpace(values.Get(field)))) > maximum {
			mark(field)
		}
	}
	if len(invalid) == 0 {
		return nil
	}
	return invalid
}

func legacyValidContactShape(contactType string, values url.Values) bool {
	if values.Get("type") != contactType || len(values["type"]) != 1 {
		return false
	}
	allowed := map[string]bool{
		"csrf_token": true, "form_token": true, "type": true, "security_id": true,
		"name": true, "email": true, "subject": true, "message": true,
		"reported_url": true, "reason": true, "copyrighted_work": true,
		"good_faith": true, "accuracy": true, "signature": true, "request_kind": true,
		"vulnerability_summary": true, "steps": true, "impact": true,
		"researcher_gpg": true, "component": true, "endpoint": true, "severity": true,
		"suggested_fix": true, "cve_requested": true, "timeline_days": true,
		"credit_preference": true, "credit_handle": true, "coordinated_disclosure": true,
		"app_version": true, "commit_hash": true, "timestamp": true, "request_user_agent": true,
		"captcha_id": true, "captcha_answer": true, "captcha_response": true,
		"g-recaptcha-response": true, "h-captcha-response": true, "website": true,
		"step": true, "review_token": true, "confirmed": true,
	}
	for key := range values {
		if !allowed[key] {
			return false
		}
		switch key {
		case "reported_url":
			if contactType != "abuse" && contactType != "dmca" {
				return false
			}
		case "reason":
			if contactType != "abuse" {
				return false
			}
		case "copyrighted_work", "good_faith", "accuracy", "signature":
			if contactType != "dmca" {
				return false
			}
		case "request_kind":
			if contactType != "privacy" {
				return false
			}
		case "researcher_gpg", "component", "endpoint", "severity", "vulnerability_summary", "steps", "impact", "suggested_fix", "cve_requested", "timeline_days", "credit_preference", "credit_handle", "coordinated_disclosure", "app_version", "commit_hash", "timestamp", "request_user_agent":
			if contactType != "security" {
				return false
			}
		case "subject", "message":
			if contactType == "security" {
				return false
			}
		}
	}
	if values.Get("step") != "" && values.Get("step") != "submit" {
		return false
	}
	required := []string{"name", "email"}
	switch contactType {
	case "abuse":
		required = append(required, "reported_url", "reason", "subject", "message")
	case "dmca":
		required = append(required, "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message")
		if values.Get("good_faith") != "true" || values.Get("accuracy") != "true" {
			return false
		}
	case "privacy":
		required = append(required, "request_kind", "subject", "message")
	case "security":
		required = append(required, "component", "severity", "vulnerability_summary", "steps", "impact", "credit_preference", "coordinated_disclosure", "app_version", "commit_hash", "timestamp")
		if values.Get("coordinated_disclosure") != "true" || !containsContactValue(values.Get("severity"), "critical", "high", "medium", "low", "informational") || !containsContactValue(values.Get("credit_preference"), "name", "handle", "no", "anon") {
			return false
		}
		if values.Get("credit_preference") == "handle" && strings.TrimSpace(values.Get("credit_handle")) == "" {
			return false
		}
	default:
		return false
	}
	for _, field := range required {
		if strings.TrimSpace(values.Get(field)) == "" {
			return false
		}
	}
	lengths := map[string]int{"name": 100, "email": 254, "subject": 200, "message": 5000, "reported_url": 2048, "copyrighted_work": 2000, "signature": 100, "vulnerability_summary": 200, "steps": 10000, "impact": 5000, "website": 200, "security_id": 16, "researcher_gpg": 16384, "component": 255, "endpoint": 2048, "suggested_fix": 5000, "credit_handle": 100, "app_version": 64, "commit_hash": 64, "timestamp": 40, "request_user_agent": 512}
	for key, items := range values {
		if max, ok := lengths[key]; ok {
			for _, item := range items {
				if len([]rune(strings.TrimSpace(item))) > max {
					return false
				}
			}
		}
	}
	if contactType == "abuse" && !containsContactValue(values.Get("reason"), "illegal_content", "terms_violation", "harassment", "malware_phishing", "other") {
		return false
	}
	if contactType == "privacy" && !containsContactValue(values.Get("request_kind"), "access", "export", "deletion", "correction", "opt_out", "other") {
		return false
	}
	if contactType == "security" {
		if strings.HasPrefix(values.Get("researcher_gpg"), "https://") && len([]rune(strings.TrimSpace(values.Get("researcher_gpg")))) > 2048 {
			return false
		}
		if days := strings.TrimSpace(values.Get("timeline_days")); days != "" {
			value, err := strconv.Atoi(days)
			if err != nil || value < 1 || value > 365 {
				return false
			}
		}
	}
	name, email, subject := values.Get("name"), values.Get("email"), values.Get("subject")
	if len([]rune(strings.TrimSpace(name))) > 100 || len([]rune(strings.TrimSpace(email))) > 254 || len([]rune(strings.TrimSpace(subject))) > 200 {
		return false
	}
	if strings.ContainsAny(email, ",;<>\r\n") || !utf8.ValidString(email) {
		return false
	}
	parsedEmail, err := mail.ParseAddress(strings.TrimSpace(email))
	if err != nil || parsedEmail.Address != strings.TrimSpace(email) {
		return false
	}
	for key, value := range values {
		for _, field := range value {
			if !utf8.ValidString(field) {
				return false
			}
			for _, char := range field {
				if (key == "name" || key == "email" || key == "subject") && unicode.IsControl(char) || char == '\u200b' || char == '\u200c' || char == '\u200d' || char == '\u202a' || char == '\u202b' || char == '\u202c' || char == '\u202d' || char == '\u202e' {
					return false
				}
			}
		}
	}
	return true
}

func containsContactValue(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func contactValues(values url.Values) map[string]string {
	result := make(map[string]string, len(values))
	for key, items := range values {
		if len(items) > 0 {
			result[key] = items[0]
		}
	}
	return result
}

func cloneContactValues(values url.Values) url.Values {
	clone := make(url.Values, len(values))
	for key, items := range values {
		clone[key] = append([]string(nil), items...)
	}
	return clone
}

func saveConfirmedSecurityReport(ctx context.Context, cfg *config.ServerConfig, request *http.Request, store *database.Store, mail *email.Manager, values url.Values) (string, bool, error) {
	now := time.Now().UTC()
	idWindow, validID := matchingSecurityIDWindow(ctx, store, values.Get("security_id"), now.Unix())
	if !validID {
		return "", false, errors.New("security report identifier is invalid or expired")
	}
	var statusBytes [32]byte
	if _, err := rand.Read(statusBytes[:]); err != nil {
		return "", false, err
	}
	statusToken := hex.EncodeToString(statusBytes[:])
	all := contactValues(values)
	var researcherKey []byte
	if supplied := strings.TrimSpace(all["researcher_gpg"]); supplied != "" {
		key, err := researcherPublicKey(ctx, supplied)
		if err != nil {
			return "", false, fmt.Errorf("invalid researcher PGP key: %w", err)
		}
		researcherKey = key
	}
	body := make(map[string]any)
	for _, key := range []string{"researcher_gpg", "component", "endpoint", "severity", "vulnerability_summary", "steps", "impact", "suggested_fix", "cve_requested", "timeline_days", "credit_preference", "credit_handle", "coordinated_disclosure", "app_version", "commit_hash", "timestamp", "request_user_agent"} {
		body[key] = all[key]
	}
	credit := all["credit_preference"]
	creditName := ""
	switch credit {
	case "name":
		creditName = all["name"]
	case "handle":
		creditName = all["credit_handle"]
	}
	var projectPublicKey []byte
	if files := activePGPFiles(); files != nil {
		publicKey, loadErr := files.LoadPublic()
		if loadErr == nil {
			projectPublicKey = publicKey
		} else if !errors.Is(loadErr, os.ErrNotExist) {
			return "", false, fmt.Errorf("load project security key: %w", loadErr)
		}
	}
	researcherLanguage := securityReportResearcherLanguage(cfg, request)
	trackingID, err := store.CreateSecurityReport(ctx, cfg.Secrets.EncryptionKey, database.SecurityReportSubmission{
		IDWindow:           idWindow,
		Severity:           all["severity"],
		Component:          all["component"],
		Body:               body,
		Contact:            map[string]any{"name": all["name"], "email": all["email"], "researcher_gpg": all["researcher_gpg"]},
		CreditPref:         credit,
		CreditName:         creditName,
		StatusToken:        statusToken,
		ResearcherLanguage: researcherLanguage,
	}, projectPublicKey)
	if err != nil {
		return "", false, err
	}
	notified, acknowledged := sendSecurityReportNotifications(ctx, cfg, request, mail, store, trackingID, statusToken, researcherLanguage, projectPublicKey, researcherKey, all)
	RecordAudit(audit.Event{
		Event: "security.report_received", Category: "security", Severity: "info",
		Actor: audit.Actor{Type: "anonymous", IP: requestIPForAudit(request)}, Result: "success", Source: auditSource(request),
		Details: map[string]any{"tracking_id": trackingID, "severity": all["severity"], "affected_component": sanitizeSecurityLogValue(all["component"], 80), "notified": notified},
	})
	return trackingID, acknowledged, nil
}

func securityReportResearcherLanguage(cfg *config.ServerConfig, request *http.Request) string {
	if request != nil {
		if cookie, err := request.Cookie("lang"); err == nil {
			language := normalizeSecurityReportLanguage(cookie.Value)
			if securityReportLanguageAvailable(cfg, language) {
				return language
			}
		}
		header := request.Header.Get("Accept-Language")
		if filtered := availableSecurityLanguagePreferences(cfg, header); filtered != "" {
			return i18n.AcceptLanguage(filtered)
		}
	}
	return contactOperatorEmailLanguage(cfg)
}

func securityReportLanguageAvailable(cfg *config.ServerConfig, language string) bool {
	if cfg == nil || !i18n.IsSupported(language) {
		return false
	}
	for _, code := range cfg.Server.I18N.AvailableLanguages {
		if strings.EqualFold(strings.TrimSpace(code), language) {
			return true
		}
	}
	return false
}

func normalizeSecurityReportLanguage(value string) string {
	return strings.ToLower(strings.TrimSpace(strings.SplitN(value, "-", 2)[0]))
}

func availableSecurityLanguagePreferences(cfg *config.ServerConfig, header string) string {
	var matches []string
	for _, preference := range strings.Split(header, ",") {
		parts := strings.Split(preference, ";")
		language := normalizeSecurityReportLanguage(parts[0])
		if !securityReportLanguageAvailable(cfg, language) {
			continue
		}
		quality := 1.0
		for _, option := range parts[1:] {
			name, value, found := strings.Cut(strings.TrimSpace(option), "=")
			if !found || !strings.EqualFold(strings.TrimSpace(name), "q") {
				continue
			}
			parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil || parsed <= 0 || parsed > 1 {
				quality = 0
				break
			}
			quality = parsed
		}
		if quality > 0 {
			matches = append(matches, strings.TrimSpace(preference))
		}
	}
	return strings.Join(matches, ",")
}

func sendSecurityReportNotifications(ctx context.Context, cfg *config.ServerConfig, request *http.Request, mail *email.Manager, store *database.Store, trackingID, statusToken, researcherLanguage string, projectPublicKey, researcherKey []byte, fields map[string]string) (bool, bool) {
	severity := strings.ToLower(strings.TrimSpace(fields["severity"]))
	if severity != "critical" && severity != "warning" {
		severity = "info"
	}
	component := sanitizeSecurityLogValue(fields["component"], 80)
	operatorLanguage := contactOperatorEmailLanguage(cfg)
	webhookBody := i18n.TranslateFormat(operatorLanguage, "email.security_report_admin_summary", map[string]string{
		"tracking_id":  trackingID,
		"severity":     i18n.Translate(operatorLanguage, "contact.severity_"+fields["severity"]),
		"component":    component,
		"project_name": "wordList",
	})
	webhookNotified := len(configuredRoleWebhooks(cfg, "security")) > 0 && EnqueueWebhookEvent(ctx, WebhookEvent{
		Role: "security", Event: "security.report_received",
		Subject: i18n.TranslateFormat(operatorLanguage, "email.security_report_summary_subject", map[string]string{
			"app_name": cfgSiteTitle(cfg),
		}),
		Body: webhookBody, Severity: severity, TrackingID: trackingID,
		Timestamp: time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
	}) == nil
	if mail == nil || !mail.Ready() {
		return webhookNotified, false
	}
	publicURL, err := url.Parse(BuildURL(request, "/"))
	if err != nil || publicURL.Hostname() == "" {
		log.Printf("WARN: security report %s was stored but notification URL could not be resolved", trackingID)
		return false, false
	}
	settings := cfg.Server.Notifications.Email
	fromName := strings.TrimSpace(settings.From.Name)
	if fromName == "" {
		fromName = cfgSiteTitle(cfg)
	}
	fromEmail := strings.TrimSpace(settings.From.Email)
	if fromEmail == "" {
		fromEmail = "no-reply@" + publicURL.Hostname()
	}
	notified := webhookNotified
	securityRecipient := strings.TrimSpace(cfg.Server.Contact.Security.Email)
	to := securityRecipient
	if to == "" {
		to = strings.TrimSpace(cfg.Server.Contact.Admin.Email)
	}
	if to != "" {
		lang := operatorLanguage
		if securityRecipient == "" {
			summary := i18n.TranslateFormat(lang, "email.security_report_admin_summary", map[string]string{
				"tracking_id":  trackingID,
				"severity":     i18n.Translate(lang, "contact.severity_"+fields["severity"]),
				"component":    sanitizeSecurityLogValue(fields["component"], 80),
				"project_name": "wordList",
			})
			message, templateErr := securityMailMessage(cfg, "security_report", lang, "email.security_report_summary_subject", map[string]string{
				"app_name": cfgSiteTitle(cfg), "translated_body": summary,
			}, fromName, fromEmail, to, publicURL.Hostname())
			if templateErr != nil {
				log.Printf("WARN: security report %s was stored but summary template failed", trackingID)
			} else if sendErr := mail.Send(ctx, message); sendErr != nil {
				log.Printf("WARN: security report %s was stored but admin summary delivery failed: %v", trackingID, sendErr)
			} else {
				notified = true
			}
		} else {
			encrypted, exportErr := store.ExportSecurityReport(ctx, trackingID)
			if exportErr != nil {
				log.Printf("WARN: security report %s was stored but notification export failed: %v", trackingID, exportErr)
			} else {
				notificationBody, attachments := securityReportNotificationPayload(lang, trackingID, encrypted, len(projectPublicKey) > 0)
				message, templateErr := securityMailMessage(cfg, "security_report", lang, "email.security_report_subject", map[string]string{
					"app_name": cfgSiteTitle(cfg), "translated_body": notificationBody,
				}, fromName, fromEmail, to, publicURL.Hostname())
				if templateErr != nil {
					log.Printf("WARN: security report %s was stored but notification template failed", trackingID)
				} else {
					message.Attachments = attachments
					if sendErr := mail.Send(ctx, message); sendErr != nil {
						log.Printf("WARN: security report %s was stored but maintainer notification failed: %v", trackingID, sendErr)
					} else {
						notified = true
					}
				}
			}
		}
	}

	statusURL, err := url.Parse(BuildURL(request, "/server/security/report/"+trackingID))
	if err != nil {
		return notified, false
	}
	query := statusURL.Query()
	query.Set("token", statusToken)
	statusURL.RawQuery = query.Encode()
	ackBody := i18n.TranslateFormat(researcherLanguage, "email.security_ack_body", map[string]string{"tracking_id": trackingID, "status_url": statusURL.String()})
	ackMessage, templateErr := securityMailMessage(cfg, "security_ack", researcherLanguage, "email.security_ack_subject", map[string]string{
		"app_name": cfgSiteTitle(cfg), "translated_body": ackBody,
	}, fromName, fromEmail, fields["email"], publicURL.Hostname())
	if templateErr != nil {
		log.Printf("WARN: security report %s acknowledgment template failed", trackingID)
		return notified, false
	}
	if len(researcherKey) > 0 {
		if encryptedAck, encryptErr := openpgp.EncryptMessage(researcherKey, []byte(ackMessage.Text)); encryptErr == nil {
			ackMessage.Text = string(encryptedAck)
		} else {
			log.Printf("WARN: security report %s acknowledgment could not be encrypted; omitting email delivery", trackingID)
			return notified, false
		}
	}
	if err := mail.Send(ctx, ackMessage); err != nil {
		log.Printf("WARN: security report %s acknowledgment delivery failed", trackingID)
		return notified, false
	}
	return notified, true
}

func securityReportNotificationPayload(lang, trackingID string, encrypted []byte, hasProjectPGP bool) (string, []email.Attachment) {
	if hasProjectPGP {
		return i18n.Translate(lang, "email.security_report_intro") + "\n\n" + string(encrypted), nil
	}
	warning := i18n.Translate(lang, "email.security_report_aes_warning")
	return warning, []email.Attachment{{
		Filename: trackingID + ".encrypted", ContentType: "application/octet-stream", Data: append([]byte(nil), encrypted...),
	}}
}

func securityMailMessage(cfg *config.ServerConfig, templateName, lang, subjectKey string, values map[string]string, fromName, fromEmail, recipient, domain string) (email.Message, error) {
	template, err := email.LoadTemplate(filepath.Join(paths.ConfigDir(), "template", "email"), templateName)
	if err != nil {
		return email.Message{}, err
	}
	values["subject"] = i18n.TranslateFormat(lang, subjectKey, values)
	subject, body := template.Render(values)
	return email.Message{FromName: fromName, FromEmail: fromEmail, To: recipient, Subject: subject, Text: body, MessageDomain: domain}, nil
}

func researcherPublicKey(ctx context.Context, value string) ([]byte, error) {
	key := []byte(value)
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		var err error
		key, err = fetchResearcherKey(ctx, value)
		if err != nil {
			return nil, err
		}
	}
	if _, err := openpgp.Fingerprint(key); err != nil {
		return nil, errors.New("researcher PGP key is invalid")
	}
	if _, err := openpgp.EncryptMessage(key, []byte("PGP encryption capability check")); err != nil {
		return nil, errors.New("researcher PGP key has no usable encryption key")
	}
	return key, nil
}

// fetchResearcherKey accepts HTTPS key URLs while preventing redirects and
// connections to private, loopback, link-local, or metadata addresses.
func fetchResearcherKey(ctx context.Context, rawURL string) ([]byte, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		return nil, errors.New("researcher key URL must be HTTPS")
	}
	transport := &http.Transport{TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 4 * time.Second, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("researcher key host did not resolve")
		}
		for _, ip := range ips {
			addr, ok := netip.AddrFromSlice(ip.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
				continue
			}
			return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
		}
		return nil, errors.New("researcher key host resolves only to non-public addresses")
	}}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/pgp-keys, text/plain;q=0.9")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("researcher key server returned HTTP %d", response.StatusCode)
	}
	key, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(key) == 0 || len(key) > 16384 {
		return nil, errors.New("researcher key response is empty or too large")
	}
	return key, nil
}

func sanitizeSecurityLogValue(value string, max int) string {
	var cleaned strings.Builder
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == ' ' || char == '-' || char == '_' || char == '.' || char == ':' || char == '/' {
			cleaned.WriteRune(char)
		}
		if cleaned.Len() >= max {
			break
		}
	}
	return strings.TrimSpace(cleaned.String())
}

func truncateContactText(value string, max int) string {
	runes := []rune(value)
	if len(runes) > max {
		return string(runes[:max])
	}
	return value
}

func contactReviewSubject(contactType string, values map[string]string) string {
	if contactType == "security" {
		return values["vulnerability_summary"]
	}
	return values["subject"]
}

func contactSubmissionURL(request *http.Request, trackingID string, acknowledged bool) string {
	query := make(url.Values)
	if contactType := request.URL.Query().Get("type"); contactType != "" {
		query.Set("type", contactType)
	}
	if language := normalizePreferenceLanguage(strings.TrimSpace(request.URL.Query().Get("lang"))); language != "" {
		query.Set("lang", language)
	}
	query.Set("submitted", "1")
	if trackingID != "" {
		query.Set("tracking_id", trackingID)
	}
	if acknowledged {
		query.Set("acknowledged", "1")
	}
	target := request.URL.Path + "?" + query.Encode()
	if cfg, _ := request.Context().Value(csrfConfigContextKey{}).(*config.ServerConfig); cfg != nil {
		return relativePath(baseURLPrefix(cfg, request), target)
	}
	return target
}

func contactReviewHiddenFields(values url.Values) []contactReviewField {
	var fields []contactReviewField
	for key, items := range values {
		if key == "csrf_token" || key == "form_token" || key == "captcha_id" || key == "captcha_answer" || key == "captcha_response" || key == "g-recaptcha-response" || key == "h-captcha-response" || key == "review_token" || key == "confirmed" || key == "step" {
			continue
		}
		for _, value := range items {
			fields = append(fields, contactReviewField{Name: key, Value: value})
		}
	}
	sort.Slice(fields, func(i, j int) bool {
		if fields[i].Name == fields[j].Name {
			return fields[i].Value < fields[j].Value
		}
		return fields[i].Name < fields[j].Name
	})
	return fields
}

func prepareContactReview(page *shellPage, request *http.Request, store *database.Store, values url.Values, honeypot bool) error {
	page.ContactValues = contactValues(values)
	page.ContactReviewEmail = page.ContactValues["email"]
	page.ContactReviewSubject = contactReviewSubject(page.ContactType, page.ContactValues)
	page.ContactReviewFields = contactReviewHiddenFields(values)
	page.ContactStep = "review"
	if page.ContactType == "security" {
		page.ContactReviewType = i18n.Translate(page.Lang, "contact.security_issues")
	} else {
		page.ContactReviewType = i18n.Translate(page.Lang, "contact."+page.ContactType)
	}
	token, err := issueContactReviewToken(request.Context(), store, values, honeypot, time.Now())
	if err != nil {
		return err
	}
	page.ContactReviewToken = token
	return nil
}

func selectContactMode(page *shellPage, r *http.Request, store *database.Store) {
	securityID := strings.TrimSpace(r.URL.Query().Get("security_id"))
	contactType := r.URL.Query().Get("type")
	if r.Method == http.MethodPost {
		securityID = strings.TrimSpace(r.FormValue("security_id"))
		contactType = r.FormValue("type")
	}
	if securityID != "" && validSecurityID(r.Context(), store, securityID, time.Now().Unix()) {
		page.ContactSecurityMode = true
		page.SecurityID = securityID
		if contactType == "security" {
			page.ContactType = "security"
		}
		return
	}
	if securityID != "" {
		logInvalidSecurityID(r, securityID)
	}
	switch contactType {
	case "abuse", "dmca", "privacy":
		page.ContactType = contactType
	default:
		page.ContactType = ""
	}
}

func validSecurityID(ctx context.Context, store *database.Store, supplied string, unixSeconds int64) bool {
	_, valid := matchingSecurityIDWindow(ctx, store, supplied, unixSeconds)
	return valid
}

func matchingSecurityIDWindow(ctx context.Context, store *database.Store, supplied string, unixSeconds int64) (int64, bool) {
	if store == nil || len(supplied) != 16 {
		return 0, false
	}
	currentSecret, previousSecret, err := store.InstallationSecretsForValidation(ctx, time.Now().UTC())
	if err != nil {
		return 0, false
	}
	windows := []int64{unixSeconds / 172800, unixSeconds/172800 - 1}
	secrets := [][]byte{currentSecret, previousSecret}
	matchedWindow := int64(0)
	matched := 0
	for _, secret := range secrets {
		if len(secret) != 32 {
			continue
		}
		for _, window := range windows {
			candidate := rotatingSecurityID(secret, window*172800)
			match := subtle.ConstantTimeCompare([]byte(supplied), []byte(candidate))
			matched |= match
			if match == 1 {
				matchedWindow = window
			}
		}
	}
	return matchedWindow, matched == 1
}

func logInvalidSecurityID(r *http.Request, supplied string) {
	digest := sha256.Sum256([]byte(supplied))
	ip := "unknown"
	if resolved := requestIPForAudit(r); resolved != "" {
		ip = resolved
	}
	RecordAudit(audit.Event{
		Event: "security.security_id_invalid", Category: "security", Severity: "warn",
		Actor: audit.Actor{Type: "anonymous", IP: ip}, Result: "failure", Source: auditSource(r), UserAgent: r.UserAgent(),
		Details: map[string]any{"id_hash_prefix": hex.EncodeToString(digest[:4])},
	})
}

func ccpaPost(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if !cfg.Server.Privacy.Data.Sold {
			http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/privacy"), http.StatusSeeOther)
			return
		}
		cookie := &http.Cookie{Name: "ccpa_opt_out", Path: "/", SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(cfg, r)}
		switch r.FormValue("choice") {
		case "opt-out":
			cookie.Value = "true"
			cookie.MaxAge = 31536000
		case "opt-in":
			cookie.Value = ""
			cookie.MaxAge = -1
		default:
			pageError(w, cfg, r, http.StatusBadRequest, "error.invalid_request")
			return
		}
		http.SetCookie(w, cookie)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/privacy#ccpa-opt-out"), http.StatusSeeOther)
	}
}

func consentPost(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		state := consentState{Essential: true, Timestamp: time.Now().Unix()}
		switch r.FormValue("choice") {
		case "accept":
			state.Preferences = cfg.Server.Privacy.Cookies.Preferences.Enabled
			state.Analytics = cfg.Server.Privacy.Cookies.Analytics.Enabled
		case "decline":
		case "save":
			state.Preferences = r.FormValue("consent_preferences") == "on" && cfg.Server.Privacy.Cookies.Preferences.Enabled
			state.Analytics = r.FormValue("consent_analytics") == "on" && cfg.Server.Privacy.Cookies.Analytics.Enabled
		default:
			pageError(w, cfg, r, http.StatusBadRequest, "error.invalid_request")
			return
		}
		if err := writeConsentCookie(w, r, cfg, state); err != nil {
			pageError(w, cfg, r, http.StatusInternalServerError, "error.internal")
			return
		}
		recordConsentUpdate(r, cfg, state)
		w.Header().Set("Cache-Control", "no-store")
		fallback := relativePath(baseURLPrefix(cfg, r), safeRedirect(cfg, r, "/"))
		http.Redirect(w, r, fallback, http.StatusSeeOther)
	}
}

func writeConsentCookie(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, state consentState) error {
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: 31536000,
		SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(cfg, r), HttpOnly: false,
	})
	return nil
}

func recordConsentUpdate(r *http.Request, cfg *config.ServerConfig, state consentState) {
	actor := audit.Actor{Type: "anonymous", IP: consentAuditIP(r)}
	if store, _ := r.Context().Value(csrfStoreContextKey{}).(*database.Store); store != nil {
		if token := ownerTokenCookieValue(r); token != "" {
			if owner, err := store.CheckToken(r.Context(), token); err == nil {
				actor.Type = "owner"
				actor.ID = owner.OwnerID
			}
		}
	}
	policyVersion := cfg.Server.Privacy.Consent.Policy.Version
	if policyVersion == "" {
		policyVersion = "1"
	}
	for _, consent := range []struct {
		kind  string
		value bool
	}{
		{kind: "essential", value: state.Essential},
		{kind: "preferences", value: state.Preferences},
		{kind: "analytics", value: state.Analytics},
	} {
		RecordAudit(audit.Event{
			Event: "compliance.consent_updated", Category: "compliance", Severity: "info",
			Actor: actor, Result: "success", Source: auditSource(r),
			Details: map[string]any{"consent_type": consent.kind, "new_value": consent.value, "policy_version": policyVersion},
		})
	}
}

func consentAuditIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	remote := strings.TrimSpace(r.RemoteAddr)
	if strings.HasPrefix(strings.ToLower(remote), "tor:") {
		return remote
	}
	if IsTorRequest(r) {
		return "tor"
	}
	return requestIPForAudit(r)
}

func dpoPage(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := makeShellPage(w, cfg, r, "/server/dpo", "page.dpo_title", "page.dpo_lead")
		page.Breadcrumb, page.BreadcrumbPath = breadcrumb(page.Lang, "/server/dpo")
		name := strings.TrimSpace(cfg.Server.Contact.DPO.Name)
		email := strings.TrimSpace(cfg.Server.Contact.DPO.Email)
		if IsTorRequest(r) {
			name = ""
			email = strings.TrimSpace(cfg.Server.Tor.ContactEmail)
		} else if email == "" {
			email = strings.TrimSpace(cfg.Server.Contact.General.Email)
		}
		card := pageCard{ID: "dpo-contact", Title: i18n.Translate(page.Lang, "page.dpo_title"), Body: name}
		card.Links = append(card.Links, pageLink{URL: "/server/privacy", Title: i18n.Translate(page.Lang, "common.privacy")})
		if email != "" {
			card.Links = append(card.Links, pageLink{URL: (&url.URL{Scheme: "mailto", Opaque: email}).String(), Title: email})
		} else {
			card.Links = append(card.Links, pageLink{URL: "/server/security", Title: i18n.Translate(page.Lang, "page.security_title")})
		}
		page.Cards = []pageCard{card}
		page.render(w)
	}
}

func preferencesPage(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := makeShellPage(w, cfg, r, "/server/preferences", "page.preferences_title", "page.preferences_lead")
		page.FormKind = "preferences"
		page.Redirect = safeRedirect(cfg, r, "/")
		page.CCPAApplicable = cfg.Server.Privacy.Data.Sold
		page.Cards = []pageCard{{ID: "more-preferences", Title: i18n.Translate(page.Lang, "page.more_preferences"), Links: hubLinks(cfg, page.Lang, "preferences")}}
		page.render(w)
	}
}

func preferencesSave(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if r.FormValue("action") == "reset" {
			if _, hasConsent := readConsentCookie(r); hasConsent {
				recordConsentUpdate(r, cfg, consentState{Essential: true, Timestamp: time.Now().Unix()})
			}
			for _, cookie := range r.Cookies() {
				if isCredentialCookie(cookie.Name) {
					continue
				}
				http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: "/", MaxAge: -1, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(cfg, r)})
			}
			w.Header().Set("Clear-Site-Data", `"storage"`)
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/"), http.StatusSeeOther)
			return
		}
		consentGranted := preferenceConsentAllows(r, cfg)
		if r.FormValue("consent_form") == "1" {
			state := consentState{
				Essential: true, Preferences: r.FormValue("consent_preferences") == "on" && cfg.Server.Privacy.Cookies.Preferences.Enabled,
				Analytics: r.FormValue("consent_analytics") == "on" && cfg.Server.Privacy.Cookies.Analytics.Enabled, Timestamp: time.Now().Unix(),
			}
			if err := writeConsentCookie(w, r, cfg, state); err != nil {
				pageError(w, cfg, r, http.StatusInternalServerError, "error.internal")
				return
			}
			recordConsentUpdate(r, cfg, state)
			consentGranted = state.Preferences
			if cfg.Server.Privacy.Data.Sold {
				cookie := &http.Cookie{Name: "ccpa_opt_out", Path: "/", SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(cfg, r)}
				if r.FormValue("ccpa_opt_out") == "on" {
					cookie.Value, cookie.MaxAge = "true", 31536000
				} else {
					cookie.MaxAge = -1
				}
				http.SetCookie(w, cookie)
			}
		}
		preferenceChange := false
		blockedPreferenceChange := false
		if theme := r.FormValue("theme"); theme == "dark" || theme == "light" || theme == "auto" {
			preferenceChange = true
			if consentGranted {
				writePreferenceCookie(w, r, cfg, "theme", theme)
			} else {
				blockedPreferenceChange = true
			}
		}
		if rawLang := r.FormValue("lang"); rawLang != "" {
			lang := normalizePreferenceLanguage(rawLang)
			if lang != "" || rawLang == "auto" {
				preferenceChange = true
				if consentGranted {
					if lang != "" {
						writePreferenceCookie(w, r, cfg, "lang", lang)
					} else {
						http.SetCookie(w, &http.Cookie{Name: "lang", Value: "", Path: "/", MaxAge: -1, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(cfg, r)})
					}
				} else {
					blockedPreferenceChange = true
				}
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		redirect := safeRedirect(cfg, r, "/")
		if preferenceChange && blockedPreferenceChange {
			redirect = withConsentRequired(redirect)
		}
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), redirect), http.StatusSeeOther)
	}
}

func isCredentialCookie(name string) bool {
	switch name {
	case "csrf_token", ownerTokenCookieName, ownerTokenViewCookieName:
		return true
	default:
		return strings.Contains(strings.ToLower(name), "session") || strings.Contains(strings.ToLower(name), "credential")
	}
}

func requestIsHTTPS(cfg *config.ServerConfig, r *http.Request) bool {
	if IsTorRequest(r) {
		return true
	}
	if IsI2PRequest(r) {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if !isTrustedProxy(cfg, r) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") ||
		strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "on") ||
		strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Url-Scheme")), "https")
}

func preferenceConsentAllows(r *http.Request, cfg *config.ServerConfig) bool {
	state, valid := readConsentCookie(r)
	return valid && state.Preferences && cfg.Server.Privacy.Cookies.Preferences.Enabled
}

func normalizePreferenceLanguage(value string) string {
	value = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(value), "_", "-"))
	base, _, _ := strings.Cut(value, "-")
	if i18n.IsSupported(base) {
		return base
	}
	return ""
}

func setPreferenceCookie(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, name, value string) bool {
	if r.Method == http.MethodHead || !preferenceConsentAllows(r, cfg) {
		return false
	}
	return writePreferenceCookie(w, r, cfg, name, value)
}

func writePreferenceCookie(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, name, value string) bool {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: 31536000, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(cfg, r), HttpOnly: false})
	return true
}

func withConsentRequired(location string) string {
	parsed, err := url.Parse(location)
	if err != nil {
		return location
	}
	query := parsed.Query()
	query.Set("consent_required", "1")
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func safeRedirect(cfg *config.ServerConfig, r *http.Request, fallback string) string {
	validTarget := func(target string) (string, bool) {
		if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") || strings.ContainsAny(target, "\r\n") {
			return "", false
		}
		parsed, err := url.ParseRequestURI(target)
		if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.User != nil || strings.HasPrefix(parsed.Path, "//") || strings.HasPrefix(parsed.Path, "/\\") || strings.ContainsAny(parsed.Path, "\r\n") {
			return "", false
		}
		path := strings.ToLower(parsed.Path)
		if path == "/server/preferences" || path == "/server/preferences/sync" || path == "/server/preferences/sync/import" || strings.HasPrefix(path, "/server/preferences/sync/import/") {
			return "", false
		}
		return parsed.RequestURI(), true
	}
	if target, ok := validTarget(r.FormValue("redirect")); ok {
		return target
	}
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Scheme != "" && ref.Host != "" && ref.User == nil {
		origin, originErr := url.Parse(publicBaseURL(r))
		if originErr == nil && strings.EqualFold(ref.Scheme, origin.Scheme) && strings.EqualFold(ref.Host, origin.Host) {
			target := ref.EscapedPath()
			if target == "" {
				target = "/"
			}
			prefix := baseURLPrefix(cfg, r)
			if prefix != "" && (target == prefix || strings.HasPrefix(target, prefix+"/")) {
				target = strings.TrimPrefix(target, prefix)
				if target == "" {
					target = "/"
				}
			}
			if ref.RawQuery != "" {
				target += "?" + ref.RawQuery
			}
			if cleaned, ok := validTarget(target); ok {
				return cleaned
			}
		}
	}
	return fallback
}

func syncValues(r *http.Request, cfg *config.ServerConfig) url.Values {
	values := make(url.Values)
	state := preferenceSnapshot(r, cfg)
	values.Set("lang", state["lang"].(string))
	values.Set("theme", state["theme"].(string))
	if preferenceConsentAllows(r, cfg) {
		for _, cookie := range r.Cookies() {
			if _, ok := preferenceCookieKey(cookie.Name); ok && validPreferenceValue(cookie.Value) {
				values.Set(cookie.Name, cookie.Value)
			}
		}
	}
	return values
}

func preferenceSnapshot(r *http.Request, cfg *config.ServerConfig) map[string]interface{} {
	theme := cfg.WebUI.Theme
	if theme != "light" {
		theme = "dark"
	}
	lang := i18n.AcceptLanguageWithDefault(r.Header.Get("Accept-Language"), cfg.Server.I18N.DefaultLanguage)
	prefs := make(map[string]string)
	if preferenceConsentAllows(r, cfg) {
		if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
			theme = cookie.Value
		}
		if cookie, err := r.Cookie("lang"); err == nil {
			if normalized := normalizePreferenceLanguage(cookie.Value); normalized != "" {
				lang = normalized
			}
		}
		for _, cookie := range r.Cookies() {
			if key, ok := preferenceCookieKey(cookie.Name); ok && validPreferenceValue(cookie.Value) {
				prefs[key] = cookie.Value
			}
		}
	}
	return map[string]interface{}{"theme": theme, "lang": lang, "prefs": prefs}
}

func preferenceCookieKey(name string) (string, bool) {
	const prefix = "wordList_pref_"
	key := strings.TrimPrefix(name, prefix)
	if key == name || len(key) < 1 || len(key) > 64 || key[0] < 'a' || key[0] > 'z' {
		return "", false
	}
	for _, char := range key[1:] {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789_", char) {
			return "", false
		}
	}
	return key, true
}

func validPreferenceValue(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-", char) {
			return false
		}
	}
	return true
}

const ownerTokenCookieName = "wordList_owner_token_qwhzkfta"
const ownerTokenViewCookieName = "wordList_token_view"

func tokenResourceLabel(language string) string {
	labels := map[string]string{
		"ar": "عناصر", "de": "Elemente", "en": "items",
		"es": "elementos", "fr": "éléments", "it": "elementi",
	}
	if label, ok := labels[language]; ok {
		return label
	}
	return labels["en"]
}

func ownerTokensPage(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := makeShellPage(w, cfg, r, "/server/preferences/tokens", "token.title", "token.lead")
		page.FormKind = "tokens"
		page.NoIndex = true
		page.Breadcrumb = "← " + i18n.Translate(page.Lang, "common.preferences")
		page.BreadcrumbPath = "/server/preferences"
		switch r.URL.Query().Get("notice") {
		case "created":
			page.Notice = i18n.Translate(page.Lang, "token.notice_created")
		case "rotated":
			page.Notice = i18n.Translate(page.Lang, "token.notice_rotated")
		case "renamed":
			page.Notice = i18n.Translate(page.Lang, "token.notice_renamed")
		case "revoked":
			page.Notice = i18n.Translate(page.Lang, "token.notice_revoked")
		case "merged":
			moved, _ := strconv.Atoi(r.URL.Query().Get("resources"))
			page.Notice = i18n.TranslateFormat(page.Lang, "token.notice_merged", map[string]string{
				"count": strconv.Itoa(max(0, moved)), "resources": tokenResourceLabel(page.Lang),
			})
		}
		if r.Method == http.MethodHead {
			page.render(w)
			w.Header().Del("Content-Length")
			return
		}
		viewCookie, viewCookieErr := r.Cookie(ownerTokenViewCookieName)
		if viewCookieErr == nil {
			clearOwnerTokenViewCookie(w, r, cfg)
			if store == nil || !validOwnerTokenViewCookie(r, store, viewCookie.Value) {
				viewCookieErr = http.ErrNoCookie
			} else {
				viewCookie.Value = strings.SplitN(viewCookie.Value, ".", 2)[0]
			}
		}
		if store != nil {
			if record, _, ok := ownerTokenFromCookie(w, r, cfg, store); ok {
				page.TokenHasOwner = true
				page.TokenMasked = "own_••••••••••••••••••••••••" + record.Last4
				page.TokenLast4 = record.Last4
				records, err := store.ListOwnerTokens(r.Context(), record.OwnerID)
				if err == nil {
					for _, linked := range records {
						if linked.Kind != "linked" {
							continue
						}
						item := linkedTokenPage{
							ID: linked.ID, Name: linked.Name,
							Masked:     "own_••••" + linked.Last4,
							Status:     i18n.Translate(page.Lang, "token.status_"+linked.Status),
							StatusCode: linked.Status,
							Created:    formatTimeForRequest(r, linked.CreatedAt, page.Lang),
							LastUsed:   i18n.Translate(page.Lang, "token.never"),
							Expires:    i18n.Translate(page.Lang, "token.never"),
						}
						if linked.LastUsed != nil {
							item.LastUsed = formatTimeForRequest(r, *linked.LastUsed, page.Lang)
						}
						if linked.ExpiresAt != nil {
							item.Expires = formatTimeForRequest(r, *linked.ExpiresAt, page.Lang)
							item.ExpiresOn = linked.ExpiresAt.Add(-24 * time.Hour).Format("2006-01-02")
						}
						if r.Method != http.MethodHead && viewCookieErr == nil && viewCookie.Value == linked.ID {
							if revealed, err := store.RevealToken(r.Context(), cfg.Secrets.EncryptionKey, record.OwnerID, linked.ID); err == nil {
								item.Revealed = revealed
								w.Header().Set("Cache-Control", "no-store")
							}
						}
						page.LinkedTokens = append(page.LinkedTokens, item)
					}
					page.TokenLinkedCount = len(page.LinkedTokens)
				}
				if r.Method != http.MethodHead && viewCookieErr == nil && viewCookie.Value == "primary" {
					if revealed, err := store.RevealToken(r.Context(), cfg.Secrets.EncryptionKey, record.OwnerID, record.ID); err == nil {
						page.TokenRevealed = revealed
						w.Header().Set("Cache-Control", "no-store")
					}
				}
			}
		}
		page.render(w)
	}
}

func ownerTokenCreate(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitOwnerTokenFormAction(w, r, cfg, store, true) {
			return
		}
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		if _, _, ok := ownerTokenFromCookie(w, r, cfg, store); ok || validAuthorizationToken(r, cfg, store) {
			pageError(w, cfg, r, http.StatusConflict, "token.exists")
			return
		}
		ownerID, token, err := store.CreateOwnerToken(r.Context(), cfg.Secrets.EncryptionKey)
		if err != nil {
			pageError(w, cfg, r, http.StatusInternalServerError, "token.unavailable")
			return
		}
		recordTokenAuditWithDetails(r, "token.created", ownerID, "", token[:12], map[string]any{"source": "issue"})
		setOwnerTokenCookie(w, r, cfg, token)
		setOwnerTokenViewCookie(w, r, cfg, "primary")
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens?notice=created#primary"), http.StatusSeeOther)
	}
}

func ownerTokenRestore(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitOwnerTokenFormAction(w, r, cfg, store, false) {
			return
		}
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		token := strings.TrimSpace(r.FormValue("token"))
		record, err := store.AuthenticateToken(r.Context(), token)
		if err != nil && !errors.Is(err, database.ErrInvalidToken) {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		if err != nil || record.Kind != "primary" {
			if err := recordFailedAuthentication(r, store, cfg, token); err != nil {
				var budgetErr authFailureBudgetError
				if errors.As(err, &budgetErr) {
					w.Header().Set("Retry-After", strconv.FormatInt(budgetErr.retryAfter, 10))
					pageError(w, cfg, r, http.StatusTooManyRequests, "error.rate_limited")
					return
				}
				pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
				return
			}
			pageError(w, cfg, r, http.StatusBadRequest, "token.invalid")
			return
		}
		if previous, previousToken, ok := ownerTokenFromCookie(w, r, cfg, store); ok && previous.OwnerID != record.OwnerID {
			maxLinked := cfg.Server.Tokens.MaxLinked
			if maxLinked <= 0 {
				maxLinked = 25
			}
			merged, err := store.MergeOwners(r.Context(), previous.OwnerID, record.OwnerID, maxLinked, time.Now().UTC())
			if err != nil {
				var limitErr database.OwnerMergeLimitError
				if errors.As(err, &limitErr) {
					page := makeShellPage(w, cfg, r, r.URL.Path, "error.not_found", "page.error_lead")
					page.FormKind = "error"
					page.Error = i18n.TranslateFormat(page.Lang, "token.merge_limit", map[string]string{
						"limit": strconv.Itoa(limitErr.Limit), "count": strconv.Itoa(limitErr.Count),
					})
					page.StatusCode = http.StatusConflict
					page.render(w)
					return
				}
				pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
				return
			}
			recordOwnerTokenMerge(r, previous, record, merged, previousToken[:12], token[:12])
			setOwnerTokenCookie(w, r, cfg, token)
			http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens?notice=merged&resources="+strconv.Itoa(merged.ResourcesMoved)), http.StatusSeeOther)
			return
		}
		recordTokenAudit(r, "token.restored", record.OwnerID, record.ID, record.Prefix)
		setOwnerTokenCookie(w, r, cfg, token)
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens"), http.StatusSeeOther)
	}
}

func ownerTokenReveal(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitOwnerTokenFormAction(w, r, cfg, store, true) {
			return
		}
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		if record, _, ok := ownerTokenFromCookie(w, r, cfg, store); !ok {
			pageError(w, cfg, r, http.StatusUnauthorized, "token.invalid")
			return
		} else {
			recordTokenAudit(r, "token.revealed", record.OwnerID, record.ID, record.Prefix)
		}
		setOwnerTokenViewCookie(w, r, cfg, "primary")
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens#primary"), http.StatusSeeOther)
	}
}

func ownerTokenRotate(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitOwnerTokenFormAction(w, r, cfg, store, true) {
			return
		}
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		record, _, ok := ownerTokenFromCookie(w, r, cfg, store)
		if !ok || record.Kind != "primary" {
			pageError(w, cfg, r, http.StatusUnauthorized, "token.invalid")
			return
		}
		token, err := store.RotatePrimaryToken(r.Context(), cfg.Secrets.EncryptionKey, record.OwnerID)
		if err != nil {
			pageError(w, cfg, r, http.StatusInternalServerError, "token.unavailable")
			return
		}
		recordTokenAudit(r, "token.rotated", record.OwnerID, record.ID, token[:12])
		setOwnerTokenCookie(w, r, cfg, token)
		setOwnerTokenViewCookie(w, r, cfg, "primary")
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens?notice=rotated#primary"), http.StatusSeeOther)
	}
}

func ownerTokenRevoke(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitOwnerTokenFormAction(w, r, cfg, store, true) {
			return
		}
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		record, _, ok := ownerTokenFromCookie(w, r, cfg, store)
		provided := r.FormValue("confirm")
		if !ok || len(provided) != len(record.Last4) || subtle.ConstantTimeCompare([]byte(provided), []byte(record.Last4)) != 1 {
			pageError(w, cfg, r, http.StatusBadRequest, "token.invalid")
			return
		}
		tokenCount, err := store.DeleteOwner(r.Context(), record.OwnerID)
		if err != nil {
			pageError(w, cfg, r, http.StatusInternalServerError, "token.unavailable")
			return
		}
		recordOwnerTokenRevocation(r, record.OwnerID, record.ID, record.Prefix, int64(tokenCount), 0)
		clearOwnerTokenCookie(w, r, cfg)
		w.Header().Set("Clear-Site-Data", `"storage"`)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens"), http.StatusSeeOther)
	}
}

func limitOwnerTokenFormAction(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, store *database.Store, useOwnerCookie bool) bool {
	limitedRequest := r.Clone(r.Context())
	limitedRequest.Header = r.Header.Clone()
	limitedRequest.Header.Del("Authorization")
	if useOwnerCookie {
		if cookie, err := r.Cookie(ownerTokenCookieName); err == nil {
			limitedRequest.Header.Set("Authorization", "Bearer "+cookie.Value)
		}
	}
	return limitTokenAction(w, limitedRequest, store, cfg)
}

func ownerTokenForget(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		clearOwnerTokenCookie(w, r, cfg)
		w.Header().Set("Clear-Site-Data", `"storage"`)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens"), http.StatusSeeOther)
	}
}

func ownerTokenLinkedCreate(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		primary, _, ok := ownerTokenFromCookie(w, r, cfg, store)
		if !ok {
			pageError(w, cfg, r, http.StatusUnauthorized, "token.invalid")
			return
		}
		expiresValue := r.FormValue("expires")
		expiresOn := r.FormValue("expires_on")
		if expiresValue == "custom" {
			expiresValue = ""
		} else {
			expiresOn = ""
		}
		expires, err := parseTokenExpiry(expiresValue, expiresOn)
		if err != nil || (r.FormValue("expires") == "custom" && expires == nil) {
			pageError(w, cfg, r, http.StatusBadRequest, "token.invalid")
			return
		}
		maxLinked := cfg.Server.Tokens.MaxLinked
		if maxLinked <= 0 {
			maxLinked = 25
		}
		scope := "read-write"
		if r.Form.Has("scope") {
			scope = r.FormValue("scope")
		}
		record, _, err := store.CreateLinkedToken(r.Context(), cfg.Secrets.EncryptionKey, primary.OwnerID, r.FormValue("name"), expires, maxLinked, scope)
		if err != nil {
			pageError(w, cfg, r, linkedTokenErrorStatus(err), linkedTokenErrorKey(err))
			return
		}
		recordTokenAudit(r, "token.created", record.OwnerID, record.ID, record.Prefix)
		setOwnerTokenViewCookie(w, r, cfg, record.ID)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens?notice=created#token-"+record.ID), http.StatusSeeOther)
	}
}

func ownerTokenLinkedReveal(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		primary, _, ok := ownerTokenFromCookie(w, r, cfg, store)
		if !ok {
			pageError(w, cfg, r, http.StatusUnauthorized, "token.invalid")
			return
		}
		id := chi.URLParam(r, "id")
		record, err := linkedTokenRecord(r, store, primary.OwnerID, id)
		if err != nil {
			pageError(w, cfg, r, http.StatusNotFound, "token.invalid")
			return
		}
		recordTokenAudit(r, "token.revealed", record.OwnerID, record.ID, record.Prefix)
		setOwnerTokenViewCookie(w, r, cfg, id)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens?notice=rotated#token-"+id), http.StatusSeeOther)
	}
}

func ownerTokenLinkedRotate(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		primary, _, ok := ownerTokenFromCookie(w, r, cfg, store)
		if !ok {
			pageError(w, cfg, r, http.StatusUnauthorized, "token.invalid")
			return
		}
		id := chi.URLParam(r, "id")
		token, err := store.RotateLinkedToken(r.Context(), cfg.Secrets.EncryptionKey, primary.OwnerID, id)
		if err != nil {
			pageError(w, cfg, r, http.StatusNotFound, "token.invalid")
			return
		}
		recordTokenAudit(r, "token.rotated", primary.OwnerID, id, token[:12])
		setOwnerTokenViewCookie(w, r, cfg, id)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens?notice=rotated#token-"+id), http.StatusSeeOther)
	}
}

func ownerTokenLinkedUpdate(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		primary, _, ok := ownerTokenFromCookie(w, r, cfg, store)
		if !ok {
			pageError(w, cfg, r, http.StatusUnauthorized, "token.invalid")
			return
		}
		name := r.FormValue("name")
		expiresValue := r.FormValue("expires")
		expiresOn := r.FormValue("expires_on")
		setExpiry := expiresValue != "keep" || expiresOn != ""
		var expires *time.Time
		var err error
		switch expiresValue {
		case "keep":
			setExpiry = expiresOn != ""
			expires, err = parseTokenExpiry("", expiresOn)
		case "custom":
			expires, err = parseTokenExpiry("", expiresOn)
			setExpiry = true
			if err == nil && expires == nil {
				err = errors.New("custom expiry requires a date")
			}
		default:
			expires, err = parseTokenExpiry(expiresValue, "")
		}
		if err != nil {
			pageError(w, cfg, r, http.StatusBadRequest, "token.invalid")
			return
		}
		id := chi.URLParam(r, "id")
		if err := store.UpdateLinkedToken(r.Context(), primary.OwnerID, id, &name, expires, setExpiry); err != nil {
			pageError(w, cfg, r, linkedTokenErrorStatus(err), linkedTokenErrorKey(err))
			return
		}
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens?notice=renamed#token-"+id), http.StatusSeeOther)
	}
}

func ownerTokenLinkedRevoke(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		if store == nil {
			pageError(w, cfg, r, http.StatusServiceUnavailable, "token.unavailable")
			return
		}
		primary, _, ok := ownerTokenFromCookie(w, r, cfg, store)
		if !ok {
			pageError(w, cfg, r, http.StatusUnauthorized, "token.invalid")
			return
		}
		id := chi.URLParam(r, "id")
		record, err := linkedTokenRecord(r, store, primary.OwnerID, id)
		if err != nil {
			pageError(w, cfg, r, http.StatusNotFound, "token.invalid")
			return
		}
		if err := store.RevokeLinkedToken(r.Context(), primary.OwnerID, id); err != nil {
			pageError(w, cfg, r, http.StatusNotFound, "token.invalid")
			return
		}
		recordTokenAudit(r, "token.revoked", primary.OwnerID, id, record.Prefix)
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens?notice=revoked#token-"+id), http.StatusSeeOther)
	}
}

func linkedTokenErrorStatus(err error) int {
	switch {
	case errors.Is(err, database.ErrInvalidTokenName):
		return http.StatusBadRequest
	case errors.Is(err, database.ErrTokenLimit), errors.Is(err, database.ErrDuplicateTokenName):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

func linkedTokenErrorKey(err error) string {
	if errors.Is(err, database.ErrTokenLimit) || errors.Is(err, database.ErrDuplicateTokenName) {
		return "token.exists"
	}
	if errors.Is(err, database.ErrInvalidTokenName) {
		return "token.invalid"
	}
	return "token.unavailable"
}

func ownerTokenFromCookie(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, store *database.Store) (database.OwnerToken, string, bool) {
	cookie, err := r.Cookie(ownerTokenCookieName)
	if err != nil {
		return database.OwnerToken{}, "", false
	}
	record, err := store.AuthenticateToken(r.Context(), cookie.Value)
	if err != nil || record.Kind != "primary" {
		clearOwnerTokenCookie(w, r, cfg)
		return database.OwnerToken{}, "", false
	}
	setOwnerTokenCookie(w, r, cfg, cookie.Value)
	return record, cookie.Value, true
}

func validAuthorizationToken(r *http.Request, cfg *config.ServerConfig, store *database.Store) bool {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return false
	}
	token := parts[1]
	if cfg != nil && cfg.Secrets.OperatorTokenValid() {
		want := sha256.Sum256([]byte(cfg.Secrets.Server.Token))
		got := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare(want[:], got[:]) == 1 {
			return true
		}
	}
	if store == nil {
		return false
	}
	_, err := store.AuthenticateToken(r.Context(), token)
	return err == nil
}

func setOwnerTokenCookie(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, token string) {
	maxAge := cfg.Server.Tokens.CookieMaxAgeSec
	if maxAge <= 0 {
		maxAge = 365 * 24 * 60 * 60
	}
	path := baseURLPrefix(cfg, r)
	if path == "/" {
		path = "/"
	} else {
		path += "/"
	}
	http.SetCookie(w, &http.Cookie{Name: ownerTokenCookieName, Value: token, Path: path, MaxAge: maxAge, HttpOnly: true, Secure: requestIsHTTPS(cfg, r), SameSite: http.SameSiteStrictMode})
}

func clearOwnerTokenCookie(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig) {
	path := baseURLPrefix(cfg, r)
	if path != "/" {
		path += "/"
	}
	http.SetCookie(w, &http.Cookie{Name: ownerTokenCookieName, Value: "", Path: path, MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(cfg, r), SameSite: http.SameSiteStrictMode})
}

func setOwnerTokenViewCookie(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, view string) {
	store, _ := r.Context().Value(csrfStoreContextKey{}).(*database.Store)
	if store == nil || (view != "primary" && !validOwnerTokenViewTarget(view)) {
		return
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return
	}
	expiresAt := time.Now().UTC().Add(time.Minute).Unix()
	nonceText := hex.EncodeToString(nonce)
	expiresText := strconv.FormatInt(expiresAt, 10)
	secrets, _, err := store.HMACSecretsForValidation(r.Context(), "cookie_signing_key", time.Now().UTC())
	if err != nil || len(secrets) != 32 {
		return
	}
	mac := hmac.New(sha256.New, secrets)
	_, _ = mac.Write([]byte("token-view-v1\x00" + view + "\x00" + nonceText + "\x00" + expiresText))
	value := view + "." + nonceText + "." + expiresText + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	path := relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens")
	http.SetCookie(w, &http.Cookie{Name: ownerTokenViewCookieName, Value: value, Path: path, MaxAge: 60, HttpOnly: true, Secure: requestIsHTTPS(cfg, r), SameSite: http.SameSiteStrictMode})
}

func validOwnerTokenViewCookie(r *http.Request, store *database.Store, value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 4 || (parts[0] != "primary" && !validOwnerTokenViewTarget(parts[0])) || len(parts[1]) != 32 {
		return false
	}
	nonce, err := hex.DecodeString(parts[1])
	if err != nil || hex.EncodeToString(nonce) != parts[1] {
		return false
	}
	expires, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || strconv.FormatInt(expires, 10) != parts[2] || expires <= time.Now().UTC().Unix() {
		return false
	}
	supplied, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(supplied) != sha256.Size || base64.RawURLEncoding.EncodeToString(supplied) != parts[3] {
		return false
	}
	current, previous, err := store.HMACSecretsForValidation(r.Context(), "cookie_signing_key", time.Now().UTC())
	if err != nil {
		return false
	}
	valid := 0
	for _, secret := range [][]byte{current, previous} {
		if len(secret) != 32 {
			continue
		}
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte("token-view-v1\x00" + parts[0] + "\x00" + parts[1] + "\x00" + parts[2]))
		valid |= subtle.ConstantTimeCompare(supplied, mac.Sum(nil))
	}
	if valid != 1 {
		return false
	}
	consumed, err := store.ConsumeTokenViewNonce(r.Context(), parts[1], time.Unix(expires, 0).UTC(), time.Now().UTC())
	return err == nil && consumed
}

func validOwnerTokenViewTarget(target string) bool {
	if len(target) != 36 || target[8] != '-' || target[13] != '-' || target[18] != '-' || target[23] != '-' {
		return false
	}
	for index, char := range target {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !strings.ContainsRune("0123456789abcdef", char) {
			return false
		}
	}
	return true
}

func clearOwnerTokenViewCookie(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig) {
	path := relativePath(baseURLPrefix(cfg, r), "/server/preferences/tokens")
	http.SetCookie(w, &http.Cookie{Name: ownerTokenViewCookieName, Value: "", Path: path, MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(cfg, r), SameSite: http.SameSiteStrictMode})
}

func ownerTokenIssueAPI(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitTokenAction(w, r, store, cfg) {
			return
		}
		lang := i18n.LanguageFromRequest(r)
		if store == nil {
			writeTokenAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", i18n.Translate(lang, "token.unavailable"))
			return
		}
		authorization := strings.TrimSpace(r.Header.Get("Authorization"))
		if authorization != "" {
			if validAuthorizationToken(r, cfg, store) {
				writeTokenAPIError(w, http.StatusConflict, "CONFLICT", i18n.Translate(lang, "token.exists"))
				return
			}
			writeTokenAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", i18n.Translate(lang, "token.invalid"))
			return
		}
		ownerID, token, err := store.CreateOwnerToken(r.Context(), cfg.Secrets.EncryptionKey)
		if err != nil {
			writeTokenAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", i18n.Translate(lang, "token.unavailable"))
			return
		}
		recordTokenAuditWithDetails(r, "token.created", ownerID, "", token[:12], map[string]any{"source": "issue"})
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, map[string]interface{}{"ok": true, "data": map[string]string{"owner_token": token}})
	}
}

func ownerTokenRevealAPI(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitTokenAction(w, r, store, cfg) {
			return
		}
		record, status := primaryBearer(r, store)
		if status != http.StatusOK {
			writePrimaryAuthError(w, r, status)
			return
		}
		token, err := store.RevealToken(r.Context(), cfg.Secrets.EncryptionKey, record.OwnerID, record.ID)
		if err != nil {
			writeTokenAPIError(w, http.StatusNotFound, "NOT_FOUND", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
			return
		}
		recordTokenAudit(r, "token.revealed", record.OwnerID, record.ID, record.Prefix)
		writeTokenAPISuccess(w, http.StatusOK, map[string]string{"owner_token": token})
	}
}

func ownerTokenRotateAPI(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitTokenAction(w, r, store, cfg) {
			return
		}
		record, status := primaryBearer(r, store)
		if status != http.StatusOK {
			writePrimaryAuthError(w, r, status)
			return
		}
		token, err := store.RotatePrimaryToken(r.Context(), cfg.Secrets.EncryptionKey, record.OwnerID)
		if err != nil {
			writeTokenAPIError(w, http.StatusInternalServerError, "REQUEST_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.unavailable"))
			return
		}
		recordTokenAudit(r, "token.rotated", record.OwnerID, record.ID, token[:12])
		writeTokenAPISuccess(w, http.StatusOK, map[string]string{"owner_token": token})
	}
}

func ownerTokenRevokeAPI(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitTokenAction(w, r, store, cfg) {
			return
		}
		record, status := primaryBearer(r, store)
		if status != http.StatusOK {
			writePrimaryAuthError(w, r, status)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		var payload struct {
			Confirm string `json:"confirm"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || len(payload.Confirm) != len(record.Last4) || subtle.ConstantTimeCompare([]byte(payload.Confirm), []byte(record.Last4)) != 1 {
			writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
			return
		}
		tokenCount, err := store.DeleteOwner(r.Context(), record.OwnerID)
		if err != nil {
			writeTokenAPIError(w, http.StatusInternalServerError, "REQUEST_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.unavailable"))
			return
		}
		recordOwnerTokenRevocation(r, record.OwnerID, record.ID, record.Prefix, int64(tokenCount), 0)
		writeTokenAPISuccess(w, http.StatusOK, map[string]int{"tokens": tokenCount, "resources": 0})
	}
}

func primaryBearer(r *http.Request, store *database.Store) (database.OwnerToken, int) {
	if store == nil {
		return database.OwnerToken{}, http.StatusServiceUnavailable
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return database.OwnerToken{}, http.StatusUnauthorized
	}
	record, err := store.AuthenticateToken(r.Context(), parts[1])
	if err != nil {
		return database.OwnerToken{}, http.StatusUnauthorized
	}
	if record.Kind != "primary" {
		return database.OwnerToken{}, http.StatusForbidden
	}
	return record, http.StatusOK
}

func writePrimaryAuthError(w http.ResponseWriter, r *http.Request, status int) {
	code := "UNAUTHORIZED"
	switch status {
	case http.StatusForbidden:
		code = "FORBIDDEN"
	case http.StatusServiceUnavailable:
		code = "SERVICE_UNAVAILABLE"
	}
	writeTokenAPIError(w, status, code, i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
}

func writeTokenAPISuccess(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	writeJSON(w, map[string]interface{}{"ok": true, "data": data})
}

func writeTokenAPIError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	writeJSON(w, map[string]interface{}{"ok": false, "error": code, "message": message})
}

func syncExport(r *http.Request, cfg *config.ServerConfig) (string, string) {
	query := syncValues(r, cfg).Encode()
	code := base64.RawURLEncoding.EncodeToString([]byte(query))
	fullURL := BuildURL(r, "/server/preferences/sync/import")
	if query != "" {
		fullURL += "?" + query
	}
	return fullURL, code
}

func syncPage(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := makeShellPage(w, cfg, r, "/server/preferences/sync", "page.sync_title", "page.sync_lead")
		page.FormKind = "sync"
		page.Breadcrumb, page.BreadcrumbPath = breadcrumb(page.Lang, r.URL.Path)
		page.SyncURL, page.SyncCode = syncExport(r, cfg)
		page.render(w)
	}
}

func syncPost(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfValid(r) {
			pageError(w, cfg, r, http.StatusForbidden, "error.csrf")
			return
		}
		result := applySyncValues(w, r, cfg, r.FormValue("code"))
		w.Header().Set("Cache-Control", "no-store")
		redirect := safeRedirect(cfg, r, "/server/preferences/sync")
		if result.ConsentRequired {
			redirect = withConsentRequired(redirect)
		}
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), redirect), http.StatusSeeOther)
	}
}

func syncImport(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		result := applySyncValues(w, r, cfg, r.URL.Query().Get("code"))
		w.Header().Set("Cache-Control", "no-store")
		redirect := "/server/preferences"
		if result.ConsentRequired {
			redirect = withConsentRequired(redirect)
		}
		http.Redirect(w, r, relativePath(baseURLPrefix(cfg, r), redirect), http.StatusSeeOther)
	}
}

type preferenceApplyResult struct {
	Applied         []string
	Ignored         []string
	ConsentRequired bool
	Values          map[string]string
}

func applySyncValues(w http.ResponseWriter, r *http.Request, cfg *config.ServerConfig, code string) preferenceApplyResult {
	values := make(url.Values)
	result := preferenceApplyResult{Applied: []string{}, Ignored: []string{}, Values: make(map[string]string)}
	if code != "" {
		if len(code) <= 2048 {
			if decoded, ok := decodePreferenceCode(code); ok {
				values = decoded
			}
		}
	}
	direct := r.URL.Query()
	if r.Method == http.MethodPost {
		direct = r.Form
	}
	for key, list := range direct {
		if !isPreferenceControlField(key) {
			values[key] = list
		}
	}
	for key := range values {
		if isPreferenceControlField(key) {
			delete(values, key)
		}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > 32 {
		result.Ignored = append(result.Ignored, keys[32:]...)
		for _, key := range keys[32:] {
			delete(values, key)
		}
	}
	updates, ignored := validatePreferenceUpdates(values)
	result.Ignored = append(result.Ignored, ignored...)
	if len(updates) > 0 {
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
	}
	sort.Strings(result.Applied)
	sort.Strings(result.Ignored)
	return result
}

func isPreferenceControlField(name string) bool {
	switch name {
	case "csrf_token", "code", "redirect", "action", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out":
		return true
	default:
		return false
	}
}

func decodePreferenceCode(code string) (url.Values, bool) {
	trimmed := strings.TrimSpace(code)
	if at := strings.IndexByte(trimmed, '?'); at >= 0 {
		trimmed = trimmed[at+1:]
	} else if parsed, err := url.Parse(trimmed); err == nil && parsed.RawQuery != "" {
		trimmed = parsed.RawQuery
	}
	if decoded, err := url.ParseQuery(trimmed); err == nil && hasPreferenceParameter(decoded) {
		return decoded, true
	}
	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding} {
		decoded, err := encoding.DecodeString(trimmed)
		if err != nil {
			continue
		}
		values, err := url.ParseQuery(string(decoded))
		if err == nil {
			return values, true
		}
	}
	return nil, false
}

func hasPreferenceParameter(values url.Values) bool {
	for name := range values {
		if name == "theme" || name == "lang" {
			return true
		}
		if _, ok := preferenceCookieKey(name); ok {
			return true
		}
	}
	return false
}

func validatePreferenceUpdates(values url.Values) (map[string]string, []string) {
	updates := make(map[string]string)
	ignored := make([]string, 0)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value := values.Get(key)
		switch key {
		case "theme":
			if value == "dark" || value == "light" || value == "auto" {
				updates[key] = value
			} else {
				ignored = append(ignored, key)
			}
		case "lang":
			if language := normalizePreferenceLanguage(value); language != "" {
				updates[key] = language
			} else {
				ignored = append(ignored, key)
			}
		default:
			if _, ok := preferenceCookieKey(key); !ok || !validPreferenceValue(value) {
				ignored = append(ignored, key)
			} else {
				updates[key] = value
			}
		}
	}
	return updates, ignored
}

func healthPage(cfg *config.ServerConfig, version string, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		response := healthResponseForRequest(r.Context(), cfg, version, store, i18n.LanguageFromRequest(r))
		accept := r.Header.Get("Accept")
		acceptsJSON := commonhttp.AcceptsExplicit(accept, "application/json")
		acceptsHTML := commonhttp.AcceptsExplicit(accept, "text/html")
		acceptsText := commonhttp.AcceptsExplicit(accept, "text/plain")
		if acceptsJSON || !acceptsHTML && !acceptsText && commonhttp.IsOurCLIClient(r) {
			writeHealthResponse(w, r, response)
			return
		}
		if !acceptsHTML && (acceptsText || commonhttp.IsNonInteractiveClient(r)) {
			writeHealthResponse(w, r, response)
			return
		}
		lang := i18n.LanguageFromRequest(r)
		page := makeShellPage(w, cfg, r, "/server/healthz", "common.status", "page.health_lead")
		page.StatusCode = healthStatusCode(response.Status)
		page.HealthPage = true
		page.Title = i18n.TranslateFormat(lang, "health.page_title", map[string]string{"project": response.Project.Name})
		page.Lead = response.Project.Description
		page.HealthContent = renderHealthMarkup(response, lang, r)
		page.render(w)
	}
}

func healthStateLabel(lang, status string) string {
	return i18n.Translate(lang, "health.state."+status)
}

func healthCheckLabel(lang, key string) string {
	label := i18n.Translate(lang, "health.check."+key)
	if label == "health.check."+key {
		label = i18n.TranslateFormat(lang, "health.check.unknown", map[string]string{"key": key})
	}
	return label
}

func formatTimeForRequest(request *http.Request, value time.Time, lang string) string {
	zone := commonformat.ConfiguredTimeZone()
	if IsTorRequest(request) {
		zone = "UTC"
	}
	return commonformat.FormatTimeInZone(value, lang, zone)
}

func renderHealthMarkup(response healthResponse, lang string, request *http.Request) template.HTML {
	var markup strings.Builder
	escape := template.HTMLEscapeString
	statusClass, statusIcon := healthStatusStyle(response.Status)
	markup.WriteString(`<header class="page-header"><h1 class="page-title" tabindex="-1">`)
	markup.WriteString(escape(response.Project.Name))
	markup.WriteString(`</h1><p class="page-lead tagline">`)
	markup.WriteString(escape(response.Project.Tagline))
	markup.WriteString(`</p><p>`)
	markup.WriteString(escape(response.Project.Description))
	markup.WriteString(`</p></header><div class="status-banner ` + statusClass + `"><span class="status-icon">` + statusIcon + `</span><span class="status-text">` + escape(i18n.Translate(lang, "health.state."+response.Status)) + `</span>`)
	if response.Status == "degraded" && len(response.DegradedReasons) > 0 {
		markup.WriteString(`<ul class="node-list">`)
		for _, reason := range response.DegradedReasons {
			markup.WriteString(`<li>` + escape(i18n.Translate(lang, "health.degraded_reason."+reason)) + `</li>`)
		}
		markup.WriteString(`</ul>`)
	}
	markup.WriteString(`</div>`)
	markup.WriteString(`<section class="section-card" aria-labelledby="health-version-heading"><h2 id="health-version-heading">` + escape(i18n.Translate(lang, "health.section.version")) + `</h2><dl class="info-list">`)
	healthInfoItem(&markup, lang, "version", `<code>`+escape(response.Version)+`</code>`)
	healthInfoItem(&markup, lang, "go_version", `<code>`+escape(response.GoVersion)+`</code>`)
	buildDate := humanHealthTimestamp(response.Build.Date, lang, request)
	healthInfoItem(&markup, lang, "build", `<code>`+escape(response.Build.Commit)+`</code> <time datetime="`+escape(response.Build.Date)+`">`+escape(buildDate)+`</time>`)
	markup.WriteString(`</dl></section><section class="section-card" aria-labelledby="health-runtime-heading"><h2 id="health-runtime-heading">` + escape(i18n.Translate(lang, "health.section.runtime")) + `</h2><dl class="info-list">`)
	healthInfoItem(&markup, lang, "uptime", escape(commonformat.Duration(response.uptimeDuration, lang)))
	modeName := response.Mode
	if modeName != "development" && modeName != "debug" {
		modeName = "production"
	}
	healthInfoItem(&markup, lang, "mode", `<span class="badge badge-`+modeName+`">`+escape(i18n.Translate(lang, "health.mode."+modeName))+`</span>`)
	healthInfoItem(&markup, lang, "timestamp", `<time datetime="`+escape(response.Timestamp.Format(time.RFC3339))+`">`+escape(formatTimeForRequest(request, response.Timestamp, lang))+`</time>`)
	markup.WriteString(`</dl></section><section class="section-card" aria-labelledby="health-features-heading"><h2 id="health-features-heading">` + escape(i18n.Translate(lang, "health.section.features")) + `</h2><ul class="feature-list">`)
	appendHealthFeature(&markup, lang, "tor", response.Features.Tor.Enabled, response.Features.Tor.Status, response.Features.Tor.Hostname)
	if response.Features.I2P.Enabled {
		appendHealthFeature(&markup, lang, "i2p", true, response.Features.I2P.Status, response.Features.I2P.Hostname)
	}
	appendHealthFeature(&markup, lang, "geoip", true, response.Features.GeoIP, "")
	appendHealthFeature(&markup, lang, "passphrase_generation", response.Features.PassphraseGeneration, boolText(response.Features.PassphraseGeneration), "")
	appendHealthFeature(&markup, lang, "word_list", response.Features.WordList, boolText(response.Features.WordList), "")
	markup.WriteString(`</ul></section><section class="section-card" aria-labelledby="health-checks-heading"><h2 id="health-checks-heading">` + escape(i18n.Translate(lang, "health.section.checks")) + `</h2><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">` + escape(i18n.Translate(lang, "health.check.component")) + `</th><th scope="col">` + escape(i18n.Translate(lang, "health.check.status")) + `</th></tr></thead><tbody>`)
	for _, check := range checkValues(response.Checks) {
		checkClass, checkIcon, checkLabel := healthCheckStyle(lang, check.Status)
		markup.WriteString(`<tr><td>` + escape(healthCheckLabel(lang, check.Key)) + `</td><td><span class="status ` + checkClass + `">` + checkIcon + ` ` + escape(checkLabel) + `</span></td></tr>`)
	}
	markup.WriteString(`</tbody></table></div></section>`)
	if response.Maintenance != nil {
		maintenance := response.Maintenance
		markup.WriteString(`<section class="section-card" aria-labelledby="health-maintenance-heading"><h2 id="health-maintenance-heading">` + escape(i18n.Translate(lang, "health.maintenance.section")) + `</h2><dl class="info-list">`)
		maintenanceInfoItem(&markup, lang, "reason", `<code>`+escape(maintenance.Reason)+`</code>`)
		maintenanceInfoItem(&markup, lang, "message", escape(maintenance.Message))
		maintenanceInfoItem(&markup, lang, "since", `<time datetime="`+escape(maintenance.Since)+`">`+escape(humanHealthTimestamp(maintenance.Since, lang, request))+`</time>`)
		maintenanceInfoItem(&markup, lang, "attempts", template.HTMLEscapeString(commonformat.Count(int64(maintenance.SelfHealing.Attempts), lang)))
		if maintenance.SelfHealing.NextAttempt != nil {
			maintenanceInfoItem(&markup, lang, "next_attempt", `<time datetime="`+escape(*maintenance.SelfHealing.NextAttempt)+`">`+escape(humanHealthTimestamp(*maintenance.SelfHealing.NextAttempt, lang, request))+`</time>`)
		}
		markup.WriteString(`</dl><h3>` + escape(i18n.Translate(lang, "health.maintenance.guidance")) + `</h3><ul>`)
		for _, guidance := range maintenance.Guidance {
			markup.WriteString(`<li>` + escape(guidance) + `</li>`)
		}
		markup.WriteString(`</ul></section>`)
	}
	markup.WriteString(`<section class="section-card" aria-labelledby="health-stats-heading"><h2 id="health-stats-heading">` + escape(i18n.Translate(lang, "health.section.stats")) + `</h2><dl class="info-list stats-grid">`)
	healthStatItem(&markup, lang, "requests_total", response.Stats.RequestsTotal)
	healthStatItem(&markup, lang, "requests_24h", response.Stats.Requests24h)
	healthStatItem(&markup, lang, "active_connections", int64(response.Stats.ActiveConns))
	for _, stat := range response.Stats.Extras {
		healthStatItem(&markup, lang, stat.Key, stat.Value)
	}
	markup.WriteString(`</dl></section><div class="health-footer"><p>` + escape(i18n.Translate(lang, "health.frontend.checked")) + `: <time datetime="` + escape(response.Timestamp.Format(time.RFC3339)) + `">` + escape(formatTimeForRequest(request, response.Timestamp, lang)) + `</time></p></div>`)
	return template.HTML(markup.String())
}

func healthInfoItem(markup *strings.Builder, lang, key, value string) {
	markup.WriteString(`<dt>` + template.HTMLEscapeString(i18n.Translate(lang, "health.field."+key)) + `</dt><dd>` + value + `</dd>`)
}

func maintenanceInfoItem(markup *strings.Builder, lang, key, value string) {
	markup.WriteString(`<dt>` + template.HTMLEscapeString(i18n.Translate(lang, "health.maintenance."+key)) + `</dt><dd>` + value + `</dd>`)
}

func healthStatItem(markup *strings.Builder, lang, key string, value int64) {
	label := i18n.Translate(lang, "health.stat."+key)
	if label == "health.stat."+key {
		label = i18n.TranslateFormat(lang, "health.stat.unknown", map[string]string{"key": key})
	}
	markup.WriteString(`<dt>` + template.HTMLEscapeString(label) + `</dt><dd>` + template.HTMLEscapeString(commonformat.Count(value, lang)) + `</dd>`)
}

func appendHealthFeature(markup *strings.Builder, lang, key string, enabled bool, status, address string) {
	class, icon := "feature-disabled", ""
	if enabled {
		class, icon = "feature-enabled", "✓ "
	}
	label := i18n.Translate(lang, "health.feature."+key)
	statusLabel := i18n.Translate(lang, "health.feature_state."+status)
	markup.WriteString(`<li class="` + class + `">` + icon + template.HTMLEscapeString(label) + `: <span class="status ` + healthStatusClass(status) + `">` + template.HTMLEscapeString(statusLabel) + `</span>`)
	if address != "" {
		markup.WriteString(`<div class="code-block"><code class="code-content">` + template.HTMLEscapeString(address) + `</code><button class="copy-btn" type="button" data-js-copy data-copy="` + template.HTMLEscapeString(address) + `" data-copied-label="` + template.HTMLEscapeString(i18n.Translate(lang, "common.copied")) + `" aria-label="` + template.HTMLEscapeString(i18n.Translate(lang, "common.copy")) + `"><span class="copy-icon" aria-hidden="true">📋</span><span class="copy-text" aria-live="polite">` + template.HTMLEscapeString(i18n.Translate(lang, "common.copy")) + `</span></button></div>`)
	}
	markup.WriteString(`</li>`)
}

func healthStatusStyle(status string) (string, string) {
	switch status {
	case "degraded", "restart_required":
		if status == "restart_required" {
			return "status-warning", "🔄"
		}
		return "status-warning", "⚠️"
	case "unhealthy":
		return "status-error", "❌"
	case "maintenance":
		return "status-error", "🚧"
	case "shutting_down":
		return "status-error", "🛑"
	default:
		return "status-ok", "✅"
	}
}

func healthStatusClass(status string) string {
	class, _ := healthStatusStyle(status)
	return class
}

func healthCheckStyle(lang, status string) (string, string, string) {
	switch status {
	case "degraded":
		return "status-warning", "⚠️", i18n.Translate(lang, "health.check_status.degraded")
	case "error":
		return "status-error", "❌", i18n.Translate(lang, "health.check_status.error")
	default:
		return "status-ok", "✅", i18n.Translate(lang, "health.check_status.ok")
	}
}

func apiDocsPage(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := makeShellPage(w, cfg, r, "/server/docs/swagger", "common.api_docs", "page.api_lead")
		page.FormKind = "swagger"
		page.TextBrowser = isTextBrowser(r)
		if page.TextBrowser {
			spec, err := servedOpenAPISpecForLanguage(page.Lang, cfg)
			if err == nil {
				page.SwaggerOperations, err = swaggerOperationsFromSpec(spec)
			}
			if err != nil {
				log.Printf("WARN: text-browser Swagger operation list is unavailable")
			}
		}
		page.render(w)
	}
}

type swaggerOperation struct {
	Method  string
	Path    string
	Summary string
}

func swaggerOperationsFromSpec(data []byte) ([]swaggerOperation, error) {
	var document struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("decode OpenAPI operation list: %w", err)
	}
	if document.Paths == nil {
		return nil, errors.New("OpenAPI paths are unavailable")
	}
	methods := map[string]struct{}{"get": {}, "put": {}, "post": {}, "delete": {}, "options": {}, "head": {}, "patch": {}, "trace": {}}
	operations := make([]swaggerOperation, 0)
	for path, pathItem := range document.Paths {
		for method, value := range pathItem {
			method = strings.ToLower(method)
			if _, ok := methods[method]; !ok {
				continue
			}
			var operation struct {
				Summary string `json:"summary"`
			}
			if err := json.Unmarshal(value, &operation); err != nil {
				return nil, fmt.Errorf("decode OpenAPI operation %s %s: %w", method, path, err)
			}
			if strings.TrimSpace(operation.Summary) == "" {
				return nil, fmt.Errorf("OpenAPI operation %s %s has no summary", method, path)
			}
			operations = append(operations, swaggerOperation{Method: strings.ToUpper(method), Path: path, Summary: operation.Summary})
		}
	}
	sort.Slice(operations, func(i, j int) bool {
		if operations[i].Path != operations[j].Path {
			return operations[i].Path < operations[j].Path
		}
		return operations[i].Method < operations[j].Method
	})
	if len(operations) == 0 {
		return nil, errors.New("OpenAPI document has no operations")
	}
	return operations, nil
}

func writeThemeCSS(w http.ResponseWriter, css string) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+fmt.Sprintf("%x", sha256.Sum256([]byte(css)))+`"`)
	_, _ = io.WriteString(w, css)
}
