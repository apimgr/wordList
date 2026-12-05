package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
)

func TestApplySEOPageUsesConfiguredMetadataAndFailsClosed(t *testing.T) {
	request := &http.Request{URL: &url.URL{Path: "/server/about"}, Host: "example.test", Header: make(http.Header)}
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{
			BaseURL:  "/wordlist",
			Branding: config.BrandingConfig{Title: "WordList <Team>", Tagline: "Word API", Description: "Configured description"},
			SEO: config.SEOConfig{
				Canonical:      "https://canonical.example/base",
				TitleSeparator: " | ",
				Keywords:       []string{"passphrases", "words"},
				Author:         "Example",
				MetaTags:       map[string]string{"theme-color": "#123456"},
				OpenGraph:      config.OpenGraphConfig{Enabled: true, Type: "website"},
				Twitter:        config.TwitterCardConfig{Enabled: true, Card: "summary"},
				Verification:   config.VerificationConfig{Google: "verify-me"},
			},
		},
	}
	page := shellPage{SiteTitle: cfg.Server.Branding.Title, Title: "About", Lead: "About WordList", Lang: "en"}
	applySEOPage(cfg, request, &page, "/server/about")
	if page.NoIndex {
		t.Fatal("public about page unexpectedly marked noindex")
	}
	if page.Canonical != "https://canonical.example/base/wordlist/server/about" {
		t.Fatalf("canonical URL = %q", page.Canonical)
	}
	if page.SEOTitle != "WordList <Team> | Word API" || page.SEODescription != "Configured description" || page.SEOKeywords != "passphrases, words" {
		t.Fatalf("SEO page metadata = title %q, description %q, keywords %q", page.SEOTitle, page.SEODescription, page.SEOKeywords)
	}
	if len(page.SEOVerification) != 1 || page.SEOVerification[0].Content != "verify-me" {
		t.Fatalf("verification metadata = %#v", page.SEOVerification)
	}
	var structured map[string]string
	if err := json.Unmarshal([]byte(page.StructuredData), &structured); err != nil {
		t.Fatalf("structured data is not valid JSON: %v", err)
	}
	if structured["url"] != page.Canonical || structured["name"] != page.SiteTitle {
		t.Fatalf("structured data = %#v", structured)
	}

	private := shellPage{}
	applySEOPage(cfg, request, &private, "/server/preferences")
	if !private.NoIndex {
		t.Fatal("non-public route must default to noindex")
	}
	if !strings.Contains(string(page.StructuredData), `\u003c`) {
		t.Fatal("JSON-LD did not safely encode configured HTML characters")
	}
}

func TestSEOTemplateRendersOptionalGroupsAndEscapesValues(t *testing.T) {
	if err := parseShell(); err != nil {
		t.Fatalf("parse shell templates: %v", err)
	}
	page := shellPage{
		SEODescription:       `A "description"`,
		SEOKeywords:          "words, passphrases",
		SEOAuthor:            "Example",
		SEOTitle:             "About <Team>",
		Canonical:            "https://example.test/about",
		SEOOpenGraph:         true,
		SEOOpenGraphType:     "website",
		SEOOpenGraphSiteName: "WordList",
		SEOTwitter:           true,
		SEOTwitterCard:       "summary_large_image",
		SEOTwitterSite:       "@wordlist",
		FaviconURL:           "/wordlist/favicon.ico",
		RuntimeCSSURL:        "/wordlist/static/css/runtime.css?v=abc123",
		SEOVerification:      []seoMetaTag{{Name: "google-site-verification", Content: "safe-code"}},
		SEOMetaTags:          []seoMetaTag{{Name: "theme-color", Content: "#123456"}},
		NoIndex:              true,
	}
	var output strings.Builder
	if err := shellTemplate.ExecuteTemplate(&output, "partial.head", page); err != nil {
		t.Fatalf("render SEO head: %v", err)
	}
	got := output.String()
	for _, want := range []string{`content="A &#34;description&#34;"`, `content="noindex,nofollow"`, `property="og:title" content="About &lt;Team&gt;"`, `name="google-site-verification" content="safe-code"`, `name="theme-color" content="#123456"`, `href="/wordlist/favicon.ico?size=16"`, `href="/wordlist/static/css/runtime.css?v=abc123"`} {
		if !strings.Contains(got, want) {
			t.Errorf("SEO head missing %q", want)
		}
	}
	page.SEOOpenGraph = false
	page.SEOTwitter = false
	output.Reset()
	if err := shellTemplate.ExecuteTemplate(&output, "partial.head", page); err != nil {
		t.Fatalf("render disabled SEO groups: %v", err)
	}
	if strings.Contains(output.String(), "og:title") || strings.Contains(output.String(), "twitter:card") {
		t.Fatal("disabled social metadata groups were rendered")
	}
}

func TestSEORobotsHeadersAndPrivateSitemap(t *testing.T) {
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/server/about", want: "index, follow"},
		{path: "/server/healthz", want: "noindex, nofollow"},
		{path: "/api/v1/server/healthz", want: "noindex, nofollow"},
	} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		handler := seoRobotsMiddleware(&config.ServerConfig{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		handler.ServeHTTP(recorder, request)
		if got := recorder.Header().Get("X-Robots-Tag"); got != test.want {
			t.Errorf("%s X-Robots-Tag = %q, want %q", test.path, got, test.want)
		}
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil)
	request.Host = "example.test"
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{SEO: config.SEOConfig{NoIndex: true}}}
	sitemapHandler(cfg).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || strings.Contains(recorder.Body.String(), "<url>") {
		t.Fatalf("private sitemap status/body = %d %q", recorder.Code, recorder.Body.String())
	}
}

func TestFeedUsesConfiguredTitleAndXMLSafeText(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{
		Branding: config.BrandingConfig{Title: "Default"},
		SEO:      config.SEOConfig{Feed: config.FeedConfig{Title: "<Feed>"}},
	}}
	request := httptest.NewRequest(http.MethodGet, "/rss.xml", nil)
	request.Host = "example.test"
	recorder := httptest.NewRecorder()
	feedHandler(cfg).ServeHTTP(recorder, request)
	if !strings.Contains(recorder.Body.String(), "<title>&lt;Feed&gt;</title>") || !strings.Contains(recorder.Body.String(), "example.test") {
		t.Fatalf("RSS feed did not use escaped branding and absolute URLs: %s", recorder.Body.String())
	}
	if got := xmlEscape("a\x00b\x01c"); got != "abc" {
		t.Fatalf("XML invalid characters were not removed: %q", got)
	}
}

func TestFaviconIsServedAsEmbeddedPNG(t *testing.T) {
	recorder := httptest.NewRecorder()
	faviconHandler(recorder, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "image/png" || len(recorder.Body.Bytes()) < 8 || string(recorder.Body.Bytes()[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("favicon response status/type/body = %d %q %x", recorder.Code, recorder.Header().Get("Content-Type"), recorder.Body.Bytes())
	}
}

func TestServerRoutesSetRobotsHeaders(t *testing.T) {
	handler := testServer(t)
	for _, test := range []struct {
		path string
		want string
	}{
		{path: "/server/about", want: "index, follow"},
		{path: "/server/preferences", want: "noindex, nofollow"},
		{path: "/api/v1/server/healthz", want: "noindex, nofollow"},
	} {
		response := doRequest(t, handler, http.MethodGet, test.path)
		if got := response.Header().Get("X-Robots-Tag"); got != test.want {
			t.Errorf("%s X-Robots-Tag = %q, want %q", test.path, got, test.want)
		}
	}
	head := doRequest(t, handler, http.MethodHead, "/feed.xml")
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Type") != "application/atom+xml; charset=utf-8" {
		t.Fatalf("feed HEAD response = status %d, type %q, body %q", head.Code, head.Header().Get("Content-Type"), head.Body.String())
	}
}
