package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAssetAndDocumentCacheHeaders(t *testing.T) {
	handler := testServer(t)

	matching := httptest.NewRecorder()
	handler.ServeHTTP(matching, httptest.NewRequest(http.MethodGet, "/static/js/app.js?v="+buildAssetStamp(), nil))
	if matching.Code != http.StatusOK || matching.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("matching asset status/cache = %d/%q", matching.Code, matching.Header().Get("Cache-Control"))
	}
	if !strings.Contains(matching.Body.String(), "function") {
		t.Fatal("matching static asset body is empty")
	}

	unversioned := httptest.NewRecorder()
	handler.ServeHTTP(unversioned, httptest.NewRequest(http.MethodGet, "/static/js/app.js", nil))
	if unversioned.Code != http.StatusOK || unversioned.Header().Get("Cache-Control") != "no-cache" || unversioned.Header().Get("ETag") == "" {
		t.Fatalf("unversioned asset status/cache/etag = %d/%q/%q", unversioned.Code, unversioned.Header().Get("Cache-Control"), unversioned.Header().Get("ETag"))
	}
	revalidated := httptest.NewRequest(http.MethodGet, "/static/js/app.js?v=old-build", nil)
	revalidated.Header.Set("If-None-Match", unversioned.Header().Get("ETag"))
	revalidatedResponse := httptest.NewRecorder()
	handler.ServeHTTP(revalidatedResponse, revalidated)
	if revalidatedResponse.Code != http.StatusNotModified {
		t.Fatalf("stale asset revalidation status = %d", revalidatedResponse.Code)
	}

	manifest := httptest.NewRecorder()
	handler.ServeHTTP(manifest, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	if manifest.Code != http.StatusOK || manifest.Header().Get("Cache-Control") != "no-cache" || manifest.Header().Get("ETag") == "" {
		t.Fatalf("manifest status/cache/etag = %d/%q/%q", manifest.Code, manifest.Header().Get("Cache-Control"), manifest.Header().Get("ETag"))
	}
	manifestRequest := httptest.NewRequest(http.MethodGet, "/manifest.json", nil)
	manifestRequest.Header.Set("If-None-Match", manifest.Header().Get("ETag"))
	manifestResponse := httptest.NewRecorder()
	handler.ServeHTTP(manifestResponse, manifestRequest)
	if manifestResponse.Code != http.StatusNotModified {
		t.Fatalf("manifest revalidation status = %d", manifestResponse.Code)
	}

	document := httptest.NewRecorder()
	handler.ServeHTTP(document, httptest.NewRequest(http.MethodGet, "/", nil))
	if document.Code != http.StatusOK || document.Header().Get("Cache-Control") != "no-store" || document.Header().Get("ETag") == "" {
		t.Fatalf("document status/cache/etag = %d/%q/%q", document.Code, document.Header().Get("Cache-Control"), document.Header().Get("ETag"))
	}
	if !hasCookie(document.Result().Cookies(), "wordList_build", buildAssetStamp()) {
		t.Fatalf("document build cookie = %q", document.Header().Values("Set-Cookie"))
	}
	for _, asset := range []string{
		`href="/static/css/common.css?v=` + buildAssetStamp(),
		`href="/static/css/components.css?v=` + buildAssetStamp(),
		`href="/static/css/public.css?v=` + buildAssetStamp(),
		`href="/static/icon.svg?v=` + buildAssetStamp(),
		`href="/static/splash/iphone-1179x2556.png?v=` + buildAssetStamp(),
		`src="/static/js/app.js?v=` + buildAssetStamp(),
	} {
		if !strings.Contains(document.Body.String(), asset) {
			t.Errorf("rendered page omits stamped static asset %s", asset)
		}
	}

	stale := httptest.NewRequest(http.MethodGet, "/", nil)
	stale.AddCookie(&http.Cookie{Name: "wordList_build", Value: "old-build"})
	purged := httptest.NewRecorder()
	handler.ServeHTTP(purged, stale)
	if purged.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("stale build purge header = %q", purged.Header().Get("Clear-Site-Data"))
	}

	fragment := httptest.NewRequest(http.MethodGet, "/", nil)
	fragment.Header.Set("Sec-Fetch-Dest", "iframe")
	fragment.Header.Set("Sec-Fetch-Mode", "navigate")
	fragment.AddCookie(&http.Cookie{Name: "wordList_build", Value: "old-build"})
	fragmentResponse := httptest.NewRecorder()
	handler.ServeHTTP(fragmentResponse, fragment)
	if fragmentResponse.Header().Get("Clear-Site-Data") != "" || hasCookie(fragmentResponse.Result().Cookies(), "wordList_build", buildAssetStamp()) {
		t.Fatalf("iframe received build-cookie recovery headers: clear=%q cookie=%q", fragmentResponse.Header().Get("Clear-Site-Data"), fragmentResponse.Header().Values("Set-Cookie"))
	}
}

func hasCookie(cookies []*http.Cookie, name, value string) bool {
	for _, cookie := range cookies {
		if cookie.Name == name && cookie.Value == value {
			return true
		}
	}
	return false
}

func TestAssetURLPreservesQueryAndSetsCurrentBuildStamp(t *testing.T) {
	asset, err := url.Parse(assetURL("/prefix", "/static/css/runtime.css?theme=dark&v=stale&hash=abc#contrast"))
	if err != nil {
		t.Fatal(err)
	}
	if asset.Path != "/prefix/static/css/runtime.css" || asset.Fragment != "contrast" {
		t.Fatalf("asset URL path/fragment = %q/%q", asset.Path, asset.Fragment)
	}
	query := asset.Query()
	if query.Get("theme") != "dark" || query.Get("hash") != "abc" || query.Get("v") != buildAssetStamp() {
		t.Fatalf("asset URL query = %v", query)
	}
}
