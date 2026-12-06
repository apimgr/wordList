//go:build e2e

package e2e

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	cdinput "github.com/chromedp/cdproto/input"
	cdlog "github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	cdpage "github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

var (
	baseURL        string
	browserBaseURL string
	chromeURL      string
	artifactDir    string
	operatorToken  string
)

//go:embed vendor/axe.min.js
var axeSource string

func TestMain(main *testing.M) {
	baseURL = strings.TrimRight(os.Getenv("E2E_BASE_URL"), "/")
	browserBaseURL = strings.TrimRight(os.Getenv("E2E_BROWSER_BASE_URL"), "/")
	if browserBaseURL == "" {
		browserBaseURL = baseURL
	}
	chromeURL = os.Getenv("E2E_CHROME_URL")
	artifactDir = os.Getenv("E2E_ARTIFACTS")
	tokenFile := os.Getenv("E2E_OPERATOR_TOKEN_FILE")
	if baseURL == "" || browserBaseURL == "" || chromeURL == "" || artifactDir == "" || tokenFile == "" {
		fmt.Fprintln(os.Stderr, "E2E_BASE_URL, E2E_BROWSER_BASE_URL, E2E_CHROME_URL, E2E_ARTIFACTS and E2E_OPERATOR_TOKEN_FILE are required")
		os.Exit(2)
	}
	secret, err := os.ReadFile(tokenFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not read E2E operator credential file")
		os.Exit(2)
	}
	operatorToken = strings.TrimSpace(string(secret))
	if len(operatorToken) != 36 || !strings.HasPrefix(operatorToken, "adm_") {
		fmt.Fprintln(os.Stderr, "E2E operator credential has an invalid format")
		os.Exit(2)
	}
	readyTimeout := 90 * time.Second
	if configured := os.Getenv("WORDLIST_E2E_READY_TIMEOUT"); configured != "" {
		parsed, err := time.ParseDuration(configured)
		if err != nil || parsed <= 0 {
			fmt.Fprintf(os.Stderr, "invalid WORDLIST_E2E_READY_TIMEOUT %q\n", configured)
			os.Exit(2)
		}
		readyTimeout = parsed
	}
	if err := waitForServices(readyTimeout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(main.Run())
}

func waitForServices(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 3 * time.Second}
	chrome, parseErr := url.Parse(chromeURL)
	if parseErr != nil {
		return fmt.Errorf("parse Chromium URL: %w", parseErr)
	}
	var appErr, chromeErr error
	for time.Now().Before(deadline) {
		response, err := client.Get(baseURL + "/api/v1/count")
		if err != nil {
			appErr = err
		} else {
			if response.StatusCode != http.StatusOK {
				appErr = fmt.Errorf("health endpoint returned HTTP %s", response.Status)
			} else {
				appErr = nil
			}
			_ = response.Body.Close()
		}
		connection, dialErr := net.DialTimeout("tcp", chrome.Host, 2*time.Second)
		if dialErr != nil {
			chromeErr = dialErr
		} else {
			_ = connection.Close()
			chromeErr = nil
		}
		if appErr == nil && chromeErr == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("E2E services did not become ready within %s: app (%v), Chromium (%v)", timeout, appErr, chromeErr)
}

func TestTier1SSRPagesAndWordlistData(t *testing.T) {
	client := &http.Client{Timeout: 10 * time.Second}
	paths := []string{
		"/", "/generate", "/search?q=entail", "/server/about", "/server/help",
		"/server/privacy", "/server/terms", "/server/contact", "/server/dpo",
		"/server/security", "/server/security/policy", "/server/security/thanks", "/server/help/mcp",
		"/server/preferences", "/server/preferences/tokens", "/server/preferences/sync", "/server/healthz",
		"/server/docs/swagger", "/server/docs/graphql",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, baseURL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Accept", "text/html")
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusOK {
				t.Fatalf("GET %s returned %d: %s", path, response.StatusCode, body)
			}
			if !strings.Contains(response.Header.Get("Content-Type"), "text/html") {
				t.Fatalf("GET %s content type = %q", path, response.Header.Get("Content-Type"))
			}
			for _, expected := range []string{"<title>", `lang="`, `charset="utf-8"`, `name="viewport"`, `<main`} {
				if !bytes.Contains(body, []byte(expected)) {
					t.Errorf("SSR output for %s lacks %q", path, expected)
				}
			}
			if strings.Contains(string(body), "id=\"app\"") || strings.Contains(string(body), "Loading…") {
				t.Fatalf("SSR output for %s is an empty client-rendered shell", path)
			}
			assetPattern := regexp.MustCompile(`(?i)(?:href|src)=["']([^"']+)["']`)
			for _, match := range assetPattern.FindAllSubmatch(body, -1) {
				asset, parseErr := url.Parse(string(match[1]))
				if parseErr != nil {
					continue
				}
				extension := strings.ToLower(filepath.Ext(asset.Path))
				if !strings.Contains("|.css|.js|.mjs|.png|.jpg|.jpeg|.gif|.webp|.svg|.ico|.woff|.woff2|.ttf|.otf|", "|"+extension+"|") {
					continue
				}
				if asset.IsAbs() || asset.Host != "" {
					t.Errorf("asset %s referenced by %s is outside the hermetic test origin", asset, path)
					continue
				}
				assetResponse, assetErr := client.Get(baseURL + asset.Path)
				if assetErr != nil {
					t.Errorf("asset %s referenced by %s failed: %v", asset.Path, path, assetErr)
					continue
				}
				io.Copy(io.Discard, assetResponse.Body)
				assetResponse.Body.Close()
				if assetResponse.StatusCode != http.StatusOK {
					t.Errorf("asset %s referenced by %s returned %d", asset.Path, path, assetResponse.StatusCode)
				}
			}
		})
	}
	response, err := client.Get(baseURL + "/api/v1/count")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte("7776")) {
		t.Fatalf("word count response lacks the EFF dataset size: %s", body)
	}
	response, err = client.Get(baseURL + "/api/v1/search/entail.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("word search returned status %d", response.StatusCode)
	}
	searchBody, err := io.ReadAll(response.Body)
	if err != nil || !bytes.Contains(searchBody, []byte("entail")) {
		t.Fatalf("word search output = %q, error = %v", searchBody, err)
	}
	missing, err := client.Get(baseURL + "/not-a-wordlist-page")
	if err != nil {
		t.Fatal(err)
	}
	missingBody, err := io.ReadAll(missing.Body)
	missing.Body.Close()
	if err != nil || missing.StatusCode != http.StatusNotFound || !bytes.Contains(missingBody, []byte("<main")) {
		t.Fatalf("unknown route should return a themed HTML 404 (status %d): %v", missing.StatusCode, err)
	}
}

func TestTier1FullInternalLinkCrawl(t *testing.T) {
	client := &http.Client{Timeout: 10 * time.Second}
	origin, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	linkPattern := regexp.MustCompile(`(?i)\bhref\s*=\s*["']([^"']+)["']`)
	queue := []string{"/"}
	visited := map[string]bool{}
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		parsed, err := url.Parse(path)
		if err != nil {
			t.Fatalf("parse discovered link %q: %v", path, err)
		}
		parsed.Fragment = ""
		key := parsed.String()
		if visited[key] {
			continue
		}
		visited[key] = true
		request, err := http.NewRequest(http.MethodGet, origin.ResolveReference(parsed).String(), nil)
		if err != nil {
			t.Errorf("request %s: %v", key, err)
			continue
		}
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Errorf("GET %s: %v", key, err)
			continue
		}
		body, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil {
			t.Errorf("read %s: %v", key, readErr)
			continue
		}
		if response.StatusCode < 200 || response.StatusCode >= 400 {
			t.Errorf("internal link %s returned %d", key, response.StatusCode)
			continue
		}
		if !strings.Contains(response.Header.Get("Content-Type"), "text/html") {
			continue
		}
		for _, match := range linkPattern.FindAllSubmatch(body, -1) {
			discovered, parseErr := url.Parse(string(match[1]))
			if parseErr != nil || discovered.IsAbs() || discovered.Host != "" {
				continue
			}
			if discovered.Path == "" {
				discovered.Path = "/"
			}
			queue = append(queue, discovered.String())
		}
	}
	if len(visited) < 10 {
		t.Fatalf("internal crawl visited only %d routes", len(visited))
	}
}

func TestTier1SwaggerDocsMatchServedAPI(t *testing.T) {
	client := &http.Client{Timeout: 10 * time.Second}
	var document struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	response, err := client.Get(baseURL + "/api/v1/server/swagger")
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		t.Fatalf("OpenAPI endpoint returned %d", response.StatusCode)
	}
	if err := json.NewDecoder(response.Body).Decode(&document); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if len(document.Paths) == 0 {
		t.Fatal("OpenAPI endpoint has no documented paths")
	}
	swaggerRequest, err := http.NewRequest(http.MethodGet, baseURL+"/server/docs/swagger", nil)
	if err != nil {
		t.Fatal(err)
	}
	swaggerRequest.Header.Set("Accept", "text/html")
	response, err = client.Do(swaggerRequest)
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("Swagger page returned %d", response.StatusCode)
	}
	operationCount := 0
	for _, methods := range document.Paths {
		for _, method := range []string{"get", "head", "post", "put", "patch", "delete", "options"} {
			if _, ok := methods[method]; ok {
				operationCount++
			}
		}
	}
	if operationCount == 0 {
		t.Fatal("OpenAPI endpoint contains no operations")
	}
	if !bytes.Contains(page, []byte(`data-swagger-ui`)) || !bytes.Contains(page, []byte(`data-spec="/api/v1/server/swagger"`)) || !bytes.Contains(page, []byte(`href="/api/v1/server/swagger"`)) || !bytes.Contains(page, []byte(`/static/js/app.js`)) || !bytes.Contains(page, []byte(`/static/js/docs-swagger.js`)) {
		t.Fatal("Swagger page does not mount the interactive UI with a plain OpenAPI fallback")
	}
	graphqlRequest, err := http.NewRequest(http.MethodGet, baseURL+"/server/docs/graphql", nil)
	if err != nil {
		t.Fatal(err)
	}
	graphqlRequest.Header.Set("Accept", "text/html")
	graphql, err := client.Do(graphqlRequest)
	if err != nil {
		t.Fatal(err)
	}
	graphqlPage, err := io.ReadAll(graphql.Body)
	graphql.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if graphql.StatusCode != http.StatusOK || !bytes.Contains(graphqlPage, []byte("/api/v1/server/graphql")) || !bytes.Contains(graphqlPage, []byte("data-graphiql")) || !bytes.Contains(graphqlPage, []byte("/static/js/app.js")) || !bytes.Contains(graphqlPage, []byte("/static/js/docs-graphiql.js")) {
		t.Fatalf("GraphiQL page does not identify the served GraphQL endpoint (status %d)", graphql.StatusCode)
	}
}

func TestTier2NoJavaScriptSearchAndGenerationForms(t *testing.T) {
	ctx, cancel := browserContext(t, true)
	defer cancel()
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/generate")); err != nil {
		captureFailure(t, ctx)
		t.Fatal(err)
	}
	var html string
	if err := chromedp.Run(ctx, chromedp.OuterHTML("html", &html)); err != nil {
		captureFailure(t, ctx)
		t.Fatal(err)
	}
	if !strings.Contains(html, `action="/generate"`) || !strings.Contains(html, `name="csrf_token"`) {
		t.Fatalf("server-rendered generator form missing POST/CSRF controls: %s", html)
	}
	if strings.Contains(html, `id="cookie-consent"`) {
		consent := fmt.Sprintf(`{"essential":true,"timestamp":%d}`, time.Now().Unix())
		if err := chromedp.Run(ctx, network.SetCookie("cookie_consent", url.PathEscape(consent)).WithURL(browserBaseURL).WithPath("/")); err != nil {
			captureFailure(t, ctx)
			t.Fatalf("set consent precondition for no-JavaScript form test: %v", err)
		}
		if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/generate")); err != nil {
			captureFailure(t, ctx)
			t.Fatal(err)
		}
		var consentedHTML string
		if err := chromedp.Run(ctx, chromedp.OuterHTML("html", &consentedHTML)); err != nil || strings.Contains(consentedHTML, `id="cookie-consent"`) {
			captureFailure(t, ctx)
			t.Fatalf("consent cookie did not dismiss the no-JavaScript banner: %v", err)
		}
	}
	if err := runActions(ctx,
		chromedp.SetValue("#word-count", "4"),
		chromedp.SetValue("#separator", "-"),
		chromedp.Click(`main form[action="/generate"] button[type="submit"]`),
		chromedp.WaitVisible(".result-card"),
	); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("no-JavaScript generation form failed: %v", err)
	}
	var generated string
	if err := chromedp.Run(ctx, chromedp.Text(".result-card", &generated)); err != nil {
		t.Fatal(err)
	}
	if strings.Count(strings.TrimSpace(strings.Split(generated, " bits")[0]), "-") < 3 {
		t.Fatalf("expected a four-word hyphen-separated passphrase, got %q", generated)
	}
	if err := runActions(ctx,
		chromedp.Navigate(browserBaseURL+"/"),
		chromedp.SetValue("#word-count", "3"),
		chromedp.Click(`main form[action="/"] button[type="submit"]`),
		chromedp.WaitVisible(".result-card"),
	); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("homepage no-JavaScript generation form failed: %v", err)
	}
	var homepageHTML string
	if err := chromedp.Run(ctx, chromedp.OuterHTML("main", &homepageHTML)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(homepageHTML, `class="section-card stack" id="homepage-section-word-tools"`) || strings.Contains(homepageHTML, `homepage-section-title-word-tools`) {
		t.Fatalf("homepage generator was wrapped in a section card or heading: %s", homepageHTML)
	}
	if err := runActions(ctx,
		chromedp.Navigate(browserBaseURL+"/search"),
		chromedp.SetValue("#query", "entail"),
		chromedp.Click(`main form[action="/search"] button[type="submit"]`),
		chromedp.WaitVisible(".words-results-grid"),
	); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("no-JavaScript search form failed: %v", err)
	}
	var results string
	if err := chromedp.Run(ctx, chromedp.Text("main", &results)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(results, "entail") {
		t.Fatalf("no-JavaScript search omitted the matching word: %q", results)
	}
}

func TestSubmitButtonBusyStateBlocksDuplicatesAndResetsFromBFCache(t *testing.T) {
	ctx, cancel := browserContext(t, false)
	defer cancel()
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/generate"), chromedp.WaitReady("body")); err != nil {
		captureFailure(t, ctx)
		t.Fatal(err)
	}
	var state struct {
		LoadingText string `json:"loadingText"`
		FirstBlocked bool   `json:"firstBlocked"`
		Busy         string `json:"busy"`
		AriaDisabled string `json:"ariaDisabled"`
		Text         string `json:"text"`
		Width        string `json:"width"`
		SecondBlocked bool  `json:"secondBlocked"`
		DuplicateText string `json:"duplicateText"`
		ResetBusy    string `json:"resetBusy"`
		ResetText    string `json:"resetText"`
		Spinner      string `json:"spinner"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
	  const form = document.querySelector('main form[action="/generate"]');
	  const button = form?.querySelector('button[type="submit"]');
	  if (!form || !button) return {};
	  form.addEventListener('submit', (event) => event.preventDefault());
	  const submit = () => {
	    const event = new SubmitEvent('submit', {bubbles: true, cancelable: true, submitter: button});
	    form.dispatchEvent(event);
	    return event.defaultPrevented;
	  };
	  const firstBlocked = submit();
	  const snapshot = {
	    loadingText: button.dataset.loadingText || '',
	    firstBlocked,
	    busy: button.getAttribute('aria-busy') || '',
	    ariaDisabled: button.getAttribute('aria-disabled') || '',
	    text: button.textContent.trim(),
	    width: button.style.width,
	    secondBlocked: submit(),
	    duplicateText: button.textContent.trim(),
	    spinner: getComputedStyle(button, '::before').content,
	  };
	  window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}));
	  snapshot.resetBusy = button.getAttribute('aria-busy') || '';
	  snapshot.resetText = button.textContent.trim();
	  return snapshot;
	})()`, &state)); err != nil {
		captureFailure(t, ctx)
		t.Fatal(err)
	}
	if state.LoadingText == "" || !state.FirstBlocked || state.Busy != "true" || state.AriaDisabled != "true" || state.Text != state.LoadingText || state.Width == "" || !state.SecondBlocked || state.DuplicateText != state.LoadingText || state.Spinner == "none" || state.Spinner == "normal" || state.ResetBusy != "" || state.ResetText != "Generate" {
		t.Fatalf("submit button state does not follow AI.md Submit Button Behavior: %+v", state)
	}
}

func TestTier3FullBrowserThemeResponsiveAssetsAndConsole(t *testing.T) {
	ctx, cancel := browserContext(t, false)
	defer cancel()
	var (
		mu          sync.Mutex
		consoleErrs []string
	)
	chromedp.ListenTarget(ctx, func(event any) {
		if entry, ok := event.(*cdlog.EventEntryAdded); ok && entry.Entry.Level == "error" {
			mu.Lock()
			consoleErrs = append(consoleErrs, entry.Entry.Text)
			mu.Unlock()
		}
	})
	if err := runActions(ctx, network.ClearBrowserCookies(), cdlog.Enable(), chromedp.Navigate(browserBaseURL+"/")); err != nil {
		captureFailure(t, ctx)
		t.Fatal(err)
	}
	var consentBannerVisible bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('#cookie-consent') !== null`, &consentBannerVisible)); err != nil || !consentBannerVisible {
		captureFailure(t, ctx)
		t.Fatalf("first-visit consent banner was not rendered: %v", err)
	}
	if err := runActions(ctx,
		chromedp.Click(`[data-action="cookie-preferences"]`),
		chromedp.Poll(`document.querySelector('#cookie-preferences-modal')?.open === true`, nil),
		chromedp.Evaluate(`document.querySelector('#cookie-preferences-modal input[name="consent_preferences"]').checked = true`, nil),
		chromedp.Click(`#cookie-preferences-modal button[type="submit"]`),
		chromedp.Poll(`document.querySelector('#cookie-consent') === null`, nil),
	); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("granular consent dialog did not save and dismiss the banner: %v", err)
	}
	var savedConsent string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`decodeURIComponent(document.cookie.split('; ').find((cookie) => cookie.startsWith('cookie_consent='))?.split('=').slice(1).join('=') || '')`, &savedConsent)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(savedConsent, `"preferences":true`) || !strings.Contains(savedConsent, `"analytics":false`) {
		t.Fatalf("granular consent cookie = %q", savedConsent)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/")); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("reload after accepting preference cookies: %v", err)
	}
	if err := runActions(ctx,
		chromedp.Navigate(browserBaseURL+"/server/docs/swagger"),
		chromedp.Poll(`document.querySelector('#swagger-ui .opblock-tag') !== null`, nil),
		chromedp.Click("#swagger-ui .opblock-tag"),
		chromedp.Poll(`document.querySelector('#swagger-ui .opblock') !== null`, nil),
	); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("Swagger UI did not render operations from the served OpenAPI document: %v", err)
	}
	var swaggerText string
	var swaggerPaths string
	if err := chromedp.Run(ctx,
		chromedp.Text("#swagger-ui", &swaggerText),
		chromedp.Evaluate(`JSON.stringify([...document.querySelectorAll("#swagger-ui .opblock-summary-path")].map((element) => ({text: element.textContent, html: element.outerHTML})))`, &swaggerPaths),
	); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(swaggerPaths, "/count") {
		t.Fatalf("Swagger UI did not show the API operation paths: text=%q paths=%s", swaggerText, swaggerPaths)
	}
	if err := runActions(ctx,
		chromedp.Navigate(browserBaseURL+"/server/docs/graphql?theme=dark"),
		chromedp.Poll(`document.querySelector('#graphiql .graphiql-container') !== null`, nil),
		chromedp.Poll(`document.querySelector('#graphiql .graphiql-query-editor .monaco-editor.vs-dark') !== null`, nil),
	); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("GraphiQL did not mount its interactive editor: %v", err)
	}
	var graphiqlHTML string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('#graphiql').innerHTML.slice(0, 5000)`, &graphiqlHTML)); err != nil {
		t.Fatal(err)
	}
	var graphiqlReady bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('#graphiql .graphiql-query-editor .monaco-editor') !== null`, &graphiqlReady)); err != nil || !graphiqlReady {
		captureFailure(t, ctx)
		mu.Lock()
		console := strings.Join(consoleErrs, "; ")
		mu.Unlock()
		t.Fatalf("GraphiQL editor did not render Monaco: ready=%t err=%v console=%s html=%s", graphiqlReady, err, console, graphiqlHTML)
	}
	var darkEditorBackground string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`getComputedStyle(document.querySelector('#graphiql .monaco-editor .monaco-editor-background')).backgroundColor`, &darkEditorBackground)); err != nil {
		t.Fatal(err)
	}
	if err := runActions(ctx,
		chromedp.Navigate(browserBaseURL+"/server/docs/graphql?theme=light"),
		chromedp.Poll(`document.querySelector('#graphiql .graphiql-container') !== null && document.body.classList.contains('graphiql-light')`, nil),
	); err != nil {
		captureFailure(t, ctx)
		var themeState string
		_ = chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({url: location.href, theme: document.documentElement.dataset.theme, bodyClass: document.body.className, mount: document.querySelector('#graphiql')?.innerText?.slice(0, 300), container: !!document.querySelector('#graphiql .graphiql-container')})`, &themeState))
		mu.Lock()
		console := strings.Join(consoleErrs, "; ")
		mu.Unlock()
		t.Fatalf("GraphiQL editor did not switch to the light project theme: %v state=%s console=%s", err, themeState, console)
	}
	var lightEditorBackground string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`getComputedStyle(document.querySelector('#graphiql .monaco-editor .monaco-editor-background')).backgroundColor`, &lightEditorBackground)); err != nil {
		t.Fatal(err)
	}
	if lightEditorBackground == darkEditorBackground {
		var editorThemeState string
		_ = chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({bodyClass: document.body.className, editorClass: document.querySelector('#graphiql .monaco-editor')?.className, editorStyle: document.querySelector('#graphiql .monaco-editor')?.getAttribute('style'), background: getComputedStyle(document.querySelector('#graphiql .monaco-editor .monaco-editor-background')).backgroundColor})`, &editorThemeState))
		t.Fatalf("GraphiQL Monaco theme did not change with the page preference: dark=%q light=%q state=%s", darkEditorBackground, lightEditorBackground, editorThemeState)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/?theme=dark")); err != nil {
		t.Fatal(err)
	}
	var darkBackground, lightBackground string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`getComputedStyle(document.documentElement).getPropertyValue('--color-bg-primary').trim()`, &darkBackground)); err != nil {
		t.Fatal(err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/?theme=light")); err != nil {
		captureFailure(t, ctx)
		t.Fatal(err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`getComputedStyle(document.documentElement).getPropertyValue('--color-bg-primary').trim()`, &lightBackground)); err != nil {
		captureFailure(t, ctx)
		t.Fatal(err)
	}
	if darkBackground == "" || lightBackground == "" || darkBackground == lightBackground {
		t.Fatalf("theme CSS variables did not change: dark=%q light=%q", darkBackground, lightBackground)
	}
	if err := runActions(ctx,
		chromedp.Navigate(browserBaseURL+"/?theme=dark"),
		chromedp.Evaluate(`const form = document.querySelector('.theme-toggle-form'); form.addEventListener('submit', (event) => event.preventDefault(), { once: true }); form.requestSubmit()`, nil),
		chromedp.Poll(`document.documentElement.classList.contains('theme-light') && document.cookie.includes('theme=dark')`, nil),
	); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("theme toggle did not preview the next theme without changing its cookie: %v", err)
	}
	if err := runActions(ctx,
		chromedp.Navigate(browserBaseURL+"/?theme=light"),
		chromedp.Evaluate(`const form = document.querySelector('.theme-toggle-form'); form.addEventListener('submit', (event) => event.preventDefault(), { once: true }); form.requestSubmit()`, nil),
		chromedp.Poll(`document.documentElement.classList.contains('theme-auto') && document.cookie.includes('theme=light')`, nil),
	); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("theme toggle did not preview auto without changing its cookie: %v", err)
	}
	if err := runActions(ctx,
		emulation.SetDeviceMetricsOverride(375, 812, 1, false),
		chromedp.Navigate(browserBaseURL+"/"),
	); err != nil {
		t.Fatal(err)
	}
	var overflows bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.scrollWidth > window.innerWidth`, &overflows)); err != nil {
		t.Fatal(err)
	}
	if overflows {
		t.Fatal("375px viewport has horizontal document overflow")
	}
	var menuOpened bool
	if err := runActions(ctx,
		chromedp.Focus("#nav-toggle"),
		chromedp.KeyEvent(" "),
		chromedp.Evaluate(`document.querySelector('#nav-toggle').checked && getComputedStyle(document.querySelector('#nav-panel')).visibility !== 'hidden'`, &menuOpened),
	); err != nil {
		t.Fatal(err)
	}
	if !menuOpened {
		t.Fatal("keyboard activation did not open the mobile navigation")
	}
	var drawerCoversViewport bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => { const r=document.querySelector('#nav-panel').getBoundingClientRect(); return Math.abs(r.top) <= 1 && Math.abs(r.bottom-innerHeight) <= 1; })()`, &drawerCoversViewport)); err != nil || !drawerCoversViewport {
		t.Fatalf("open mobile navigation does not cover the viewport: %v", err)
	}
	var desktopLinks, drawerLinks int
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelectorAll('.site-header nav a[href]').length`, &desktopLinks), chromedp.Evaluate(`document.querySelectorAll('#nav-panel a[href]').length`, &drawerLinks)); err != nil || desktopLinks == 0 || drawerLinks != desktopLinks {
		t.Fatalf("mobile drawer links = %d, desktop links = %d: %v", drawerLinks, desktopLinks, err)
	}
	if err := runActions(ctx,
		cdinput.DispatchKeyEvent(cdinput.KeyRawDown).WithKey("Escape").WithCode("Escape"),
		cdinput.DispatchKeyEvent(cdinput.KeyUp).WithKey("Escape").WithCode("Escape"),
	); err != nil {
		t.Fatal(err)
	}
	var menuClosed bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`!document.querySelector('#nav-toggle').checked`, &menuClosed)); err != nil {
		t.Fatal(err)
	}
	if !menuClosed {
		t.Fatal("Escape did not close the mobile navigation")
	}
	var foreignAssets string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`Array.from(document.querySelectorAll('link[rel="stylesheet"],script[src],link[rel="icon"]')).map((asset) => asset.href).filter((href) => href && new URL(href).origin !== location.origin).join("\n")`, &foreignAssets)); err != nil {
		t.Fatal(err)
	}
	if foreignAssets != "" {
		t.Fatalf("page references assets outside the hermetic E2E origin: %s", foreignAssets)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/search?q=entail")); err != nil {
		captureFailure(t, ctx)
		t.Fatal(err)
	}
	var resultText string
	if err := chromedp.Run(ctx, chromedp.Text("main", &resultText)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resultText, "entail") {
		t.Fatalf("full-browser search did not render the matching word: %q", resultText)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(consoleErrs) > 0 {
		t.Fatalf("browser console errors: %s", strings.Join(consoleErrs, "; "))
	}
}

func TestTier3OfflinePublicCacheAndSynthesizedFallback(t *testing.T) {
	client := &http.Client{Timeout: 10 * time.Second}
	publicResponse, err := client.Get(baseURL + "/server/about")
	if err != nil {
		t.Fatal(err)
	}
	_ = publicResponse.Body.Close()
	if publicResponse.StatusCode != http.StatusOK || publicResponse.Header.Get("X-Offline-Cache") != "public" {
		t.Fatalf("public page eligibility = status %d, cache marker %q", publicResponse.StatusCode, publicResponse.Header.Get("X-Offline-Cache"))
	}
	privateResponse, err := client.Get(baseURL + "/server/preferences/tokens")
	if err != nil {
		t.Fatal(err)
	}
	_ = privateResponse.Body.Close()
	if privateResponse.StatusCode != http.StatusOK || privateResponse.Header.Get("X-Offline-Cache") != "" {
		t.Fatalf("token page eligibility = status %d, cache marker %q", privateResponse.StatusCode, privateResponse.Header.Get("X-Offline-Cache"))
	}

	ctx, cancel := browserContext(t, false)
	defer cancel()
	if err := runActions(ctx, network.ClearBrowserCookies(), chromedp.Navigate(browserBaseURL+"/server/about")); err != nil {
		t.Fatal(err)
	}
	var secureContext, serviceWorkerAvailable, cacheAvailable bool
	if err := chromedp.Run(ctx,
		chromedp.Evaluate(`window.isSecureContext`, &secureContext),
		chromedp.Evaluate(`'serviceWorker' in navigator`, &serviceWorkerAvailable),
		chromedp.Evaluate(`'caches' in window`, &cacheAvailable),
	); err != nil {
		t.Fatal(err)
	}
	if !secureContext || !serviceWorkerAvailable || !cacheAvailable {
		t.Fatalf("PWA APIs unavailable on E2E origin: secure=%t service-worker=%t cache=%t", secureContext, serviceWorkerAvailable, cacheAvailable)
	}
	var registration struct {
		URL           string   `json:"url"`
		Title         string   `json:"title"`
		Controller    string   `json:"controller"`
		Caches        []string `json:"caches"`
		Registrations []struct {
			Scope      string `json:"scope"`
			Active     string `json:"active"`
			Installing string `json:"installing"`
			Waiting    string `json:"waiting"`
		} `json:"registrations"`
	}
	if err := runActions(ctx, chromedp.Sleep(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const registrations = await navigator.serviceWorker.getRegistrations();
		return {
			url: location.href,
			title: document.title,
			controller: navigator.serviceWorker.controller?.state || '',
			caches: await caches.keys(),
			registrations: registrations.map((registration) => ({
				scope: registration.scope,
				active: registration.active?.state || '',
				installing: registration.installing?.state || '',
				waiting: registration.waiting?.state || '',
			})),
		};
	})()`, &registration)
	})); err != nil {
		t.Fatalf("inspect service worker registration: %v", err)
	}
	if len(registration.Registrations) == 0 {
		var attempt struct {
			Registered bool   `json:"registered"`
			Scope      string `json:"scope"`
			Error      string `json:"error"`
		}
		if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
			return evaluatePromise(ctx, `(async () => {
				try {
					const result = await navigator.serviceWorker.register('/sw.js', {scope: '/'});
					return {registered: true, scope: result.scope, error: ''};
				} catch (error) {
					return {registered: false, scope: '', error: error.name + ': ' + error.message};
				}
			})()`, &attempt)
		})); err != nil {
			t.Fatalf("diagnose service worker registration: %v", err)
		}
		t.Fatalf("app did not register its service worker; state=%#v manual registration=%#v", registration, attempt)
	}
	if len(registration.Registrations) != 1 || registration.Registrations[0].Scope != browserBaseURL+"/" || registration.Registrations[0].Active != "activated" {
		t.Fatalf("service worker did not activate on the secure E2E origin: %#v", registration)
	}
	if registration.Controller != "activated" {
		if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about"), chromedp.Poll(`navigator.serviceWorker.controller !== null`, nil)); err != nil {
			t.Fatalf("service worker did not control the page: %v", err)
		}
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about")); err != nil {
		t.Fatalf("reload public page through service worker: %v", err)
	}
	var publicCache struct {
		URL           string `json:"url"`
		Vary          string `json:"vary"`
		Variant       string `json:"variant"`
		StoredVariant string `json:"storedVariant"`
	}
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const deadline = Date.now() + 5000;
		while (Date.now() < deadline) {
			for (const name of await caches.keys()) {
				if (!name.startsWith('wordlist-cache-')) continue;
				const cache = await caches.open(name);
				for (const request of await cache.keys()) {
					if (!new URL(request.url).pathname.startsWith('/__offline/')) continue;
					if (!new URL(request.url).pathname.endsWith('/server/about')) continue;
					const response = await cache.match(request);
					const variant = response?.headers.get('X-Offline-Variant') || '';
					const storedVariant = await (await cache.match('/__offline/current-variant'))?.text() || '';
					if (variant && variant === storedVariant) return {url: request.url, vary: response?.headers.get('Vary') || '', variant, storedVariant};
				}
			}
			await new Promise((resolve) => setTimeout(resolve, 25));
		}
		return {url: '', vary: '', variant: '', storedVariant: ''};
	})()`, &publicCache)
	})); err != nil || publicCache.URL == "" {
		t.Fatalf("public page was not cached: entry=%#v error=%v", publicCache, err)
	}
	if !strings.Contains(publicCache.URL, "/__offline/"+publicCache.Variant+"/server/about") || publicCache.Variant == "" || publicCache.StoredVariant != publicCache.Variant || !strings.Contains(strings.ToLower(publicCache.Vary), "cookie") || !strings.Contains(strings.ToLower(publicCache.Vary), "accept-language") {
		t.Fatalf("public cache entry does not preserve its request variant: %#v", publicCache)
	}
	const ownerCookie = "wordList_owner_token_qwhzkfta"
	if err := chromedp.Run(ctx, network.SetCookie(ownerCookie, "owner-token").WithURL(browserBaseURL).WithPath("/")); err != nil {
		t.Fatalf("set owner cookie for private-page transition: %v", err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about")); err != nil {
		t.Fatalf("reload public route with owner state: %v", err)
	}
	var publicCopyRemains bool
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		for (const name of await caches.keys()) {
			if (!name.startsWith('wordlist-cache-')) continue;
			for (const request of await (await caches.open(name)).keys()) {
				if (new URL(request.url).pathname.startsWith('/__offline/') && new URL(request.url).pathname.endsWith('/server/about')) return true;
			}
		}
		return false;
	})()`, &publicCopyRemains)
	})); err != nil || publicCopyRemains {
		t.Fatalf("public cache copy survived a response with private owner state: remains=%t error=%v", publicCopyRemains, err)
	}
	if err := chromedp.Run(ctx, network.DeleteCookies(ownerCookie).WithURL(browserBaseURL)); err != nil {
		t.Fatalf("remove owner cookie after private-page transition: %v", err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about")); err != nil {
		t.Fatalf("restore public page cache after removing owner cookie: %v", err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/preferences/tokens")); err != nil {
		t.Fatal(err)
	}
	var privatePageCached bool
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		for (const name of await caches.keys()) {
			if (!name.startsWith('wordlist-cache-')) continue;
			for (const request of await (await caches.open(name)).keys()) {
				if (new URL(request.url).pathname.startsWith('/__offline/') && new URL(request.url).pathname.endsWith('/server/preferences/tokens')) return true;
			}
		}
		return false;
	})()`, &privatePageCached)
	})); err != nil || privatePageCached {
		t.Fatalf("private token page entered the public-page cache: cached=%t error=%v", privatePageCached, err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about")); err != nil {
		t.Fatal(err)
	}
	var cacheLimitResult struct {
		Status          int    `json:"status"`
		SeedURL         string `json:"seedURL"`
		SeedRemains     bool   `json:"seedRemains"`
		TotalCacheBytes int64  `json:"totalCacheBytes"`
		RuntimeCSSURL   string `json:"runtimeCSSURL"`
	}
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const cacheName = (await caches.keys()).find((name) => name.startsWith('wordlist-cache-'));
		if (!cacheName) return {status: 0, seedURL: '', seedRemains: true, totalCacheBytes: -1, runtimeCSSURL: ''};
		const cache = await caches.open(cacheName);
		const seed = (await cache.keys()).find((request) => request.url.includes('/static/icons/icon-192.png'));
		if (!seed) return {status: 0, seedURL: '', seedRemains: true, totalCacheBytes: -1, runtimeCSSURL: ''};
		const storedSeed = await cache.match(seed);
		const seedHeaders = new Headers(storedSeed.headers);
		seedHeaders.set('X-Wordlist-Cache-Size', String(50 * 1024 * 1024));
		seedHeaders.set('X-Wordlist-Cache-Stored-At', String(Date.now() - 1000));
		await cache.put(seed, new Response(await storedSeed.arrayBuffer(), {status: storedSeed.status, statusText: storedSeed.statusText, headers: seedHeaders}));
		const runtimeCSSURL = new URL('/static/css/common.css?offline-cache-limit=1', location.origin).toString();
		const probe = await fetch(runtimeCSSURL);
		const seedRemains = Boolean(await cache.match(seed));
		let totalCacheBytes = 0;
		for (const request of await cache.keys()) {
			const response = await cache.match(request);
			totalCacheBytes += Number(response?.headers.get('X-Wordlist-Cache-Size') || 0);
		}
		return {status: probe.status, seedURL: seed.url, seedRemains, totalCacheBytes, runtimeCSSURL};
	})()`, &cacheLimitResult)
	})); err != nil {
		t.Fatalf("exercise cache size limit: %v", err)
	}
	if cacheLimitResult.Status != http.StatusOK || cacheLimitResult.SeedURL == "" || cacheLimitResult.SeedRemains || cacheLimitResult.TotalCacheBytes > 50*1024*1024 {
		t.Fatalf("cache size limit was not enforced: %#v", cacheLimitResult)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about")); err != nil {
		t.Fatalf("reload public page after cache eviction: %v", err)
	}
	var staleStaticResult struct {
		Status int    `json:"status"`
		URL    string `json:"url"`
	}
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const cacheName = (await caches.keys()).find((name) => name.startsWith('wordlist-cache-'));
		if (!cacheName) return {status: 0, url: ''};
		const cache = await caches.open(cacheName);
		const url = new URL('/static/css/common.css?offline-stale-e2e=1', location.origin).toString();
		const response = await fetch(url);
		const request = new Request(url);
		const cached = await cache.match(request);
		if (!cached) return {status: response.status, url: ''};
		const headers = new Headers(cached.headers);
		headers.set('X-Wordlist-Cache-Stored-At', String(Date.now() - 8 * 24 * 60 * 60 * 1000));
		await cache.put(request, new Response(await cached.arrayBuffer(), {status: cached.status, statusText: cached.statusText, headers}));
		return {status: response.status, url};
	})()`, &staleStaticResult)
	})); err != nil || staleStaticResult.Status != http.StatusOK || staleStaticResult.URL == "" {
		t.Fatalf("seed an expired static cache entry: result=%#v error=%v", staleStaticResult, err)
	}
	preferenceConsent := fmt.Sprintf(`{"essential":true,"preferences":true,"timestamp":%d}`, time.Now().Unix())
	if err := chromedp.Run(ctx,
		network.SetCookie("cookie_consent", url.PathEscape(preferenceConsent)).WithURL(browserBaseURL).WithPath("/"),
		network.SetCookie("lang", "fr").WithURL(browserBaseURL).WithPath("/"),
	); err != nil {
		t.Fatalf("set French language and preference consent before offline fallback check: %v", err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about?lang=fr")); err != nil {
		t.Fatalf("load French page strings before going offline: %v", err)
	}
	var frenchOfflineStrings struct {
		Lang         string   `json:"lang"`
		Dir          string   `json:"dir"`
		Title        string   `json:"title"`
		Heading      string   `json:"heading"`
		Message      string   `json:"message"`
		Reload       string   `json:"reload"`
		PageLanguage string   `json:"pageLanguage"`
		CacheURL     string   `json:"cacheURL"`
		CacheKeys    []string `json:"cacheKeys"`
	}
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const cache = await caches.open('wordlist-offline-strings');
		const baseURL = document.querySelector('meta[name="baseurl"]')?.content || '';
		const stringsURL = new URL(baseURL + '/offline-strings.json', location.origin).toString();
		let strings = null;
		const deadline = Date.now() + 5000;
		while (strings?.lang !== 'fr' && Date.now() < deadline) {
			const response = await cache.match(stringsURL);
			if (response) {
				const candidate = await response.json();
				if (candidate.lang === 'fr') strings = candidate;
			}
			if (strings?.lang !== 'fr') await new Promise((resolve) => setTimeout(resolve, 50));
		}
		if (!strings) return {lang: '', dir: '', title: '', heading: '', message: '', reload: '', pageLanguage: document.documentElement.lang, cacheURL: stringsURL, cacheKeys: (await cache.keys()).map((request) => request.url)};
		return strings;
	})()`, &frenchOfflineStrings)
	})); err != nil || frenchOfflineStrings.Lang != "fr" || frenchOfflineStrings.Heading == "" {
		t.Fatalf("French offline strings were not cached: %#v error=%v", frenchOfflineStrings, err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about")); err != nil {
		t.Fatalf("cache the queryless French page for offline navigation: %v", err)
	}
	var querylessFrenchCached bool
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const variant = document.querySelector('meta[name="offline-variant"]')?.content || '';
		const cacheName = (await caches.keys()).find((name) => name.startsWith('wordlist-cache-'));
		if (!variant || !cacheName) return false;
		const cache = await caches.open(cacheName);
		const key = new URL('/__offline/' + variant + '/server/about', location.origin).toString();
		const deadline = Date.now() + 3000;
		while (Date.now() < deadline) {
			const storedVariant = await (await cache.match('/__offline/current-variant'))?.text() || '';
			if (storedVariant === variant && await cache.match(key)) return true;
			await new Promise((resolve) => setTimeout(resolve, 25));
		}
		return false;
	})()`, &querylessFrenchCached)
	})); err != nil || !querylessFrenchCached {
		t.Fatalf("queryless French page was not cached under its current variant: cached=%t error=%v", querylessFrenchCached, err)
	}
	var frenchCacheState struct {
		Current string `json:"current"`
		Entries []struct {
			URL     string `json:"url"`
			Variant string `json:"variant"`
		} `json:"entries"`
	}
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const cacheName = (await caches.keys()).find((name) => name.startsWith('wordlist-cache-'));
		if (!cacheName) return {current: '', entries: []};
		const cache = await caches.open(cacheName);
		const entries = [];
		for (const request of await cache.keys()) {
			if (!new URL(request.url).pathname.startsWith('/__offline/')) continue;
			const response = await cache.match(request);
			entries.push({url: request.url, variant: response?.headers.get('X-Offline-Variant') || ''});
		}
		return {current: await (await cache.match('/__offline/current-variant'))?.text() || '', entries};
	})()`, &frenchCacheState)
	})); err != nil {
		t.Fatalf("inspect French offline cache variants: %v", err)
	}
	if !strings.HasPrefix(frenchCacheState.Current, "dark.fr.") {
		t.Fatalf("French page did not become the active offline variant: %#v", frenchCacheState)
	}
	var staleVariantRejected bool
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const cacheName = (await caches.keys()).find((name) => name.startsWith('wordlist-cache-'));
		if (!cacheName || !navigator.serviceWorker.controller) return false;
		const cache = await caches.open(cacheName);
		const current = await (await cache.match('/__offline/current-variant'))?.text() || '';
		const stale = [];
		for (const request of await cache.keys()) {
			const url = new URL(request.url);
			const response = await cache.match(request);
			const variant = response?.headers.get('X-Offline-Variant') || '';
			if (url.pathname.endsWith('/server/about') && variant && variant !== current) stale.push(variant);
		}
		if (!stale.length) return false;
		navigator.serviceWorker.controller.postMessage({type: 'OFFLINE_VARIANT', variant: stale[0], loadedAt: 0});
		await new Promise((resolve) => setTimeout(resolve, 75));
		return (await (await cache.match('/__offline/current-variant'))?.text() || '') === current;
	})()`, &staleVariantRejected)
	})); err != nil || !staleVariantRejected {
		t.Fatalf("a delayed message replaced the current French offline variant: rejected=%t error=%v", staleVariantRejected, err)
	}
	if err := setBrowserOffline(ctx, true); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = setBrowserOffline(ctx, false) }()
	workerCancel, err := setServiceWorkerOffline(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer workerCancel()
	var online bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`navigator.onLine`, &online)); err != nil || online {
		t.Fatalf("browser did not enter offline mode: online=%t error=%v", online, err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about")); err != nil {
		t.Fatalf("cached public page failed offline: %v", err)
	}
	var cachedPage bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('meta[name="offline-variant"]') !== null && document.querySelector('main h1.page-title') !== null`, &cachedPage)); err != nil || !cachedPage {
		t.Fatalf("offline navigation did not return the cached public page: found=%t error=%v", cachedPage, err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about?lang=fr")); err != nil {
		t.Fatalf("offline navigation did not return the cached French public page: %v", err)
	}
	var frenchCachedPage bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.lang === 'fr' && document.querySelector('meta[name="offline-variant"]') !== null && document.querySelector('main h1.page-title') !== null`, &frenchCachedPage)); err != nil || !frenchCachedPage {
		t.Fatalf("offline French navigation did not return the cached French public page: found=%t error=%v", frenchCachedPage, err)
	}
	var frenchStringsStored bool
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const cache = await caches.open('wordlist-offline-strings');
		const baseURL = document.querySelector('meta[name="baseurl"]')?.content || '';
		const response = await cache.match(new URL(baseURL + '/offline-strings.json', location.origin).toString());
		return response ? (await response.json()).lang === 'fr' : false;
	})()`, &frenchStringsStored)
	})); err != nil || !frenchStringsStored {
		t.Fatalf("cached French page did not preserve French offline strings: stored=%t error=%v", frenchStringsStored, err)
	}
	if err := chromedp.Run(ctx, network.SetCookie("lang", "fr").WithURL(browserBaseURL).WithPath("/")); err != nil {
		t.Fatalf("set alternate language for offline cache variation: %v", err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about?lang=fr&offline-e2e=uncached-language")); err != nil {
		t.Fatalf("offline navigation with an uncached language variant failed: %v", err)
	}
	var fallback struct {
		Lang       string `json:"lang"`
		Dir        string `json:"dir"`
		Title      string `json:"title"`
		Heading    string `json:"heading"`
		Message    string `json:"message"`
		Reload     string `json:"reload"`
		Stylesheet string `json:"stylesheet"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => ({lang: document.documentElement.lang, dir: document.documentElement.dir, title: document.title, heading: document.querySelector('main h1')?.textContent || '', message: document.querySelector('main p')?.textContent || '', reload: document.querySelector('main a')?.textContent || '', stylesheet: document.querySelector('link[rel="stylesheet"]')?.href || ''}))()`, &fallback)); err != nil {
		t.Fatal(err)
	}
	stylesheetURL, stylesheetErr := url.Parse(fallback.Stylesheet)
	if fallback.Lang != frenchOfflineStrings.Lang || fallback.Dir != frenchOfflineStrings.Dir || fallback.Title != frenchOfflineStrings.Title || fallback.Heading != frenchOfflineStrings.Heading || fallback.Message != frenchOfflineStrings.Message || fallback.Reload != frenchOfflineStrings.Reload || stylesheetErr != nil || stylesheetURL.Path != "/static/css/common.css" || stylesheetURL.Query().Get("v") == "" {
		t.Fatalf("French synthesized fallback strings differ from cached page strings: fallback=%#v cached=%#v", fallback, frenchOfflineStrings)
	}
	if err := chromedp.Run(ctx, network.DeleteCookies("lang").WithURL(browserBaseURL)); err != nil {
		t.Fatalf("remove alternate language after cache-variation check: %v", err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about")); err != nil {
		t.Fatalf("cached public navigation failed after restoring language: %v", err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/about?offline-e2e=uncached")); err != nil {
		t.Fatalf("uncached offline navigation failed: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Text("main h1", &fallback.Heading)); err != nil || fallback.Heading == "" {
		var currentURL string
		_ = chromedp.Run(ctx, chromedp.Evaluate(`location.href`, &currentURL))
		t.Fatalf("uncached navigation fallback = %q at %s, error %v", fallback.Heading, currentURL, err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/server/preferences/tokens")); err != nil {
		t.Fatalf("uncached private navigation failed offline: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Text("main h1", &fallback.Heading)); err != nil || fallback.Heading == "" {
		t.Fatalf("private offline navigation fallback = %q, error %v", fallback.Heading, err)
	}
	var expiredAssetStatus int
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `fetch(`+strconv.Quote(staleStaticResult.URL)+`).then((response) => response.status)`, &expiredAssetStatus)
	})); err != nil || expiredAssetStatus != http.StatusGatewayTimeout {
		t.Fatalf("expired static asset fallback = status %d, want 504 (error %v)", expiredAssetStatus, err)
	}
	var expiredAssetRemains bool
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const cacheName = (await caches.keys()).find((name) => name.startsWith('wordlist-cache-'));
		return cacheName ? Boolean(await (await caches.open(cacheName)).match(new Request(`+strconv.Quote(staleStaticResult.URL)+`))) : false;
	})()`, &expiredAssetRemains)
	})); err != nil || expiredAssetRemains {
		t.Fatalf("expired static asset remained cached after offline fallback: remains=%t error=%v", expiredAssetRemains, err)
	}
	var missingAssetStatus int
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `fetch('/static/css/missing-offline-e2e.css').then((response) => response.status)`, &missingAssetStatus)
	})); err != nil || missingAssetStatus != http.StatusGatewayTimeout {
		t.Fatalf("uncached static subresource fallback = status %d, want 504 (error %v)", missingAssetStatus, err)
	}
}

func TestTier3GraphiQLToolbarFitsMobileViewport(t *testing.T) {
	ctx, cancel := browserContext(t, false)
	defer cancel()
	if err := runActions(ctx,
		emulation.SetDeviceMetricsOverride(320, 640, 1, false),
		chromedp.Navigate(browserBaseURL+"/server/docs/graphql?theme=light&lang=ar"),
		chromedp.Poll(`document.querySelector('#graphiql .monaco-editor') !== null`, nil),
		chromedp.Poll(`document.querySelector('#graphiql button.graphiql-toolbar-button') !== null`, nil),
		chromedp.Evaluate(`new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))`, nil, awaitPromise),
	); err != nil {
		t.Fatal(err)
	}
	var toolbarDetails string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify([...document.querySelectorAll('#graphiql button.graphiql-toolbar-button')].map((element) => {
		const rect = element.getBoundingClientRect();
		const style = getComputedStyle(element);
		return {html: element.outerHTML, parent: element.parentElement?.outerHTML.slice(0, 500), rect: {x: rect.x, left: rect.left, right: rect.right, width: rect.width}, style: {position: style.position, left: style.left, marginInlineStart: style.marginInlineStart, transform: style.transform}};
	}))`, &toolbarDetails)); err != nil {
		t.Fatal(err)
	}
	var toolbar []struct {
		HTML   string `json:"html"`
		Parent string `json:"parent"`
		Rect   struct {
			Left  float64 `json:"left"`
			Right float64 `json:"right"`
		} `json:"rect"`
		Style struct {
			Position          string `json:"position"`
			Left              string `json:"left"`
			MarginInlineStart string `json:"marginInlineStart"`
			Transform         string `json:"transform"`
		} `json:"style"`
	}
	if err := json.Unmarshal([]byte(toolbarDetails), &toolbar); err != nil {
		t.Fatalf("parse GraphiQL toolbar details %q: %v", toolbarDetails, err)
	}
	if len(toolbar) == 0 {
		t.Fatal("GraphiQL toolbar did not render any toolbar buttons")
	}
	for _, button := range toolbar {
		if button.Rect.Left < -1 || button.Rect.Right > 321 {
			t.Fatalf("GraphiQL toolbar button is outside the 320 px viewport: %#v", button)
		}
	}
}

func TestTier3ServiceWorkerTimeoutAndNoWaitingUpdateReload(t *testing.T) {
	ctx, cancel := browserContext(t, false)
	defer cancel()
	if err := runActions(ctx,
		emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "display-mode", Value: "standalone"}}),
		network.ClearBrowserCookies(),
		chromedp.Navigate(browserBaseURL+"/server/about"),
		chromedp.Poll(`document.readyState === "complete"`, nil),
		chromedp.Poll(`navigator.serviceWorker.controller !== null`, nil),
	); err != nil {
		t.Fatalf("prepare a service-worker-controlled page: %v", err)
	}
	var updatePromptReady bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
		const notice = document.getElementById('update-notice');
		if (!notice || !notice.querySelector('[data-update-now]')) return false;
		sessionStorage.setItem('wordlist-e2e-update-before', String(performance.timeOrigin));
		notice.hidden = false;
		return true;
	})()`, &updatePromptReady)); err != nil || !updatePromptReady {
		t.Fatalf("prepare the no-waiting update prompt: %v", err)
	}
	var waitingWorker bool
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `navigator.serviceWorker.getRegistration().then((registration) => Boolean(registration?.waiting))`, &waitingWorker)
	})); err != nil || waitingWorker {
		t.Fatalf("expected the no-waiting update path, waiting=%t error=%v", waitingWorker, err)
	}
	clickErr := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('#update-notice [data-update-now]').click()`, nil))
	if err := chromedp.Run(ctx, chromedp.Poll(`Number(sessionStorage.getItem('wordlist-e2e-update-before')) > 0 && performance.timeOrigin > Number(sessionStorage.getItem('wordlist-e2e-update-before'))`, nil)); err != nil && !strings.Contains(err.Error(), "Inspected target navigated or closed") && !strings.Contains(err.Error(), "Cannot find context with specified id") {
		t.Fatalf("Update Now did not reload when no worker was waiting: click error=%v, poll error=%v", clickErr, err)
	}
	if err := chromedp.Run(ctx, chromedp.WaitReady("body", chromedp.ByQuery)); err != nil {
		t.Fatalf("Update Now navigation did not finish loading: click error=%v, readiness error=%v", clickErr, err)
	}
	if err := chromedp.Run(ctx, chromedp.Poll(`Number(sessionStorage.getItem('wordlist-e2e-update-before')) > 0 && performance.timeOrigin > Number(sessionStorage.getItem('wordlist-e2e-update-before'))`, nil)); err != nil {
		t.Fatalf("Update Now reload did not finish: click error=%v, poll error=%v", clickErr, err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`sessionStorage.removeItem('wordlist-e2e-update-before')`, nil)); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
		const serviceWorker = navigator.serviceWorker;
		const waiting = {
			scriptURL: new URL('/sw.js?e2e-waiting-handover=1', location.origin).href,
			postMessage(message) {
				if (message?.type !== 'SKIP_WAITING') return;
				sessionStorage.setItem('wordlist-e2e-update-message', message.type);
				setTimeout(() => serviceWorker.dispatchEvent(new Event('controllerchange')), 0);
			},
		};
		Object.defineProperty(serviceWorker, 'getRegistration', {configurable:true, value:async () => ({waiting})});
		sessionStorage.setItem('wordlist-e2e-update-before', String(performance.timeOrigin));
		return true;
	})()`, nil)); err != nil {
		t.Fatal(err)
	}
	waitingClickErr := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
		const notice = document.getElementById('update-notice');
		const button = notice?.querySelector('[data-update-now]');
		if (!notice || !button) throw new Error('update prompt is missing');
		notice.hidden = false;
		button.click();
	})()`, nil))
	if err := chromedp.Run(ctx, chromedp.Poll(`sessionStorage.getItem('wordlist-e2e-update-message') === 'SKIP_WAITING' && Number(sessionStorage.getItem('wordlist-e2e-update-before')) > 0 && performance.timeOrigin > Number(sessionStorage.getItem('wordlist-e2e-update-before'))`, nil)); err != nil && !strings.Contains(err.Error(), "Inspected target navigated or closed") && !strings.Contains(err.Error(), "Cannot find context with specified id") {
		t.Fatalf("waiting worker did not receive approval and reload: click error=%v, poll error=%v", waitingClickErr, err)
	}
	if err := chromedp.Run(ctx, chromedp.WaitReady("body", chromedp.ByQuery)); err != nil {
		t.Fatalf("waiting worker reload did not finish loading: click error=%v, readiness error=%v", waitingClickErr, err)
	}
	if err := chromedp.Run(ctx, chromedp.Poll(`sessionStorage.getItem('wordlist-e2e-update-message') === 'SKIP_WAITING' && Number(sessionStorage.getItem('wordlist-e2e-update-before')) > 0 && performance.timeOrigin > Number(sessionStorage.getItem('wordlist-e2e-update-before'))`, nil)); err != nil {
		t.Fatalf("waiting worker reload did not finish: click error=%v, poll error=%v", waitingClickErr, err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`sessionStorage.removeItem('wordlist-e2e-update-before'); sessionStorage.removeItem('wordlist-e2e-update-message')`, nil)); err != nil {
		t.Fatal(err)
	}
	if err := runActions(ctx, chromedp.Sleep(time.Second)); err != nil {
		t.Fatal(err)
	}
	workerCancel, err := setServiceWorkerNetwork(ctx, false, 10*time.Second)
	if err != nil {
		t.Fatalf("delay service-worker network requests: %v", err)
	}
	started := time.Now()
	fallbackNavigation := make(chan struct{}, 1)
	fallbackContext := make(chan struct{}, 1)
	chromedp.ListenTarget(ctx, func(event any) {
		switch event := event.(type) {
		case *cdpage.EventFrameNavigated:
			if event.Frame.ParentID != "" || !strings.Contains(event.Frame.URL, "offline-timeout-e2e=1") {
				return
			}
			select {
			case fallbackNavigation <- struct{}{}:
			default:
			}
		case *runtime.EventExecutionContextCreated:
			select {
			case fallbackContext <- struct{}{}:
			default:
			}
		}
	})
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		_, _, _, _, err := cdpage.Navigate(browserBaseURL + "/server/about?offline-timeout-e2e=1").Do(ctx)
		return err
	})); err != nil {
		workerCancel()
		t.Fatalf("start navigation with delayed service-worker requests: %v", err)
	}
	select {
	case <-fallbackNavigation:
	case <-time.After(10 * time.Second):
		workerCancel()
		t.Fatal("service-worker navigation did not reach the fallback page")
	}
	select {
	case <-fallbackContext:
	case <-time.After(10 * time.Second):
		workerCancel()
		t.Fatal("service-worker fallback did not create a document context")
	}
	var heading string
	if err := chromedp.Run(ctx, chromedp.Poll(`document.querySelector('main h1')?.textContent || ''`, &heading, chromedp.WithPollingInterval(100*time.Millisecond))); err != nil || heading != "This page could not be loaded" {
		workerCancel()
		t.Fatalf("slow navigation fallback heading = %q, want the unavailable page while the browser is online (error %v)", heading, err)
	}
	if elapsed := time.Since(started); elapsed >= 10*time.Second {
		workerCancel()
		t.Fatalf("navigation fallback took %s, beyond the shared 8-second navigation budget", elapsed)
	}
	workerCancel()
}

func TestTier3ServiceWorkerQuotaRefusesLargeStaticCache(t *testing.T) {
	ctx, cancel := browserContext(t, false)
	defer cancel()
	if err := runActions(ctx,
		network.ClearBrowserCookies(),
		chromedp.Navigate(browserBaseURL+"/server/about"),
		chromedp.Poll(`navigator.serviceWorker.controller !== null`, nil),
	); err != nil {
		t.Fatalf("prepare a service-worker-controlled page: %v", err)
	}
	quotaCancel, err := setServiceWorkerStorageEstimate(ctx, 1024, 1024)
	if err != nil {
		t.Fatalf("simulate exhausted browser storage: %v", err)
	}
	defer quotaCancel()
	var cachedBefore bool
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const name = (await caches.keys()).find((entry) => entry.startsWith('wordlist-cache-'));
		if (!name) return false;
		const cache = await caches.open(name);
		return (await cache.keys()).some((request) => new URL(request.url).pathname === '/static/vendor/swagger-ui/swagger-ui-bundle.js');
	})()`, &cachedBefore)
	})); err != nil || cachedBefore {
		t.Fatalf("large asset was already cached before quota simulation: cached=%t error=%v", cachedBefore, err)
	}
	var fetchStatus int
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `fetch('/static/vendor/swagger-ui/swagger-ui-bundle.js?e2e-quota-refusal=1').then((response) => response.status)`, &fetchStatus)
	})); err != nil || fetchStatus != http.StatusOK {
		t.Fatalf("quota simulation blocked delivery of the static asset: status=%d error=%v", fetchStatus, err)
	}
	var cachedAfter bool
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return evaluatePromise(ctx, `(async () => {
		const name = (await caches.keys()).find((entry) => entry.startsWith('wordlist-cache-'));
		if (!name) return false;
		const cache = await caches.open(name);
		return (await cache.keys()).some((request) => new URL(request.url).pathname === '/static/vendor/swagger-ui/swagger-ui-bundle.js');
	})()`, &cachedAfter)
	})); err != nil || cachedAfter {
		t.Fatalf("large asset entered cache despite exhausted quota: cached=%t error=%v", cachedAfter, err)
	}
}

func setBrowserOffline(ctx context.Context, offline bool) error {
	return chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		if err := network.Enable().Do(ctx); err != nil {
			return err
		}
		conditions := map[string]any{
			"offline":            offline,
			"latency":            0,
			"downloadThroughput": -1,
			"uploadThroughput":   -1,
		}
		if err := cdp.Execute(ctx, "Network.emulateNetworkConditions", conditions, nil); err != nil {
			return err
		}
		return network.OverrideNetworkState(offline, 0, -1, -1).Do(ctx)
	}))
}

func setServiceWorkerOffline(ctx context.Context, offline bool) (context.CancelFunc, error) {
	return setServiceWorkerNetwork(ctx, offline, 0)
}

func setServiceWorkerNetwork(ctx context.Context, offline bool, latency time.Duration) (context.CancelFunc, error) {
	targets, err := chromedp.Targets(ctx)
	if err != nil {
		return nil, err
	}
	workerURL := strings.TrimRight(browserBaseURL, "/") + "/sw.js"
	for _, info := range targets {
		if info.Type != "service_worker" || !strings.HasPrefix(info.URL, workerURL) {
			continue
		}
		workerContext, cancel := chromedp.NewContext(ctx, chromedp.WithTargetID(info.TargetID))
		err := chromedp.Run(workerContext, chromedp.ActionFunc(func(ctx context.Context) error {
			if err := network.Enable().Do(ctx); err != nil {
				return err
			}
			conditions := map[string]any{
				"offline":            offline,
				"latency":            latency.Milliseconds(),
				"downloadThroughput": -1,
				"uploadThroughput":   -1,
			}
			return cdp.Execute(ctx, "Network.emulateNetworkConditions", conditions, nil)
		}))
		if err != nil {
			cancel()
			return nil, fmt.Errorf("set service worker network state: %w", err)
		}
		return cancel, nil
	}
	return nil, fmt.Errorf("service worker DevTools target %q was not found", workerURL)
}

func setServiceWorkerStorageEstimate(ctx context.Context, usage, quota int64) (context.CancelFunc, error) {
	targets, err := chromedp.Targets(ctx)
	if err != nil {
		return nil, err
	}
	workerURL := strings.TrimRight(browserBaseURL, "/") + "/sw.js"
	for _, info := range targets {
		if info.Type != "service_worker" || !strings.HasPrefix(info.URL, workerURL) {
			continue
		}
		workerContext, cancel := chromedp.NewContext(ctx, chromedp.WithTargetID(info.TargetID))
		err := chromedp.Run(workerContext, chromedp.ActionFunc(func(ctx context.Context) error {
			var replaced bool
			return evaluatePromise(ctx, `(() => {
			if (!navigator.storage) return false;
			Object.defineProperty(navigator.storage, 'estimate', {configurable: true, value: async () => ({usage: `+strconv.FormatInt(usage, 10)+`, quota: `+strconv.FormatInt(quota, 10)+`})});
			return true;
		})()`, &replaced)
		}))
		if err != nil {
			cancel()
			return nil, fmt.Errorf("override service worker storage estimate: %w", err)
		}
		return cancel, nil
	}
	return nil, fmt.Errorf("service worker DevTools target %q was not found", workerURL)
}

func TestTier3PWAInstallGuidanceAndPrompt(t *testing.T) {
	t.Run("static help guidance and browser prompt", func(t *testing.T) {
		ctx, cancel := browserContext(t, false)
		defer cancel()
		if err := chromedp.Run(ctx, chromedp.Navigate(browserBaseURL+"/")); err != nil {
			t.Fatal(err)
		}
		var absent bool
		if err := chromedp.Run(ctx, chromedp.Evaluate(`!document.querySelector('#install, [data-install-action]')`, &absent)); err != nil || !absent {
			t.Fatalf("home page must not contain install instructions or controls: absent=%t err=%v", absent, err)
		}
		if err := runActions(ctx,
			chromedp.Navigate(browserBaseURL+"/server/help#install"),
			chromedp.Poll(`document.readyState === "complete" && document.querySelector('script[src*="/static/js/app.js"]') !== null`, nil),
		); err != nil {
			t.Fatal(err)
		}
		var staticGuide struct {
			Text   string `json:"text"`
			Hidden bool   `json:"hidden"`
		}
		if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => { const section=document.getElementById('install'); const button=section?.querySelector('[data-install-action]'); return {text:section?.innerText || '', hidden:button?.hidden ?? false}; })()`, &staticGuide)); err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{"Chrome and Edge", "Safari on iPhone or iPad", "Safari on macOS", "Firefox on Android", "Firefox on desktop", "no store, account, or extra permission"} {
			if !strings.Contains(staticGuide.Text, expected) {
				t.Errorf("static installation guidance omits %q", expected)
			}
		}
		if !staticGuide.Hidden {
			t.Fatal("install action must be hidden until beforeinstallprompt fires")
		}
		var prevented bool
		if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => { window.__pwaPromptCalled = false; const event = new Event('beforeinstallprompt', {cancelable:true}); event.prompt = async () => { window.__pwaPromptCalled = true; }; event.userChoice = Promise.resolve({outcome:'accepted'}); window.dispatchEvent(event); return event.defaultPrevented; })()`, &prevented)); err != nil || !prevented {
			t.Fatalf("browser install prompt was not captured: prevented=%t err=%v", prevented, err)
		}
		if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('[data-install-action]').click()`, nil)); err != nil {
			t.Fatalf("activate custom install button: %v", err)
		}
		var result struct {
			PromptCalled bool `json:"prompt_called"`
			ButtonHidden bool `json:"button_hidden"`
		}
		if err := chromedp.Run(ctx, chromedp.Evaluate(`new Promise((resolve) => setTimeout(() => resolve({prompt_called:window.__pwaPromptCalled,button_hidden:document.querySelector('[data-install-action]').hidden}), 0))`, &result, awaitPromise)); err != nil {
			t.Fatal(err)
		}
		if !result.PromptCalled || !result.ButtonHidden {
			t.Fatalf("install action state = %+v", result)
		}
	})

	t.Run("iOS receives the same static instructions", func(t *testing.T) {
		ctx, cancel := browserContext(t, false)
		defer cancel()
		if err := runActions(ctx, emulation.SetUserAgentOverride("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"), chromedp.Navigate(browserBaseURL+"/server/help#install")); err != nil {
			t.Fatal(err)
		}
		var instructions string
		if err := chromedp.Run(ctx, chromedp.Evaluate(`document.getElementById('install').innerText`, &instructions)); err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{"Safari on iPhone or iPad", "Share", "Add to Home Screen"} {
			if !strings.Contains(instructions, expected) {
				t.Errorf("iOS instructions omit %q: %q", expected, instructions)
			}
		}
		var buttonHidden bool
		if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('[data-install-action]').hidden`, &buttonHidden)); err != nil || !buttonHidden {
			t.Fatalf("unsupported browser should rely on static steps: button hidden=%t err=%v", buttonHidden, err)
		}
	})
}

func TestTier3RegisteredPageLayoutAndAccessibilityMatrix(t *testing.T) {
	paths := []string{"/", "/generate", "/search?q=entail", "/server/about", "/server/help", "/server/privacy", "/server/terms", "/server/contact", "/server/dpo", "/server/security", "/server/security/policy", "/server/security/thanks", "/server/preferences", "/server/healthz", "/server/docs/swagger", "/server/docs/graphql", "/not-a-wordlist-page"}
	hubPaths, err := registeredHubPagePaths()
	if err != nil {
		t.Fatalf("read registered hub pages: %v", err)
	}
	paths = append(paths, hubPaths...)
	viewports := [][2]int{{320, 640}, {375, 812}, {390, 844}, {639, 812}, {640, 812}, {767, 1024}, {768, 1024}, {820, 1180}, {1023, 768}, {1024, 768}, {1279, 800}, {1280, 800}, {1440, 900}, {1920, 1080}}
	ctx, cancel := browserContext(t, false)
	defer cancel()
	var consoleMu sync.Mutex
	var consoleIssues []string
	chromedp.ListenTarget(ctx, func(event any) {
		if entry, ok := event.(*cdlog.EventEntryAdded); ok && (entry.Entry.Level == "error" || entry.Entry.Level == "warning") {
			consoleMu.Lock()
			consoleIssues = append(consoleIssues, fmt.Sprint(entry.Entry.Level)+": "+entry.Entry.Text+" ("+entry.Entry.URL+")")
			consoleMu.Unlock()
		}
	})
	if err := runActions(ctx, network.ClearBrowserCookies()); err != nil {
		t.Fatal(err)
	}
	if err := runActions(ctx, cdlog.Enable()); err != nil {
		t.Fatal("enable browser console capture")
	}
	consent := fmt.Sprintf(`{"essential":true,"preferences":true,"analytics":false,"timestamp":%d}`, time.Now().Unix())
	if err := chromedp.Run(ctx, network.SetCookie("cookie_consent", url.PathEscape(consent)).WithURL(browserBaseURL).WithPath("/")); err != nil {
		t.Fatal("set consent for deterministic layout checks")
	}
	for _, path := range paths {
		path := path
		t.Run(strings.ReplaceAll(strings.Trim(path, "/?=&"), "/", "_"), func(t *testing.T) {
			consoleMu.Lock()
			consoleStart := len(consoleIssues)
			consoleMu.Unlock()
			for _, theme := range []string{"dark", "light", "auto"} {
				for _, language := range []string{"en", "ar"} {
					if err := runActions(ctx, emulation.SetDeviceMetricsOverride(int64(viewports[0][0]), int64(viewports[0][1]), 1, false)); err != nil {
						t.Fatal(err)
					}
					target := path + "?theme=" + theme + "&lang=" + language
					if strings.Contains(path, "?") {
						target = path + "&theme=" + theme + "&lang=" + language
					}
					if err := runActions(ctx, chromedp.Navigate(browserBaseURL+target)); err != nil {
						captureFailure(t, ctx)
						t.Fatalf("navigate with %s theme: %v", theme, err)
					}
					var themeClass string
					if err := chromedp.Run(ctx, chromedp.Evaluate(`Array.from(document.documentElement.classList).filter((name) => /^theme-(dark|light|auto)$/.test(name)).join(" ")`, &themeClass)); err != nil || themeClass != "theme-"+theme {
						t.Fatalf("theme %s was not applied (class %q): %v", theme, themeClass, err)
					}
					var langDir string
					if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.lang + "/" + document.documentElement.dir`, &langDir)); err != nil || langDir != language+map[string]string{"en": "/ltr", "ar": "/rtl"}[language] {
						t.Fatalf("locale %s direction = %q: %v", language, langDir, err)
					}
					var axeJSON string
					if err := chromedp.Run(ctx, chromedp.Evaluate(axeSource, nil), chromedp.Evaluate(`axe.run(document, {runOnly: {type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]}}).then((result) => JSON.stringify(result.violations.map((violation) => ({id: violation.id, impact: violation.impact, nodes: violation.nodes.slice(0, 3).map((node) => ({target: node.target, html: node.html, failureSummary: node.failureSummary?.slice(0, 500), descendants: violation.id === "nested-interactive" ? [...(document.querySelector(node.target[0])?.querySelectorAll("button,a,input,select,[tabindex]") || [])].map((element) => element.outerHTML.slice(0, 200)) : []}))}))))`, &axeJSON, awaitPromise)); err != nil {
						captureFailure(t, ctx)
						t.Fatalf("run axe audit: %v", err)
					}
					if axeJSON != "[]" {
						t.Errorf("axe-core violations on %s (%s): %s", path, theme, axeJSON)
					}
					for _, viewport := range viewports {
						if err := runActions(ctx, emulation.SetDeviceMetricsOverride(int64(viewport[0]), int64(viewport[1]), 1, false)); err != nil {
							t.Fatal(err)
						}
						if err := chromedp.Run(ctx, chromedp.Evaluate(`new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))`, nil, awaitPromise)); err != nil {
							t.Fatal("wait for responsive layout to settle")
						}
						var issues string
						check := `(() => {
  document.documentElement.style.overflowX = 'visible'; document.body.style.overflowX = 'visible';
  const issues = []; if (document.documentElement.scrollWidth > innerWidth) { const offender=[...document.body.querySelectorAll('*')].map((e)=>({tag:e.tagName,class:e.className,left:Math.round(e.getBoundingClientRect().left),right:Math.round(e.getBoundingClientRect().right),width:Math.round(e.getBoundingClientRect().width),scrollWidth:e.scrollWidth,clientWidth:e.clientWidth})).filter((e)=>e.left < -1||e.right>innerWidth+1||e.scrollWidth>e.clientWidth+1).slice(0,8); const mount=document.querySelector('#graphiql'),mountStyle=mount&&getComputedStyle(mount),graphiql=mount?.querySelector('.graphiql-container'),graphiqlStyle=graphiql&&getComputedStyle(graphiql); issues.push('horizontal overflow '+JSON.stringify({documentWidth:document.documentElement.scrollWidth,bodyWidth:document.body.scrollWidth,mount:mount&&{rect:mount.getBoundingClientRect().toJSON(),overflow:mountStyle.overflow,contain:mountStyle.contain,scrollWidth:mount.scrollWidth},graphiql:graphiql&&{rect:graphiql.getBoundingClientRect().toJSON(),overflow:graphiqlStyle.overflow,contain:graphiqlStyle.contain,scrollWidth:graphiql.scrollWidth},offender})); }
  if (document.querySelectorAll('main h1').length !== 1) issues.push('main must have exactly one h1');
  for (const e of document.querySelectorAll('select')) if (!e.options.length) issues.push('select without options');
  for (const e of document.querySelectorAll('input:not([type=hidden]),select,textarea')) if (!e.labels?.length && !e.getAttribute('aria-label') && !e.getAttribute('aria-labelledby')) issues.push('unlabeled form control '+e.tagName.toLowerCase()+(e.id?'#'+e.id:'')+(e.name?'[name='+e.name+']':''));
  const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT); let node; const rawKeys=[],placeholders=[]; while((node=walker.nextNode())) if(node.parentElement?.getClientRects().length&&!node.parentElement.closest('code,pre,.code-block')){const text=node.nodeValue.trim();if(/^[a-z_][a-z0-9_]*(?:\.[a-z0-9_]+)+$/.test(text))rawKeys.push(text);if(/undefined|null|NaN|\[object Object\]|\{\{|\}\}|\bTODO\b/.test(text))placeholders.push(text);} if(rawKeys.length||placeholders.length)issues.push('raw keys '+rawKeys.slice(0,3).join('|')+' placeholders '+placeholders.slice(0,3).join('|'));
  for (const e of document.querySelectorAll('button,a[href]:not(.skip-link),input:not([type=hidden]):not(.nav-checkbox),select,textarea,[role=switch],[role=radio],[role=tab]')) { const r=e.getBoundingClientRect(),s=getComputedStyle(e); if(s.display==='none'||s.visibility==='hidden'||Number(s.opacity)===0||s.clipPath.startsWith('inset(50%'))continue; if(e.matches('textarea.ime-text-area')||e.closest('.code-block,.table-wrapper'))continue; const n=innerWidth<768?44:24; const name=e.tagName.toLowerCase()+(e.id?'#'+e.id:'')+([...e.classList].length?'.'+[...e.classList].join('.'):''); if(r.width&&r.height&&(r.left < -1||r.right>innerWidth+1)) issues.push('target outside viewport '+name+' '+Math.round(r.width)+'x'+Math.round(r.height)+' at '+Math.round(r.left)+'..'+Math.round(r.right)); if(r.width&&r.height&&(r.width<n||r.height<n)) issues.push('undersized target '+name+' '+Math.round(r.width)+'x'+Math.round(r.height)); }
  const ignored = new Set(['nav-overlay','nav-panel','cookie-consent','toast-container','modal-backdrop','popover']);
  const visible = (e) => { const s=getComputedStyle(e),r=e.getBoundingClientRect(); return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden'&&Number(s.opacity)!==0&&!ignored.has(e.id)&&![...e.classList].some((c)=>ignored.has(c))&&s.position!=='fixed'&&s.position!=='absolute'; };
  const meaningful = (e) => e.matches('a[href],button,input:not([type=hidden]),select,textarea,[role=switch],[role=radio],[role=tab],h1,h2,h3,h4,p,li,label,dt,dd,th,td') && (e.matches('a[href],button,input,select,textarea,[role]') || e.innerText.trim());
  const candidates = [...document.querySelectorAll('body *')].filter((e)=>visible(e)&&meaningful(e));
  for(let i=0;i<candidates.length;i++) for(let j=i+1;j<candidates.length;j++) { const a=candidates[i],b=candidates[j]; if(a.parentElement!==b.parentElement) continue; const x=a.getBoundingClientRect(),y=b.getBoundingClientRect(); if(Math.min(x.right,y.right)-Math.max(x.left,y.left)>1&&Math.min(x.bottom,y.bottom)-Math.max(x.top,y.top)>1) { issues.push('overlapping visible siblings: '+JSON.stringify([{tag:a.tagName,class:a.className,text:a.innerText.slice(0,60),rect:[x.x,x.y,x.width,x.height]},{tag:b.tagName,class:b.className,text:b.innerText.slice(0,60),rect:[y.x,y.y,y.width,y.height]}])); i=candidates.length; break; } }
  for(const parent of document.querySelectorAll('.section-card')) { const siblings=[...parent.parentElement.children].filter((e)=>e.classList.contains('section-card')&&visible(e)); const index=siblings.indexOf(parent); if(index>=0&&index<siblings.length-1){const gap=siblings[index+1].getBoundingClientRect().top-parent.getBoundingClientRect().bottom;if(gap<=0)issues.push('adjacent section cards have no gap');} }
  for(const part of document.querySelectorAll('.toggle-track,.tile,.segmented-option')) if(visible(part)){const r=part.getBoundingClientRect(),p=part.parentElement.getBoundingClientRect();if(!r.width||!r.height||r.left<p.left-1||r.right>p.right+1||r.top<p.top-1||r.bottom>p.bottom+1)issues.push('custom component part is collapsed or outside its container');}
  return issues.join('; ');
})()`
						if err := chromedp.Run(ctx, chromedp.Evaluate(check, &issues)); err != nil {
							t.Fatal(err)
						}
						if issues != "" {
							t.Errorf("%dx%d layout on %s (%s): %s", viewport[0], viewport[1], path, theme, issues)
							break
						}
					}
				}
			}
			consoleMu.Lock()
			pageConsoleIssues := make([]string, 0, len(consoleIssues)-consoleStart)
			for _, issue := range consoleIssues[consoleStart:] {
				if path == "/not-a-wordlist-page" && strings.Contains(issue, "Failed to load resource: the server responded with a status of 404 (Not Found)") && strings.Contains(issue, "("+browserBaseURL+path+"?") {
					continue
				}
				pageConsoleIssues = append(pageConsoleIssues, issue)
			}
			if len(pageConsoleIssues) > 0 {
				t.Errorf("browser console error or warning on %s: %s", path, strings.Join(pageConsoleIssues, "; "))
			}
			consoleMu.Unlock()
		})
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/?lang=ar")); err != nil {
		t.Fatal("navigate to Arabic locale")
	}
	var arabicDirection string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.lang + "/" + document.documentElement.dir`, &arabicDirection)); err != nil || arabicDirection != "ar/rtl" {
		t.Errorf("Arabic locale direction = %q, want ar/rtl: %v", arabicDirection, err)
	}
	var arabicMain string
	if err := chromedp.Run(ctx, chromedp.Text("main", &arabicMain)); err != nil {
		t.Fatal("read Arabic page text")
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/?lang=en")); err != nil {
		t.Fatal("navigate to English locale")
	}
	var englishDirection string
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.lang + "/" + document.documentElement.dir`, &englishDirection)); err != nil || englishDirection != "en/ltr" {
		t.Errorf("English locale direction = %q, want en/ltr: %v", englishDirection, err)
	}
	var englishMain string
	if err := chromedp.Run(ctx, chromedp.Text("main", &englishMain)); err != nil {
		t.Fatal("read English page text")
	}
	if strings.TrimSpace(arabicMain) == strings.TrimSpace(englishMain) {
		t.Error("switching between Arabic and English did not change rendered page strings")
	}
	for _, locale := range []struct {
		language  string
		direction string
	}{
		{language: "es", direction: "ltr"},
		{language: "fr", direction: "ltr"},
		{language: "de", direction: "ltr"},
		{language: "it", direction: "ltr"},
	} {
		if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/?lang="+locale.language)); err != nil {
			t.Fatalf("navigate to %s locale: %v", locale.language, err)
		}
		var langDir string
		if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.lang + "/" + document.documentElement.dir`, &langDir)); err != nil || langDir != locale.language+"/"+locale.direction {
			t.Errorf("locale %s metadata = %q, want %s/%s: %v", locale.language, langDir, locale.language, locale.direction, err)
		}
		var localizedMain string
		if err := chromedp.Run(ctx, chromedp.Text("main", &localizedMain)); err != nil {
			t.Errorf("read %s page text: %v", locale.language, err)
			continue
		}
		if strings.TrimSpace(localizedMain) == strings.TrimSpace(englishMain) {
			t.Errorf("switching to %s did not change rendered page strings", locale.language)
		}
	}
}

func TestTier3AuthenticatedDebugErrorAndComponents(t *testing.T) {
	unauthorized, err := http.Get(baseURL + "/debug/components")
	if err != nil {
		t.Fatal(err)
	}
	unauthorized.Body.Close()
	if unauthorized.StatusCode != http.StatusUnauthorized {
		t.Fatalf("debug component route without credentials returned %d", unauthorized.StatusCode)
	}
	request, err := http.NewRequest(http.MethodGet, baseURL+"/debug/error500", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusInternalServerError || !strings.Contains(string(body), "<!doctype html") || strings.Contains(strings.ToLower(string(body)), "goroutine ") {
		t.Fatalf("authenticated debug error did not render themed 500 page (status %d)", response.StatusCode)
	}
	ctx, cancel := browserContext(t, false)
	defer cancel()
	if err := runActions(ctx, network.SetExtraHTTPHeaders(network.Headers{"Authorization": "Bearer " + operatorToken}), chromedp.Navigate(browserBaseURL+"/debug/error500")); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("navigate to authenticated 500 page: %v", err)
	}
	var heading string
	if err := chromedp.Run(ctx, chromedp.Text("main h1", &heading)); err != nil || strings.TrimSpace(heading) == "" {
		t.Fatalf("themed 500 page has no heading: %v", err)
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/debug/components")); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("navigate to authenticated component gallery: %v", err)
	}
	var galleryHasButtons bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('main iframe')?.contentDocument?.querySelectorAll('button').length > 0`, &galleryHasButtons)); err != nil || !galleryHasButtons {
		t.Fatalf("debug component gallery did not render its button samples: %v", err)
	}
	var axeJSON string
	if err := chromedp.Run(ctx, chromedp.Evaluate(axeSource, nil), chromedp.Evaluate(`axe.run(document).then((result) => JSON.stringify(result.violations.map((violation) => violation.id)))`, &axeJSON, awaitPromise)); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("audit debug component gallery: %v", err)
	}
	if axeJSON != "[]" {
		t.Errorf("axe-core violations on debug component gallery: %s", axeJSON)
	}
	var componentAudit string
	if err := chromedp.Run(ctx, chromedp.Evaluate(componentGalleryAuditScript, &componentAudit)); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("inspect component variants, states, and sizes in gallery frames: %v", err)
	}
	var frames []struct {
		Title  string `json:"title"`
		Checks []struct {
			Name  string `json:"name"`
			Count int    `json:"count"`
			Empty int    `json:"empty"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(componentAudit), &frames); err != nil {
		t.Fatalf("decode component gallery audit: %v", err)
	}
	if len(frames) != 4 {
		t.Fatalf("component gallery rendered %d iframe documents, want 4", len(frames))
	}
	for index, frame := range frames {
		setup := fmt.Sprintf(`(() => { const f=document.querySelectorAll('iframe')[%d]; f.contentWindow.focus(); const d=f.contentDocument.querySelector('dialog.modal'); const stops=[...d.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')].filter((e)=>e.getClientRects().length); stops[0].focus({focusVisible:true}); return stops.length; })()`, index)
		var stopCount int
		if err := chromedp.Run(ctx, chromedp.Evaluate(setup, &stopCount)); err != nil || stopCount < 2 {
			t.Fatalf("gallery frame %q has insufficient dialog tab stops: %d (%v)", frame.Title, stopCount, err)
		}
		if err := runActions(ctx, chromedp.KeyEvent("\t", chromedp.KeyModifiers(cdinput.ModifierShift))); err != nil {
			t.Fatalf("send Shift+Tab to dialog in %q: %v", frame.Title, err)
		}
		var backwardState string
		backwardCheck := fmt.Sprintf(`(() => { const f=document.querySelectorAll('iframe')[%d]; const d=f.contentDocument; const modal=d.querySelector('dialog.modal'); const stops=[...modal.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')].filter((e)=>e.getClientRects().length); return JSON.stringify({wrapped:modal.matches(':modal') && d.activeElement===stops[stops.length-1], frameFocused:document.activeElement===f, active:d.activeElement?.outerHTML?.slice(0,180), first:stops[0]?.outerHTML?.slice(0,100), last:stops[stops.length-1]?.outerHTML?.slice(0,100)}); })()`, index)
		if err := chromedp.Run(ctx, chromedp.Evaluate(backwardCheck, &backwardState)); err != nil || !strings.Contains(backwardState, `"wrapped":true`) {
			t.Errorf("Shift+Tab did not wrap focus to the last dialog control in %q: %s (%v)", frame.Title, backwardState, err)
		}
		if err := runActions(ctx, chromedp.KeyEvent("\t")); err != nil {
			t.Fatalf("send Tab to dialog in %q: %v", frame.Title, err)
		}
		var forwardWrapped bool
		forwardCheck := fmt.Sprintf(`(() => { const d=document.querySelectorAll('iframe')[%d].contentDocument; const modal=d.querySelector('dialog.modal'); const stops=[...modal.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')].filter((e)=>e.getClientRects().length); return modal.matches(':modal') && d.activeElement===stops[0]; })()`, index)
		if err := chromedp.Run(ctx, chromedp.Evaluate(forwardCheck, &forwardWrapped)); err != nil || !forwardWrapped {
			t.Errorf("Tab did not wrap focus to the first dialog control in %q: %v", frame.Title, err)
		}
	}
	for _, frame := range frames {
		for _, check := range frame.Checks {
			if check.Count == 0 || check.Empty > 0 {
				t.Errorf("component gallery %q: %s count=%d collapsed=%d", frame.Title, check.Name, check.Count, check.Empty)
			}
		}
	}
}

func TestTier3SearchResultCountsAndTextZoom(t *testing.T) {
	ctx, cancel := browserContext(t, false)
	defer cancel()
	fixtures := []struct {
		query string
		count int
	}{{"no-such-word-zzzz", 0}, {"abacus", 1}, {"a", 25}}
	for _, fixture := range fixtures {
		t.Run(fixture.query, func(t *testing.T) {
			if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/search?q="+url.QueryEscape(fixture.query)+"&limit=25")); err != nil {
				captureFailure(t, ctx)
				t.Fatal(err)
			}
			var resultCount int
			if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelectorAll('.words-results-grid > li').length`, &resultCount)); err != nil {
				t.Fatal(err)
			}
			if resultCount != fixture.count {
				t.Fatalf("search %q rendered %d results, want %d", fixture.query, resultCount, fixture.count)
			}
			if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.style.overflowX='visible';document.body.style.overflowX='visible'`, nil)); err != nil {
				t.Fatal("disable overflow-x backstop for fixture layout check")
			}
			for _, width := range []int{320, 768, 1280} {
				if err := runActions(ctx, emulation.SetDeviceMetricsOverride(int64(width), 900, 1, false)); err != nil {
					t.Fatal(err)
				}
				var overflow bool
				if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.scrollWidth > innerWidth`, &overflow)); err != nil {
					t.Fatal(err)
				}
				if overflow {
					t.Errorf("search %q with %d results overflows at %dpx", fixture.query, resultCount, width)
				}
			}
		})
	}
	if err := runActions(ctx, chromedp.Navigate(browserBaseURL+"/search?q=a&limit=25"), emulation.SetDeviceMetricsOverride(320, 900, 1, false), chromedp.Evaluate(`(() => { document.documentElement.style.overflowX='visible';document.body.style.overflowX='visible';const style=document.createElement('style'); style.textContent='html { font-size: 200% !important; }'; document.head.appendChild(style); })()`, nil)); err != nil {
		captureFailure(t, ctx)
		t.Fatalf("apply deterministic 200%% text reflow stress: %v", err)
	}
	var textSize bool
	if err := chromedp.Run(ctx,
		chromedp.Evaluate(`parseFloat(getComputedStyle(document.documentElement).fontSize) >= 32`, &textSize),
	); err != nil {
		t.Fatal(err)
	}
	if !textSize {
		t.Error("200% text stress did not double the computed root text size")
	}
	for _, width := range []int{320, 768, 1280} {
		if err := runActions(ctx, emulation.SetDeviceMetricsOverride(int64(width), 900, 1, false)); err != nil {
			t.Fatal(err)
		}
		var overflow bool
		if err := chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.scrollWidth > innerWidth`, &overflow)); err != nil {
			t.Fatal(err)
		}
		if overflow {
			var details string
			if err := chromedp.Run(ctx, chromedp.Evaluate(`JSON.stringify({viewport: innerWidth, document: {width: document.documentElement.scrollWidth, body: document.body.scrollWidth}, elements: [...document.querySelectorAll('body *')].map((element) => ({tag: element.tagName, class: element.className, width: Math.round(element.getBoundingClientRect().width), scrollWidth: element.scrollWidth, clientWidth: element.clientWidth, left: Math.round(element.getBoundingClientRect().left), right: Math.round(element.getBoundingClientRect().right), text: (element.innerText || '').slice(0, 80)})).filter((element) => element.left < -1 || element.right > innerWidth + 1 || element.scrollWidth > element.clientWidth + 1).slice(0, 8)})`, &details)); err != nil {
				t.Fatal(err)
			}
			t.Errorf("25-result search overflows horizontally at 200%% text size and %dpx: %s", width, details)
		}
	}
}

const componentGalleryAuditScript = `(() => {
  const checks = [
    ['button sizes', '.btn,.btn-sm,.btn-lg,.btn-xl'], ['button variants', '.btn-primary,.btn-secondary,.btn-danger,.btn-ghost,.btn-icon,.btn--block'], ['button states', '.btn:disabled,.btn[aria-busy="true"],.btn[aria-pressed="true"],.spinner'],
    ['input sizes and states', '.input,.input-sm,.input-lg,.input:disabled,.input[readonly],.input[aria-invalid="true"]'], ['select and textarea', 'select.input,textarea.input'],
    ['form group states', '.form-group--error,.form-group--success,.form-group-help,.form-group-error'],
    ['toggle sizes and states', '.toggle-sm,.toggle-lg,.toggle input:not(:checked),.toggle input:checked,.toggle input:not(:checked):disabled,.toggle input:checked:disabled,.toggle-track,.toggle-thumb,.toggle-label,.toggle-help'],
    ['checkbox and radio states', '.check[type=checkbox]:checked,.check[type=checkbox]:disabled,.check[type=radio]:checked,.check:indeterminate,.check-box,.check-label'],
    ['tile sizes and states', '.tile,.tile-sm,.tile-lg,.tile-xl,.tile[aria-checked=true],.tile:disabled'],
    ['badge variants and sizes', '.badge-ok,.badge-warning,.badge-error,.badge-info,.badge-neutral,.badge-sm,.badge-lg'],
    ['alert and toast states', '.alert-info[role=status],.alert-success[role=status],.alert-warning[role=alert],.alert-error[role=alert],.toast-success[role=status],.toast-info[role=status],.toast-warning[role=alert],.toast-error[role=alert],.toast-close'],
    ['table states', '.table-wrapper .empty-state,.table-wrapper tbody tr:first-child,.table-wrapper tbody tr:nth-child(2),.data-table-sm th[aria-sort]'],
    ['navigation states', '.nav-link,.nav-link[aria-current=page],.nav-checkbox,.nav-toggle,.nav-panel,.nav-overlay,.nav-close'],
    ['hub and info lists', '.hub-item,.hub-link,.info-list .info-label,.info-list .info-value'],
    ['empty state sizes', '.empty-state-lg,.empty-state-xl'], ['site banner variants', '.site-banner-info,.site-banner-warning,.site-banner-error,.site-banner-success'],
    ['icon sizes', '.icon-sm,.icon:not(.icon-sm):not(.icon-lg):not(.icon-xl),.icon-lg,.icon-xl'],
    ['feature gallery states', '.status-ok,.status-warning,.status-error,.code-block,.copy-btn,.cookie-banner,.stats-grid,.feature-list,.node-list,.topbar,.sidebar,.skip-link,.theme-toggle-form,.result-card,.words-results-grid']
  ];
  const requiredStyleStates = ['.btn:hover','.btn:active','.btn:focus-visible','.nav-link:hover','.input:hover','.input:focus-visible','.toggle input:focus-visible + .toggle-track','.check:focus-visible + .check-box','.tile:hover','.tile:focus-visible','.hub-link:hover','.hub-link:focus-visible','.modal::backdrop'];
  const sizedStateMatrix = [
    {name:'button',sizes:['btn-md','btn-sm','btn-lg','btn-xl'],target:'self',states:{default:'.btn-primary',hover:'.btn-primary',active:'.btn-primary',focus:'.btn-primary',disabled:'.btn:disabled',loading:'.btn[aria-busy="true"]'}},
    {name:'input',sizes:['input-md','input-sm','input-lg'],target:'self',states:{default:'.input:not(:disabled):not([readonly]):not([aria-invalid])',hover:'.input:not(:disabled)',focus:'.input:not(:disabled)',invalid:'.input[aria-invalid="true"]',disabled:'.input:disabled',readOnly:'.input[readonly]'}},
    {name:'select',sizes:['input-md','input-sm','input-lg'],target:'self',states:{default:'select.input',hover:'select.input',focus:'select.input',invalid:'select.input',disabled:'select.input'}},
    {name:'textarea',sizes:['input-md','input-sm','input-lg'],target:'self',states:{default:'textarea.input',hover:'textarea.input',focus:'textarea.input',invalid:'textarea.input',disabled:'textarea.input',readOnly:'textarea.input'}},
    {name:'toggle',sizes:['toggle-md','toggle-sm','toggle-lg'],target:'root',states:{off:'.toggle input:not(:checked):not(:disabled)',on:'.toggle input:checked:not(:disabled)',focus:'.toggle input:not(:disabled)',offDisabled:'.toggle input:not(:checked):disabled',onDisabled:'.toggle input:checked:disabled'}},
    {name:'tile',sizes:['tile-md','tile-sm','tile-lg','tile-xl'],target:'self',states:{default:'.tile:not(:disabled):not([aria-checked="true"])',hover:'.tile:not(:disabled)',selected:'.tile[aria-checked="true"]',focus:'.tile:not(:disabled)',disabled:'.tile:disabled'}},
    {name:'badge',sizes:['badge-md','badge-sm','badge-lg'],target:'self',states:{ok:'.badge-ok',warning:'.badge-warning',error:'.badge-error',info:'.badge-info',neutral:'.badge-neutral'}},
    {name:'table',sizes:['data-table-sm'],target:'table',states:{empty:'.table-wrapper .empty-state',oneRow:'.table-wrapper tbody tr:first-child',manyRows:'.table-wrapper tbody tr:nth-child(2)',sorted:'.data-table-sm th[aria-sort]'}},
    {name:'empty state',sizes:['empty-state-lg','empty-state-xl'],target:'self',states:{default:'.empty-state-lg'}},
    {name:'icon',sizes:['icon-sm','icon-md','icon-lg','icon-xl'],target:'self',states:{default:'.icon:not(.icon-sm):not(.icon-lg):not(.icon-xl)'}}
  ];
  const collectRules=(rules,out)=>{for(const rule of rules){if(rule.selectorText)out.push(rule.selectorText);if(rule.cssRules)collectRules(rule.cssRules,out);}};
  return JSON.stringify(Array.from(document.querySelectorAll('iframe')).map((frame) => {
    const doc=frame.contentDocument;
    const results=[];
    const mixedCheckbox=doc.querySelector('.check[aria-checked="mixed"]');
    if(mixedCheckbox)mixedCheckbox.indeterminate=true;
    const dialog=doc.querySelector('dialog.modal');
    if(dialog){if(dialog.open)dialog.close();dialog.showModal();const action=dialog.querySelector('button');if(action)action.focus({focusVisible:true});results.push({name:'modal opens and focuses an action',count:dialog.matches(':modal')&&dialog.contains(doc.activeElement)?1:0,empty:0});dialog.close();results.push({name:'modal closing reaches closed state',count:!dialog.open?1:0,empty:0});}
    const popover=doc.querySelector('.modal[popover]');
    if(popover && !popover.matches(':popover-open')) popover.showPopover();
    results.push({name:'popover opens',count:popover?.matches(':popover-open')?1:0,empty:0});
    results.push(...checks.flatMap(([name,selectors]) => selectors.split(',').map((selector) => {
      const elements=Array.from(doc.querySelectorAll(selector)).filter((element)=>!element.closest('dialog:not([open]),[popover]:not(:popover-open)'));
      return {name:name+': '+selector,count:elements.length,empty:elements.filter((e)=>{const r=e.getBoundingClientRect();return !r.width||!r.height;}).length};
    })));
    const rules=[];for(const sheet of doc.styleSheets){try{collectRules(sheet.cssRules,rules);}catch{}}
    for(const selector of requiredStyleStates) results.push({name:'styled state: '+selector,count:rules.some((rule)=>rule.split(',').some((part)=>part.trim()===selector))?1:0,empty:0});
    if(dialog)dialog.close();
    for(const component of sizedStateMatrix) for(const [state,selector] of Object.entries(component.states)) for(const size of component.sizes){
      const source=doc.querySelector(selector);
      if(!source){results.push({name:component.name+' '+size+' × '+state,count:0,empty:0});continue;}
      let clone;
      let boxTarget;
      if(component.target==='table'){
        clone=source.closest('.table-wrapper').cloneNode(true);
        const table=clone.querySelector('table');
        table.classList.add(size);
        const rows=[...table.querySelectorAll('tbody tr')];
        if(state==='empty')rows.forEach((row)=>row.remove());
        if(state==='oneRow')rows.slice(1).forEach((row)=>row.remove());
        boxTarget=clone;
      }else{
        clone=(component.target==='root'?(source.closest('.'+component.name)||source.parentElement):source).cloneNode(true);
        boxTarget=clone;
      }
      for(const className of component.sizes)clone.classList.remove(className);
      if(component.target!=='table'&&!size.endsWith('-md'))clone.classList.add(size);
      if(component.name==='select'&&state==='disabled')clone.disabled=true;
      if(component.name==='select'&&state==='invalid')clone.setAttribute('aria-invalid','true');
      if(component.name==='textarea'&&state==='disabled')clone.disabled=true;
      if(component.name==='textarea'&&state==='invalid')clone.setAttribute('aria-invalid','true');
      if(component.name==='textarea'&&state==='readOnly')clone.readOnly=true;
      const parent=component.target==='table'?source.closest('.table-wrapper').parentElement:source.parentElement;parent.append(clone);
      if(state==='focus'){const focusTarget=clone.matches('.toggle')?clone.querySelector('input'):clone;focusTarget.focus({focusVisible:true});}
      const box=boxTarget.getBoundingClientRect();
      results.push({name:component.name+' '+size+' × '+state,count:1,empty:box.width&&box.height?0:1});
      clone.remove();
    }
    const link=doc.querySelector('.nav-link[href]');
    if(link){link.focus({focusVisible:true});const style=getComputedStyle(link);results.push({name:'rendered link focus-visible indicator',count:link.matches(':focus-visible')&&style.outlineStyle!=='none'&&parseFloat(style.outlineWidth)>0?1:0,empty:0});link.blur();}
    if(dialog)dialog.showModal();
    return {title:frame.title,checks:results};
  }));
})()`

func awaitPromise(params *runtime.EvaluateParams) *runtime.EvaluateParams {
	return params.WithAwaitPromise(true)
}

func evaluatePromise(ctx context.Context, expression string, result any) error {
	value, exception, err := awaitPromise(runtime.Evaluate(expression).WithReturnByValue(true)).Do(ctx)
	if err != nil {
		return err
	}
	if exception != nil {
		return fmt.Errorf("browser JavaScript exception: %s", exception.Text)
	}
	if value == nil || value.Value == nil {
		return fmt.Errorf("browser JavaScript returned no value")
	}
	return json.Unmarshal(value.Value, result)
}

func registeredHubPagePaths() ([]string, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("parse E2E base URL: %w", err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	listPattern := regexp.MustCompile(`(?s)<ul class="hub-list">(.*?)</ul>`)
	linkPattern := regexp.MustCompile(`<a class="hub-link" href="([^"]+)"`)
	paths := make([]string, 0)
	for _, hub := range []string{"help", "preferences"} {
		request, err := http.NewRequest(http.MethodGet, strings.TrimRight(baseURL, "/")+"/server/"+hub, nil)
		if err != nil {
			return nil, fmt.Errorf("build %s hub request: %w", hub, err)
		}
		request.Header.Set("Accept", "text/html")
		request.Header.Set("User-Agent", "Mozilla/5.0 (compatible; wordList-e2e)")
		response, err := client.Do(request)
		if err != nil {
			return nil, fmt.Errorf("request %s hub: %w", hub, err)
		}
		body, readErr := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read %s hub: %w", hub, readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close %s hub response: %w", hub, closeErr)
		}
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s hub status = %d", hub, response.StatusCode)
		}
		sections := listPattern.FindAllSubmatch(body, -1)
		if len(sections) == 0 {
			return nil, fmt.Errorf("%s hub has no registry list", hub)
		}
		registeredLinkFound := false
		for _, section := range sections {
			for _, match := range linkPattern.FindAllSubmatch(section[1], -1) {
				parsed, err := url.Parse(string(match[1]))
				if err != nil {
					return nil, fmt.Errorf("parse %s hub link: %w", hub, err)
				}
				path := parsed.Path
				if basePath := strings.TrimRight(base.Path, "/"); basePath != "" {
					path = strings.TrimPrefix(path, basePath)
				}
				if !strings.HasPrefix(path, "/server/"+hub+"/") {
					continue
				}
				registeredLinkFound = true
				if parsed.RawQuery != "" {
					path += "?" + parsed.RawQuery
				}
				paths = append(paths, path)
			}
		}
		if !registeredLinkFound {
			return nil, fmt.Errorf("%s hub has no registered page links", hub)
		}
	}
	return paths, nil
}

func browserContext(t *testing.T, disableJavaScript bool) (context.Context, context.CancelFunc) {
	t.Helper()
	allocator, allocatorCancel := chromedp.NewRemoteAllocator(context.Background(), chromeURL)
	browser, browserCancel := chromedp.NewContext(allocator)
	timeout := 2 * time.Minute
	if strings.Contains(t.Name(), "RegisteredPageLayoutAndAccessibilityMatrix") {
		timeout = 10 * time.Minute
	}
	ctx, timeoutCancel := context.WithTimeout(browser, timeout)
	t.Cleanup(func() {
		if t.Failed() {
			captureFailure(t, ctx)
		}
		timeoutCancel()
		browserCancel()
		allocatorCancel()
	})
	if disableJavaScript {
		if err := runActions(ctx, emulation.SetScriptExecutionDisabled(true)); err != nil {
			t.Fatalf("disable JavaScript: %v", err)
		}
	}
	return ctx, func() {}
}

func runActions(ctx context.Context, actions ...chromedp.Action) error {
	return chromedp.Run(ctx, actions...)
}

func captureFailure(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := os.MkdirAll(artifactDir, 0700); err != nil {
		t.Logf("create E2E artifact directory: %v", err)
		return
	}
	base := filepath.Join(artifactDir, strings.ReplaceAll(t.Name(), "/", "_"))
	var html string
	if err := chromedp.Run(ctx, chromedp.OuterHTML("html", &html)); err == nil {
		if err := os.WriteFile(base+".html", []byte(html), 0600); err != nil {
			t.Logf("write E2E page artifact: %v", err)
		}
	}
	var screenshot []byte
	if err := chromedp.Run(ctx, chromedp.FullScreenshot(&screenshot, 90)); err == nil {
		if err := os.WriteFile(base+".png", screenshot, 0600); err != nil {
			t.Logf("write E2E screenshot: %v", err)
		}
	}
}
