package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/graphql"
	"github.com/apimgr/wordList/src/mode"
	"github.com/apimgr/wordList/src/swagger"
	"github.com/apimgr/wordList/src/words"
	"github.com/go-chi/chi/v5"
)

func TestRouteInventoryParserUsesNamedColumnsAndExpandsPrefixes(t *testing.T) {
	ai := strings.Join([]string{
		"### Route inventory",
		"",
		"| Purpose | Methods | Route |",
		"|---|---|---|",
		"| API | GET/HEAD | `/api/{api_version}/items/{id}` |",
		"| Internal | ALL | `/debug/*` |",
		"| Optional service | GET | `/metrics[/{service}]` |",
		"| Binary | GET | `{base}/cli/binaries/{binary}` |",
	}, "\n")
	idea := strings.Join([]string{
		"### API routes",
		"",
		"| Path | Method | Summary |",
		"|---|---|---|",
		"| `/api/{api_version}/items/{id}` | GET | Item |",
	}, "\n")
	routes, err := swagger.ParseRouteInventories(ai, idea, swagger.RouteOptions{APIVersion: "v1", BaseRoutes: []string{""}})
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]swagger.Route)
	for _, route := range routes {
		got[swagger.RouteKey(route)] = route
	}
	for _, key := range []string{"GET /api/v1/items/{}", "HEAD /api/v1/items/{}", "ALL /debug/{}", "GET /metrics", "GET /metrics/{}", "GET /cli/binaries/{}"} {
		if _, ok := got[key]; !ok {
			t.Errorf("route inventory missing %s; parsed %#v", key, got)
		}
	}
	if got["ALL /debug/{}"].Class != swagger.RouteInternal || !got["ALL /debug/{}"].Prefix {
		t.Errorf("debug route class/prefix = %#v", got["ALL /debug/{}"])
	}
	optionalAI := "### Debug API (OPTIONAL: mounted only while DEBUG=true)\n\n| Endpoint | Method | Description |\n|---|---|---|\n| `/debug/vars` | GET | Runtime variables |\n"
	optionalRoutes, err := swagger.ParseRouteInventories(optionalAI, idea, swagger.RouteOptions{Conditions: map[string]bool{"OPTIONAL: mounted only while DEBUG=true": false}})
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range optionalRoutes {
		if route.Path == "/debug/vars" && (route.Enabled || route.Condition == "") {
			t.Fatalf("optional section metadata was not preserved: %#v", route)
		}
	}
}

func TestRouteInventoryParserRejectsMissingIDEASectionAndMalformedRoutes(t *testing.T) {
	if _, err := swagger.ParseRouteInventories("", "# No route section\n", swagger.RouteOptions{}); err == nil || !strings.Contains(err.Error(), "IDEA.md is missing required ### API routes") {
		t.Fatalf("missing IDEA API route section error = %v", err)
	}
	badAI := "| Endpoint | Method | Description |\n|---|---|---|\n| /api/v1/items | GET | Invalid unquoted path |\n"
	idea := "### API routes\n\n| Endpoint | Method | Description |\n|---|---|---|\n| `/api/v1/items` | GET | Item |\n"
	if _, err := swagger.ParseRouteInventories(badAI, idea, swagger.RouteOptions{}); err == nil || !strings.Contains(err.Error(), "backticked absolute path") {
		t.Fatalf("unquoted route path error = %v", err)
	}
	badMethod := strings.Replace(idea, "| GET |", "| ALL |", 1)
	if _, err := swagger.ParseRouteInventories("", badMethod, swagger.RouteOptions{}); err == nil || !strings.Contains(err.Error(), "ALL is valid only") {
		t.Fatalf("invalid ALL method error = %v", err)
	}
	duplicateAI := "| Endpoint | Method | Description |\n|---|---|---|\n| `/api/v1/items` | GET | Item |\n| `/api/v1/items` | GET | Optional when `server.items.enabled` is true |\n"
	if _, err := swagger.ParseRouteInventories(duplicateAI, idea, swagger.RouteOptions{}); err == nil || !strings.Contains(err.Error(), "conflicting metadata") {
		t.Fatalf("duplicate route metadata error = %v", err)
	}
	exampleAI := "This is an illustrative example, not a route inventory.\n\n| Endpoint | Method | Description |\n|---|---|---|\n| `/api/{api_version}/{resource}` | GET | Generic example |\n"
	routes, err := swagger.ParseRouteInventories(exampleAI, idea, swagger.RouteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		if strings.Contains(route.Path, "{resource}") {
			t.Fatalf("illustrative route was treated as inventory: %#v", route)
		}
	}
}

func TestRouteDriftAcrossInventoryRouterAndOpenAPI(t *testing.T) {
	root := routeTestProjectRoot(t)
	ai, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	idea, err := os.ReadFile(filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	baseOptions := swagger.RouteOptions{
		APIVersion: "v1",
		Internal:   []string{"/server/metrics", "/api/v1/server/metrics", "/api/metrics"},
		BaseRoutes: []string{""},
	}
	allInventory, err := swagger.ParseRouteInventories(string(ai), string(idea), baseOptions)
	if err != nil {
		t.Fatalf("parse AI.md and IDEA.md route inventories: %v", err)
	}
	cfg := &config.ServerConfig{}
	cfg.Server.Metrics.Root.Enabled = true
	cfg.Server.Healthz.Root.Enabled = true
	conditions := make(map[string]bool)
	for _, route := range allInventory {
		if route.Condition == "" {
			continue
		}
		switch {
		case route.Condition == "server.healthz.root.enabled":
			conditions[route.Condition] = cfg.Server.Healthz.Root.Enabled
		case strings.Contains(strings.ToLower(route.Condition), "debug"):
			conditions[route.Condition] = mode.ShouldShowDebugEndpoints()
		case strings.Contains(strings.ToLower(route.Condition), "metrics.root"):
			conditions[route.Condition] = cfg.Server.Metrics.Root.Enabled
		default:
			conditions[route.Condition] = false
		}
	}
	options := baseOptions
	options.Conditions = conditions
	inventory, err := swagger.ParseRouteInventories(string(ai), string(idea), options)
	if err != nil {
		t.Fatalf("parse enabled AI.md and IDEA.md route inventories: %v", err)
	}
	server := NewWithStore(cfg, "test", nil)
	handler := server.Handler
	inspectable, ok := handler.(routeInspectableHandler)
	if !ok {
		t.Fatalf("server handler %T does not expose its registered router to the drift test", handler)
	}
	registered := make(map[string]bool)
	if err := chi.Walk(inspectable.routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		method = strings.ToUpper(method)
		if method == "CONNECT" || method == "TRACE" {
			return nil
		}
		if method == "*" {
			if route != "/static/*" {
				return fmt.Errorf("route %s uses an unclassified wildcard method", route)
			}
			registered[routeDriftKey("GET", route)] = true
			registered[routeDriftKey("HEAD", route)] = true
			return nil
		}
		if route == "/api/v1/" && (method == http.MethodGet || method == http.MethodHead) {
			return nil
		}
		registered[routeDriftKey(method, route)] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if registeredSitemapChildRoute(cfg, http.MethodGet, "/sitemap-1.xml") {
		registered[routeDriftKey(http.MethodGet, "/sitemap-{}.xml")] = true
		registered[routeDriftKey(http.MethodHead, "/sitemap-{}.xml")] = true
	}
	for _, route := range inventory {
		if !route.Enabled {
			continue
		}
		if route.Prefix {
			prefix := strings.TrimSuffix(route.Path, "*")
			found := false
			for key := range registered {
				path := strings.SplitN(key, " ", 2)[1]
				if strings.HasPrefix(path, prefix) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("registered router is missing required prefix %s", route.Path)
			}
			continue
		}
		key := routeDriftKey(route.Method, route.Path)
		if !registered[key] {
			t.Errorf("route %s is present in inventory but missing from router", key)
		}
	}
	pageRoutes := registeredPageRoutes(cfg)
	pageSet := make(map[string]bool, len(pageRoutes))
	for _, route := range pageRoutes {
		key := routeDriftKey(route.method, route.path)
		pageSet[key] = true
		if swagger.ClassifyRoute(route.path, options.Internal) != swagger.RoutePage {
			t.Errorf("page registry route %s is not classified PAGE", key)
		}
		if !registered[key] {
			t.Errorf("page registry route %s is missing from router", key)
		}
	}
	for _, route := range pageRoutes {
		if !route.rendered {
			continue
		}
		if !pageSet[routeDriftKey(route.method, route.path)] {
			t.Errorf("rendered page %s is missing from page registry", routeDriftKey(route.method, route.path))
		}
	}
	expectedRouter := registeredSetFromInventory(inventory)
	pageInventory, err := pageRoutesFromIDEA(string(idea))
	if err != nil {
		t.Fatalf("parse IDEA.md Page routes inventory: %v", err)
	}
	pageInventorySet := make(map[string]bool)
	for _, route := range pageInventory {
		if route.Prefix {
			prefix := strings.TrimSuffix(route.Path, "*")
			found := false
			for key := range registered {
				path := strings.SplitN(key, " ", 2)[1]
				if path == route.Path || strings.HasPrefix(path, prefix) {
					found = true
					expectedRouter[key] = true
				}
			}
			if !found {
				t.Errorf("page route inventory prefix %s is missing from router", route.Path)
			}
			continue
		}
		key := routeDriftKey(route.Method, route.Path)
		pageInventorySet[key] = true
		registeredKey := key
		if strings.HasPrefix(route.Path, "/static/") && registered[route.Method+" /static/*"] {
			registeredKey = route.Method + " /static/*"
		}
		expectedRouter[registeredKey] = true
		if route.Method == http.MethodGet {
			headKey := routeDriftKey(http.MethodHead, route.Path)
			if strings.HasPrefix(route.Path, "/static/") && registered[http.MethodHead+" /static/*"] {
				headKey = http.MethodHead + " /static/*"
			}
			expectedRouter[headKey] = true
		}
		if !registered[registeredKey] {
			t.Errorf("page route %s is present in IDEA.md but missing from router", key)
		}
	}
	for _, route := range pageRoutes {
		if !route.rendered {
			continue
		}
		key := routeDriftKey(route.method, route.path)
		if !pageInventorySet[key] {
			t.Errorf("rendered page %s is missing from IDEA.md Page routes", key)
		}
	}
	for key := range pageSet {
		expectedRouter[key] = true
	}
	for key := range expectedRouter {
		if strings.HasPrefix(key, "GET ") {
			expectedRouter["HEAD "+strings.TrimPrefix(key, "GET ")] = true
		}
	}
	compareRouteSets(t, "router", expectedRouter, registered)
	for _, route := range inventory {
		if !route.Prefix || !route.Enabled {
			continue
		}
		prefix := strings.TrimSuffix(route.Path, "*")
		for key := range registered {
			path := strings.SplitN(key, " ", 2)[1]
			if strings.HasPrefix(path, prefix) && !expectedRouter[key] {
				t.Errorf("registered route %s under prefix %s is not inventoried", key, route.Path)
			}
		}
	}
	openAPIRoutes, err := swagger.OpenAPIRoutes(swagger.OpenAPIDocument(), options.Internal...)
	if err != nil {
		t.Fatal(err)
	}
	openAPI := make(map[string]bool, len(openAPIRoutes))
	for _, route := range openAPIRoutes {
		key := routeDriftKey(route.Method, route.Path)
		if route.Path == "/api/v1/" && (route.Method == http.MethodGet || route.Method == http.MethodHead) {
			continue
		}
		openAPI[key] = true
		if route.Class == swagger.RouteInternal || route.Class == swagger.RoutePage {
			t.Errorf("%s is a %s route and must not appear in OpenAPI", key, route.Class)
		}
	}
	expectedOpenAPI := make(map[string]bool)
	for _, route := range inventory {
		if !route.Prefix && route.Class == swagger.RouteAPI {
			key := routeDriftKey(route.Method, route.Path)
			expectedOpenAPI[key] = true
			for _, documentRoute := range openAPIRoutes {
				if routeDriftKey(documentRoute.Method, documentRoute.Path) != key {
					continue
				}
				if documentRoute.Condition != route.Condition {
					t.Errorf("OpenAPI route %s mounted condition = %q, inventory requires %q", key, documentRoute.Condition, route.Condition)
				}
			}
		}
	}
	compareRouteSets(t, "OpenAPI", expectedOpenAPI, openAPI)
	graphqlInventory, err := graphqlFieldsFromIDEA(string(idea))
	if err != nil {
		t.Fatalf("parse IDEA.md GraphQL field inventory: %v", err)
	}
	graphqlSchema, err := os.ReadFile(filepath.Join(root, "src", "graphql", "schema.graphql"))
	if err != nil {
		t.Fatalf("read generated GraphQL schema snapshot: %v", err)
	}
	graphqlFields, err := graphqlQueryFields(string(graphqlSchema))
	if err != nil {
		t.Fatalf("parse generated GraphQL query fields: %v", err)
	}
	document := swagger.OpenAPIDocument()
	derivedFields, err := graphql.FieldsFromOpenAPI(document)
	if err != nil {
		t.Fatalf("derive GraphQL fields from OpenAPI: %v", err)
	}
	derivedNames := make(map[string]bool, len(derivedFields))
	for _, field := range derivedFields {
		derivedNames[field.Name] = true
	}
	compareRouteSets(t, "OpenAPI-derived GraphQL Query fields", derivedNames, graphqlFields)
	for name := range graphqlInventory {
		if !derivedNames[name] {
			t.Errorf("IDEA.md GraphQL field %q has no eligible public read in OpenAPI", name)
		}
	}
	assertOpenAPIOperationIDsUnique(t, document)
}

func pageRoutesFromIDEA(idea string) ([]swagger.Route, error) {
	lines := strings.Split(idea, "\n")
	sectionStart := -1
	for index, line := range lines {
		if strings.TrimSpace(line) == "### Page routes" {
			sectionStart = index + 1
			break
		}
	}
	if sectionStart < 0 {
		return nil, fmt.Errorf("missing ### Page routes section")
	}
	sectionEnd := len(lines)
	for index := sectionStart; index < len(lines); index++ {
		if strings.HasPrefix(strings.TrimSpace(lines[index]), "### ") {
			sectionEnd = index
			break
		}
	}
	var routes []swagger.Route
	for _, line := range lines[sectionStart:sectionEnd] {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		for index := range cells {
			cells[index] = strings.TrimSpace(cells[index])
		}
		if len(cells) < 3 || strings.EqualFold(cells[0], "Path") || strings.HasPrefix(cells[0], "---") {
			continue
		}
		path := strings.Trim(cells[0], "`")
		method := strings.ToUpper(cells[1])
		if path == "" || !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("page route path %q is not an absolute path", cells[0])
		}
		if method == "ALL" && strings.HasSuffix(path, "/*") {
			routes = append(routes, swagger.Route{Method: method, Path: path, Class: swagger.RoutePage, Prefix: true, Enabled: true})
			continue
		}
		if method == "ALL" || method != http.MethodGet && method != http.MethodHead && method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch && method != http.MethodDelete && method != http.MethodOptions {
			return nil, fmt.Errorf("page route %s has invalid method %q", path, method)
		}
		routes = append(routes, swagger.Route{Method: method, Path: path, Class: swagger.RoutePage, Enabled: true})
	}
	if len(routes) == 0 {
		return nil, fmt.Errorf("Page routes inventory contains no routes")
	}
	return routes, nil
}

func assertOpenAPIOperationIDsUnique(t *testing.T, document []byte) {
	t.Helper()
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &spec); err != nil {
		t.Fatalf("decode OpenAPI document for operationId checks: %v", err)
	}
	seen := make(map[string]string)
	for path, pathItem := range spec.Paths {
		for method, raw := range pathItem {
			if method != "get" && method != "head" && method != "post" && method != "put" && method != "patch" && method != "delete" && method != "options" {
				continue
			}
			var operation struct {
				OperationID string `json:"operationId"`
			}
			if err := json.Unmarshal(raw, &operation); err != nil {
				t.Errorf("decode OpenAPI %s %s operation: %v", strings.ToUpper(method), path, err)
				continue
			}
			key := strings.ToUpper(method) + " " + path
			if operation.OperationID == "" {
				t.Errorf("OpenAPI operation %s has no operationId", key)
				continue
			}
			if prior, exists := seen[operation.OperationID]; exists {
				t.Errorf("OpenAPI operationId %q is shared by %s and %s", operation.OperationID, prior, key)
				continue
			}
			seen[operation.OperationID] = key
		}
	}
}

func graphqlFieldsFromIDEA(idea string) (map[string]bool, error) {
	lines := strings.Split(idea, "\n")
	sectionStart := -1
	for index, line := range lines {
		if strings.TrimSpace(line) == "### API routes" {
			sectionStart = index + 1
			break
		}
	}
	if sectionStart < 0 {
		return nil, fmt.Errorf("missing ### API routes section")
	}
	for index := sectionStart; index < len(lines); index++ {
		if strings.HasPrefix(strings.TrimSpace(lines[index]), "### ") {
			lines = lines[sectionStart:index]
			sectionStart = 0
			break
		}
	}
	if sectionStart != 0 {
		lines = lines[sectionStart:]
	}
	fields := make(map[string]bool)
	for _, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		for index := range cells {
			cells[index] = strings.TrimSpace(cells[index])
		}
		if len(cells) < 4 || strings.EqualFold(strings.TrimSpace(cells[0]), "Method") {
			continue
		}
		field := strings.TrimSpace(cells[3])
		if field == "" || field == "—" || strings.HasPrefix(field, "-") {
			continue
		}
		if strings.ContainsAny(field, " ()`") {
			return nil, fmt.Errorf("invalid GraphQL field %q in API route row %q", field, line)
		}
		fields[field] = true
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("API route inventory declares no GraphQL fields")
	}
	return fields, nil
}

func graphqlQueryFields(schema string) (map[string]bool, error) {
	queryType := regexp.MustCompile(`(?s)type\s+Query\s*\{(.*?)\n\}`)
	match := queryType.FindStringSubmatch(schema)
	if len(match) != 2 {
		return nil, fmt.Errorf("schema.graphql has no type Query")
	}
	fieldPattern := regexp.MustCompile(`(?m)^\s*([_A-Za-z][_0-9A-Za-z]*)\s*(?:\(|:)`)
	fields := make(map[string]bool)
	for _, field := range fieldPattern.FindAllStringSubmatch(match[1], -1) {
		fields[field[1]] = true
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("type Query has no fields")
	}
	return fields, nil
}

func TestEveryRegisteredGetHasHeadParity(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.Metrics.Root.Enabled = true
	cfg.Server.Healthz.Root.Enabled = true
	handler, store := headRouteTestServer(t, cfg)
	inspectable, ok := handler.(routeInspectableHandler)
	if !ok {
		t.Fatalf("server handler %T does not expose its registered routes", handler)
	}
	registeredGets := make(map[string]struct{})
	if err := chi.Walk(inspectable.routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		method = strings.ToUpper(method)
		if method == http.MethodGet || method == "*" && route == "/static/*" {
			registeredGets[route] = struct{}{}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(registeredGets) == 0 {
		t.Fatal("registered router has no GET routes")
	}
	volatilePolicy := regexp.MustCompile(`nonce-[A-Za-z0-9+/=_-]+`)
	for route := range registeredGets {
		path := registeredHeadFixturePath(route)
		negotiations := []struct{ name, accept, userAgent string }{{name: "json", accept: "application/json", userAgent: "Mozilla/5.0 (compatible; wordList-test)"}}
		if path == "/" || strings.HasPrefix(path, "/server/") {
			negotiations = append(negotiations,
				struct{ name, accept, userAgent string }{name: "html", accept: "text/html", userAgent: "Mozilla/5.0 (compatible; wordList-test)"},
				struct{ name, accept, userAgent string }{name: "text-browser", accept: "text/html", userAgent: "Lynx/2.9.0"},
			)
		}
		for _, negotiation := range negotiations {
			t.Run(route+"/"+negotiation.name, func(t *testing.T) {
				getRequest := headRouteRequest(http.MethodGet, path, negotiation.accept, negotiation.userAgent)
				getResponse := httptest.NewRecorder()
				handler.ServeHTTP(getResponse, getRequest)
				before := headMutableStateDigests(t, store)
				headRequest := headRouteRequest(http.MethodHead, path, negotiation.accept, negotiation.userAgent)
				headResponse := httptest.NewRecorder()
				handler.ServeHTTP(headResponse, headRequest)
				after := headMutableStateDigests(t, store)
				for table, digest := range before {
					if after[table] != digest {
						t.Errorf("HEAD %s changed %s user/resource state", path, table)
					}
				}
				if headResponse.Code != getResponse.Code {
					t.Errorf("HEAD %s status %d differs from GET status %d", path, headResponse.Code, getResponse.Code)
				}
				if headResponse.Body.Len() != 0 {
					t.Errorf("HEAD %s returned a body of %d bytes", path, headResponse.Body.Len())
				}
				if len(headResponse.Header().Values("Set-Cookie")) != 0 {
					t.Errorf("HEAD %s set cookies: %q", path, headResponse.Header().Values("Set-Cookie"))
				}
				compareHeadRepresentationHeaders(t, path, getResponse.Header(), headResponse.Header(), volatilePolicy)
				if getLength := getResponse.Header().Get("Content-Length"); getLength != "" && headResponse.Header().Get("Content-Length") != getLength {
					t.Errorf("HEAD %s representation length = %q, want %q", path, headResponse.Header().Get("Content-Length"), getLength)
				}
			})
		}
	}
}

func headRouteRequest(method, path, accept, userAgent string) *http.Request {
	request := httptest.NewRequest(method, path, nil)
	request.Header.Set("Accept", accept)
	request.Header.Set("Origin", "https://example.test")
	request.Header.Set("User-Agent", userAgent)
	return request
}

func headRouteTestServer(t *testing.T, cfg *config.ServerConfig) (http.Handler, *database.Store) {
	t.Helper()
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	cfg.Server.Port = "64851"
	cfg.Server.Address = "0.0.0.0"
	cfg.Server.Privacy.Cookies.Preferences.Enabled = true
	cfg.Server.Pages.Contact = testContactPageConfig()
	cfg.Secrets.Server.Token = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	cfg.Secrets.EncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	cfg.WebUI.Theme = "dark"
	cfg.WebSecurity.CORS = "*"
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "head-routes.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureSecuritySecrets(context.Background(), false, time.Now().UTC()); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return NewWithStore(cfg, "test", store).Handler, store
}

func registeredHeadFixturePath(path string) string {
	if path == "/static/*" {
		return "/static/css/common.css"
	}
	if strings.HasSuffix(path, "/*") {
		return strings.TrimSuffix(path, "*") + "test"
	}
	return routeFixturePath(path)
}

func compareHeadRepresentationHeaders(t *testing.T, path string, get, head http.Header, volatilePolicy *regexp.Regexp) {
	t.Helper()
	keys := make(map[string]struct{}, len(get)+len(head))
	for name := range get {
		keys[http.CanonicalHeaderKey(name)] = struct{}{}
	}
	for name := range head {
		keys[http.CanonicalHeaderKey(name)] = struct{}{}
	}
	for name := range keys {
		if name == "Set-Cookie" || name == "X-Request-Id" {
			continue
		}
		if name == "Content-Length" && get.Get(name) == "" {
			continue
		}
		getValues := get.Values(name)
		headValues := head.Values(name)
		if name == "Content-Security-Policy" {
			for index := range getValues {
				getValues[index] = volatilePolicy.ReplaceAllString(getValues[index], "nonce-[value]")
			}
			for index := range headValues {
				headValues[index] = volatilePolicy.ReplaceAllString(headValues[index], "nonce-[value]")
			}
		}
		if !reflect.DeepEqual(headValues, getValues) {
			t.Errorf("HEAD %s header %s = %q, GET = %q", path, name, headValues, getValues)
		}
	}
}

func headMutableStateDigests(t *testing.T, store *database.Store) map[string][32]byte {
	t.Helper()
	state := make(map[string][32]byte)
	// PART 14 allows request/security logging and rate accounting on HEAD. Exclude
	// only those logs/counters; snapshot every other persistent main-schema table.
	// SQLite internal tables, including sqlite_sequence, plus temp/attached schemas
	// are excluded because they are not application product state.
	tables, err := store.ReadDB().Query(`SELECT name FROM main.sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*'`)
	if err != nil {
		t.Fatalf("list persistent state tables: %v", err)
	}
	var names []string
	for tables.Next() {
		var table string
		if err := tables.Scan(&table); err != nil {
			_ = tables.Close()
			t.Fatalf("read persistent table name: %v", err)
		}
		names = append(names, table)
	}
	if err := tables.Err(); err != nil {
		_ = tables.Close()
		t.Fatalf("iterate persistent table names: %v", err)
	}
	if err := tables.Close(); err != nil {
		t.Fatalf("close persistent table names: %v", err)
	}
	excluded := map[string]bool{"health_request_stats": true, "health_request_buckets": true, "rate_limits": true, "audit_log": true}
	for _, table := range names {
		if excluded[table] {
			continue
		}
		rows, err := store.ReadDB().Query(`SELECT * FROM ` + table)
		if err != nil {
			t.Fatalf("read %s state: %v", table, err)
		}
		columns, err := rows.Columns()
		if err != nil {
			_ = rows.Close()
			t.Fatalf("read %s columns: %v", table, err)
		}
		records := make([]string, 0)
		for rows.Next() {
			values := make([]any, len(columns))
			destinations := make([]any, len(columns))
			for index := range values {
				destinations[index] = &values[index]
			}
			if err := rows.Scan(destinations...); err != nil {
				_ = rows.Close()
				t.Fatalf("scan %s state: %v", table, err)
			}
			record := ""
			for index, value := range values {
				record += fmt.Sprintf("%d:%T:%v\x00", index, value, value)
			}
			records = append(records, record)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			t.Fatalf("iterate %s state: %v", table, err)
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close %s state: %v", table, err)
		}
		sort.Strings(records)
		state[table] = sha256.Sum256([]byte(strings.Join(records, "\x01")))
	}
	return state
}

func routeFixturePath(path string) string {
	path = strings.ReplaceAll(path, "{api_version}", "v1")
	for {
		start := strings.IndexByte(path, '{')
		if start < 0 {
			return path
		}
		end := strings.IndexByte(path[start:], '}')
		if end < 0 {
			return path
		}
		path = path[:start] + "test" + path[start+end+1:]
	}
}

func TestConfiguredAPIVersionSelectsCanonicalRoutes(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.Server.APIVersion = "v2"
	handler := NewWithStore(cfg, "test", nil).Handler
	inspectable, ok := handler.(routeInspectableHandler)
	if !ok {
		t.Fatalf("server handler %T does not expose its router", handler)
	}
	registered := make(map[string]bool)
	if err := chi.Walk(inspectable.routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		registered[routeDriftKey(strings.ToUpper(method), route)] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !registered["GET /api/v2/count"] || registered["GET /api/v1/count"] {
		t.Fatalf("configured v2 routes include v2=%t v1=%t", registered["GET /api/v2/count"], registered["GET /api/v1/count"])
	}
	if !registered["GET /api/v2/cli/binaries/{}"] || registered["GET /cli/binaries/{}"] {
		t.Fatal("CLI download route is not canonical and versioned")
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v2", nil))
	var root struct {
		Data struct {
			Version   string   `json:"version"`
			Endpoints []string `json:"endpoints"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &root); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || root.Data.Version != "v2" || len(root.Data.Endpoints) == 0 || !strings.HasPrefix(root.Data.Endpoints[0], "/api/v2/") {
		t.Fatalf("v2 API root response = %#v, status %d", root, response.Code)
	}
	openAPI, err := servedOpenAPISpec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openAPI, &document); err != nil {
		t.Fatal(err)
	}
	if _, ok := document.Paths["/api/v2/cli/binaries/{binary}"]; !ok {
		t.Fatal("v2 OpenAPI document omits the versioned CLI download route")
	}
	if _, ok := document.Paths["/api/v1/cli/binaries/{binary}"]; ok {
		t.Fatal("v2 OpenAPI document retains the inactive v1 CLI download route")
	}
}

func routeTestProjectRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate route drift test source")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func routeDriftKey(method, path string) string {
	key := swagger.RouteKey(swagger.Route{Method: method, Path: path})
	if strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, ".txt") {
		key = swagger.RouteKey(swagger.Route{Method: method, Path: strings.TrimSuffix(path, ".txt")})
	}
	return key
}

func registeredSetFromInventory(routes []swagger.Route) map[string]bool {
	set := make(map[string]bool, len(routes))
	for _, route := range routes {
		if !route.Prefix && route.Enabled {
			set[routeDriftKey(route.Method, route.Path)] = true
		}
	}
	return set
}

func compareRouteSets(t *testing.T, name string, expected, actual map[string]bool) {
	t.Helper()
	var missing, unexpected []string
	for route := range expected {
		if !actual[route] {
			missing = append(missing, route)
		}
	}
	for route := range actual {
		if !expected[route] {
			unexpected = append(unexpected, route)
		}
	}
	sort.Strings(missing)
	sort.Strings(unexpected)
	if len(missing) != 0 || len(unexpected) != 0 {
		t.Errorf("%s route drift: missing from %s: %v; missing from inventory: %v", name, name, missing, unexpected)
	}
}
