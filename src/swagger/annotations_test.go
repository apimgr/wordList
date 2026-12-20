package swagger

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestParseRouteInventoriesExpandsAndClassifiesRoutes(t *testing.T) {
	ai := strings.Join([]string{
		"| Endpoint | Method | Notes |",
		"|---|---|---|",
		"| `/api/{api_version}/items[/{id}]` | GET/POST | public |",
		"| `/admin/metrics` | GET | optional route when `server.metrics.enabled` is true |",
		"",
		"## Optional: `server.debug.enabled`",
		"",
		"| Endpoint | Method | Notes |",
		"|---|---|---|",
		"| /debug/error500 | GET | debug |",
	}, "\n")
	idea := strings.Join([]string{
		"### API routes",
		"",
		"| Path | Methods |",
		"|---|---|",
		"| `/api/{api_version}/items` | GET/POST |",
	}, "\n")
	routes, err := ParseRouteInventories(ai, idea, RouteOptions{
		APIVersion: "v2", AdminPath: "control", Conditions: map[string]bool{"server.metrics.enabled": false},
		Internal: []string{"/admin"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 6 {
		t.Fatalf("route count = %d; routes=%#v", len(routes), routes)
	}
	foundItem, foundDebug, foundDisabledAdmin := false, false, false
	for _, route := range routes {
		if route.Path == "/api/v2/items/{id}" && route.Method == "POST" && route.Class == RouteAPI {
			foundItem = true
		}
		if route.Path == "/debug/error500" && route.Condition == "OPTIONAL: server.debug.enabled" {
			foundDebug = true
		}
		if route.Path == "/admin/metrics" && route.Condition == "server.metrics.enabled" && !route.Enabled && route.Class == RouteInternal {
			foundDisabledAdmin = true
		}
	}
	if !foundItem || !foundDebug || !foundDisabledAdmin {
		t.Fatalf("expanded route metadata missing: item=%t debug=%t admin=%t; routes=%#v", foundItem, foundDebug, foundDisabledAdmin, routes)
	}
}

func TestParseMarkdownRouteTablesRejectsMalformedInventory(t *testing.T) {
	tests := []struct {
		name string
		text string
	}{
		{name: "short row", text: "| Path | Method |\n|---|---|\n| `/api/items` |\n"},
		{name: "plain absolute path", text: "| Path | Method |\n|---|---|\n| /api/items | GET |\n"},
		{name: "malformed backticks", text: "| Path | Method |\n|---|---|\n| ` /api/items ` | GET |\n"},
		{name: "unsupported method", text: "| Path | Method |\n|---|---|\n| `/api/items` | TRACE |\n"},
		{name: "all without prefix", text: "| Path | Method |\n|---|---|\n| `/api/items` | ALL |\n"},
		{name: "conflicting optional condition", text: "## Optional: `server.pages.debug.enabled`\n\n| Path | Method |\n|---|---|\n| `/api/items` | GET when `server.other.enabled` is true |\n"},
		{name: "optional path malformed", text: "| Path | Method |\n|---|---|\n| `/api/items]` | GET |\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseMarkdownRouteTables(test.text, RouteOptions{}); err == nil {
				t.Fatal("malformed route inventory succeeded")
			}
		})
	}
	if _, err := ParseRouteInventories("", "# IDEA", RouteOptions{}); err == nil || !strings.Contains(err.Error(), "missing required") {
		t.Fatalf("missing API route heading error = %v", err)
	}
	if _, err := ParseRouteInventories("", "### API routes\nno table", RouteOptions{}); err == nil {
		t.Fatal("empty IDEA route inventory succeeded")
	}
}

func TestMarkdownRouteParsingHelpers(t *testing.T) {
	if _, found := markdownHeadingSection("# Other\nbody", "### API routes"); found {
		t.Fatal("missing heading was found")
	}
	if section, found := markdownHeadingSection("### API routes\nbody\n#### Child\nchild\n### Next\nnext", "### API routes"); !found || !strings.Contains(section, "#### Child") || strings.Contains(section, "### Next") {
		t.Fatalf("heading section = %q, %t", section, found)
	}
	if path, method := routeColumnIndexes([]string{"Name", "Route", "Methods"}); path != 1 || method != 2 {
		t.Fatalf("column indexes = %d, %d", path, method)
	}
	if got := markdownCells(" | a | c | "); len(got) != 2 || strings.TrimSpace(got[0]) != "a" {
		t.Fatalf("markdown cells = %#v", got)
	}
	if !isMarkdownSeparator("| :--- | ---: |") || isMarkdownSeparator("| --- | nope |") || !isMarkdownTableRow("| a | b |") || isMarkdownTableRow("a | b") {
		t.Fatal("Markdown table row/separator recognition failed")
	}
	if !isIllustrativeRouteTable("For example, this is not a route inventory") || isIllustrativeRouteTable("Canonical routes") {
		t.Fatal("illustrative table recognition failed")
	}
	if got := optionalTableCondition("This is Optional: `server.feature.enabled`."); got != "OPTIONAL: server.feature.enabled" {
		t.Fatalf("optional condition = %q", got)
	}
	if got := routeCondition("Optional route when `server.feature.enabled` is true"); got != "server.feature.enabled" {
		t.Fatalf("row condition = %q", got)
	}
	if !strings.Contains(precedingTableIntro([]string{"text", "", "| Path | Method |"}, 2), "text") {
		t.Fatal("table introduction was not collected")
	}
}

func TestDebugFlagHeadingConditionsNestedRouteTables(t *testing.T) {
	ai := strings.Join([]string{
		"## Debug Endpoints (Debug Flag On Only)",
		"",
		"### pprof Endpoints",
		"",
		"| Endpoint | Method | Purpose |",
		"|---|---|---|",
		"| `/debug/pprof` | GET | Index |",
	}, "\n")
	for _, enabled := range []bool{false, true} {
		routes, err := parseMarkdownRouteTables(ai, RouteOptions{Conditions: map[string]bool{"DEBUG": enabled}})
		if err != nil {
			t.Fatalf("parse debug endpoint inventory with enabled=%t: %v", enabled, err)
		}
		if len(routes) != 1 || routes[0].Condition != "DEBUG" || routes[0].Enabled != enabled {
			t.Fatalf("debug endpoint route with enabled=%t = %#v", enabled, routes)
		}
	}
}

func TestRouteMethodsOptionalPathsAndClassification(t *testing.T) {
	if methods, prefix, err := parseRouteMethods("GET,POST", "/api/items"); err != nil || prefix || strings.Join(methods, ",") != "GET,POST" {
		t.Fatalf("explicit methods = %v, %t, %v", methods, prefix, err)
	}
	if methods, prefix, err := parseRouteMethods("ALL", "/debug/*"); err != nil || !prefix || len(methods) != 1 {
		t.Fatalf("prefix methods = %v, %t, %v", methods, prefix, err)
	}
	for _, cell := range []string{"", "TRACE", "GET/ALL"} {
		if _, _, err := parseRouteMethods(cell, "/api/*"); err == nil {
			t.Errorf("parseRouteMethods(%q) succeeded", cell)
		}
	}
	if got, err := expandOptionalPath("/api/items[/{id}]"); err != nil || strings.Join(got, ",") != "/api/items,/api/items/{id}" {
		t.Fatalf("optional path expansion = %v, %v", got, err)
	}
	for _, path := range []string{"/api/items]", "/api/items[", "/api/items[id]", "/api/items[/{id}[x]]"} {
		if _, err := expandOptionalPath(path); err == nil {
			t.Errorf("expandOptionalPath(%q) succeeded", path)
		}
	}
	if ClassifyRoute("/api/v1/items", nil) != RouteAPI || ClassifyRoute("/server/about", nil) != RoutePage || ClassifyRoute("/tor/control", nil) != RouteInternal || ClassifyRoute("/custom", []string{"/custom"}) != RouteInternal {
		t.Fatal("route classification mismatch")
	}
	if got := RouteKey(Route{Method: "get", Path: "/api/items/{id}.json"}); got != "GET /api/items/{}.json" {
		t.Fatalf("route key = %q", got)
	}
}

func TestStrictUniqueRoutesMergesRootMetricsAliasConditions(t *testing.T) {
	for _, path := range []string{"/metrics", "/metrics/{service}"} {
		for _, condition := range []string{"metrics.root.enabled", "server.metrics.root.enabled"} {
			plain := Route{Method: "GET", Path: path, Class: RouteInternal, Enabled: true}
			conditional := Route{Method: "GET", Path: path, Class: RouteInternal, Condition: condition, Enabled: false}
			for _, routes := range [][]Route{{plain, conditional}, {conditional, plain}} {
				got, err := strictUniqueRoutes(routes)
				if err != nil {
					t.Fatalf("strictUniqueRoutes(%q, %q): %v", path, condition, err)
				}
				if len(got) != 1 || got[0].Condition != condition || got[0].Enabled {
					t.Fatalf("strictUniqueRoutes(%q, %q) = %#v; want one disabled conditional route", path, condition, got)
				}
			}
		}
	}
}

func TestOpenAPIRoutesHandlesServersErrorsAndDuplicateMetadata(t *testing.T) {
	if _, err := OpenAPIRoutes([]byte("{")); err == nil {
		t.Fatal("malformed JSON succeeded")
	}
	if _, err := OpenAPIRoutes([]byte(`{"openapi":"3.0.3"}`)); err == nil {
		t.Fatal("document without paths succeeded")
	}
	if _, err := OpenAPIRoutes([]byte(`{"paths":{"/x":"bad"}}`)); err == nil {
		t.Fatal("invalid path item succeeded")
	}
	if _, err := OpenAPIRoutes([]byte(`{"paths":{"/x":{"get":"bad"}}}`)); err == nil {
		t.Fatal("invalid operation succeeded")
	}
	document := []byte(`{"servers":[{"url":"/api/v1"}],"paths":{"/words":{"servers":[{"url":"/api/v2"}],"get":{"x-mounted-when":"server.words.enabled"},"post":{}},"/server/about":{"get":{}},"/metrics":{"get":{}}}}`)
	routes, err := OpenAPIRoutes(document)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 4 {
		t.Fatalf("OpenAPI route count = %d; routes=%#v", len(routes), routes)
	}
	if _, err := strictUniqueRoutes([]Route{{Method: "GET", Path: "/x", Class: RoutePage}, {Method: "GET", Path: "/x", Class: RouteAPI}}); err == nil {
		t.Fatal("conflicting duplicate routes succeeded")
	}
	if routes, err := strictUniqueRoutes([]Route{{Method: "GET", Path: "/x"}, {Method: "GET", Path: "/x"}}); err != nil || len(routes) != 1 {
		t.Fatalf("identical duplicate routes = %#v, %v", routes, err)
	}
}

func TestGenerateOpenAPIDocumentNormalizesSchemaAndRejectsInvalidSources(t *testing.T) {
	source, err := OpenAPISource()
	if err != nil {
		t.Fatal(err)
	}
	generated, err := GenerateOpenAPIDocument(source)
	if err != nil {
		t.Fatal(err)
	}
	checkedIn, err := os.ReadFile("openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(generated) != string(checkedIn) {
		t.Fatal("checked-in OpenAPI document is stale; run go generate ./src/swagger")
	}
	var document map[string]any
	if err := json.Unmarshal(generated, &document); err != nil {
		t.Fatal(err)
	}
	paths, ok := document["paths"].(map[string]any)
	if !ok || paths["/mcp"] == nil || paths["/api/swagger"] == nil || paths["/server/graphql"] == nil {
		t.Fatalf("generated aliases or GraphQL route missing: %v", document["paths"])
	}
	for _, input := range []string{"{", `{"openapi":"3.0.3"}`, `{"paths":{"/server/graphql":{}}}`, `{"paths":{"/x":"bad"}}`} {
		if _, err := GenerateOpenAPIDocument([]byte(input)); err == nil {
			t.Errorf("GenerateOpenAPIDocument(%s) succeeded", input)
		}
	}
	if _, err := cloneOpenAPIValue(make(chan int)); err == nil {
		t.Fatal("unencodable OpenAPI value cloned successfully")
	}
	if err := addGraphQLReadOperation(map[string]any{}); err == nil {
		t.Fatal("GraphQL GET operation was added without a path")
	}
}

func TestOpenAPIDocumentTranslations(t *testing.T) {
	if got := TranslateOpenAPIText("es", "Word count"); got != "Recuento de palabras" {
		t.Fatalf("Spanish OpenAPI text = %q", got)
	}
	if got := TranslateOpenAPIText("en", "Word count"); got != "Word count" {
		t.Fatalf("English OpenAPI text = %q", got)
	}
	missing := "A source string without a translation key"
	if got := TranslateOpenAPIText("es", missing); got != missing {
		t.Fatalf("missing OpenAPI translation = %q; want source fallback", got)
	}
	var localized map[string]interface{}
	if err := json.Unmarshal(OpenAPIDocument("es"), &localized); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(OpenAPIDocument("es")), "Recuento de palabras") {
		t.Fatal("localized OpenAPI document did not translate a generated description")
	}
}
