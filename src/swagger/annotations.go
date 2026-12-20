package swagger

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	pathTokenPattern     = regexp.MustCompile(`^` + "`" + `(/[^` + "`" + `]*|\{base\}/[^` + "`" + `]*)` + "`" + `$`)
	pathParameterPattern = regexp.MustCompile(`\{[^{}]+\}`)
)

type RouteClass string

const (
	RouteAPI      RouteClass = "API"
	RoutePage     RouteClass = "PAGE"
	RouteInternal RouteClass = "INTERNAL"
)

type Route struct {
	Method    string
	Path      string
	Class     RouteClass
	Prefix    bool
	Condition string
	Enabled   bool
}

type RouteOptions struct {
	APIVersion string
	AdminPath  string
	Conditions map[string]bool
	BaseRoutes []string
	Internal   []string
}

var supportedMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true,
	"PATCH": true, "DELETE": true, "OPTIONS": true,
}

// ParseRouteInventories reads only methoded Markdown tables with explicit path and method columns.
func ParseRouteInventories(ai, idea string, options RouteOptions) ([]Route, error) {
	ideaSection, found := markdownHeadingSection(idea, "### API routes")
	if !found {
		return nil, errors.New("IDEA.md is missing required ### API routes inventory")
	}
	if options.APIVersion == "" {
		options.APIVersion = "v1"
	}
	if options.AdminPath == "" {
		options.AdminPath = "admin"
	}
	aiRoutes, err := parseMarkdownRouteTables(ai, options)
	if err != nil {
		return nil, fmt.Errorf("AI.md route inventory: %w", err)
	}
	ideaRoutes, err := parseMarkdownRouteTables(ideaSection, options)
	if err != nil {
		return nil, fmt.Errorf("IDEA.md route inventory: %w", err)
	}
	if len(ideaRoutes) == 0 {
		return nil, errors.New("IDEA.md ### API routes has no methoded route inventory")
	}
	return strictUniqueRoutes(append(aiRoutes, ideaRoutes...))
}

func parseMarkdownRouteTables(markdown string, options RouteOptions) ([]Route, error) {
	lines := strings.Split(markdown, "\n")
	var routes []Route
	inFence := false
	type optionalSection struct {
		level     int
		condition string
	}
	var optionalSections []optionalSection
	for index := 0; index < len(lines); index++ {
		trimmed := strings.TrimSpace(lines[index])
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if !inFence && strings.HasPrefix(trimmed, "#") {
			level := len(trimmed) - len(strings.TrimLeft(trimmed, "#"))
			for len(optionalSections) > 0 && optionalSections[len(optionalSections)-1].level >= level {
				optionalSections = optionalSections[:len(optionalSections)-1]
			}
			if condition := optionalTableCondition(trimmed); condition != "" {
				optionalSections = append(optionalSections, optionalSection{level: level, condition: condition})
			}
		}
		if inFence || !isMarkdownTableRow(trimmed) || index+1 >= len(lines) || !isMarkdownSeparator(strings.TrimSpace(lines[index+1])) {
			continue
		}
		header := markdownCells(trimmed)
		pathIndex, methodIndex := routeColumnIndexes(header)
		if pathIndex < 0 || methodIndex < 0 {
			continue
		}
		intro := precedingTableIntro(lines, index)
		if isIllustrativeRouteTable(intro) {
			continue
		}
		sectionCondition := ""
		if len(optionalSections) != 0 {
			sectionCondition = optionalSections[len(optionalSections)-1].condition
		}
		for rowIndex := index + 2; rowIndex < len(lines) && isMarkdownTableRow(strings.TrimSpace(lines[rowIndex])); rowIndex++ {
			cells := markdownCells(strings.TrimSpace(lines[rowIndex]))
			if pathIndex >= len(cells) || methodIndex >= len(cells) {
				return nil, fmt.Errorf("line %d: route row has fewer cells than its header", rowIndex+1)
			}
			pathCell, methodCell := strings.TrimSpace(cells[pathIndex]), strings.TrimSpace(cells[methodIndex])
			var routePath string
			if !strings.HasPrefix(pathCell, "`") {
				if strings.Contains(strings.ToLower(sectionCondition), "debug") && strings.HasPrefix(pathCell, "/debug/") {
					routePath = pathCell
				} else if strings.HasPrefix(pathCell, "/") || strings.HasPrefix(pathCell, "{base}") {
					return nil, fmt.Errorf("line %d: route path must be exactly one backticked absolute path", rowIndex+1)
				} else {
					continue
				}
			} else {
				match := pathTokenPattern.FindStringSubmatch(pathCell)
				if match == nil {
					return nil, fmt.Errorf("line %d: route path must be exactly one backticked absolute path", rowIndex+1)
				}
				routePath = match[1]
			}
			rowCondition := routeCondition(strings.Join(cells, " "))
			if rowCondition != "" && sectionCondition != "" && rowCondition != sectionCondition {
				return nil, fmt.Errorf("line %d: row condition %q conflicts with OPTIONAL section condition %q", rowIndex+1, rowCondition, sectionCondition)
			}
			condition := rowCondition
			if condition == "" {
				condition = sectionCondition
			}
			if condition == "" {
				condition = optionalTableCondition(intro)
			}
			enabled := true
			if condition != "" && options.Conditions != nil {
				enabled = options.Conditions[condition]
			}
			methods, prefix, err := parseRouteMethods(methodCell, routePath)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", rowIndex+1, err)
			}
			paths, err := expandOptionalPath(routePath)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", rowIndex+1, err)
			}
			for _, expandedPath := range paths {
				basePaths := []string{expandedPath}
				if strings.Contains(expandedPath, "{base}") {
					basePaths = nil
					for _, base := range options.BaseRoutes {
						basePaths = append(basePaths, strings.ReplaceAll(expandedPath, "{base}", strings.TrimRight(base, "/")))
					}
				}
				for _, path := range basePaths {
					path = strings.ReplaceAll(path, "{api_version}", options.APIVersion)
					path = strings.ReplaceAll(path, "{admin_path}", options.AdminPath)
					if strings.Contains(path, "{base}") {
						continue
					}
					if strings.HasSuffix(path, ".txt") && strings.HasPrefix(path, "/api/") {
						path = strings.TrimSuffix(path, ".txt")
					}
					class := classifyRoute(path, options.Internal)
					for _, method := range methods {
						routes = append(routes, Route{Method: method, Path: path, Class: class, Prefix: prefix, Condition: condition, Enabled: enabled})
					}
				}
			}
		}
		index++
	}
	return routes, nil
}

func markdownHeadingSection(markdown, heading string) (string, bool) {
	lines := strings.Split(markdown, "\n")
	start := -1
	level := strings.Count(heading, "#")
	for index, line := range lines {
		if strings.TrimSpace(line) == heading {
			start = index + 1
			break
		}
	}
	if start < 0 {
		return "", false
	}
	end := len(lines)
	for index := start; index < len(lines); index++ {
		trimmed := strings.TrimSpace(lines[index])
		if strings.HasPrefix(trimmed, "#") && len(trimmed)-len(strings.TrimLeft(trimmed, "#")) <= level {
			end = index
			break
		}
	}
	return strings.Join(lines[start:end], "\n"), true
}

func routeColumnIndexes(header []string) (int, int) {
	pathIndex, methodIndex := -1, -1
	for index, cell := range header {
		name := strings.ToLower(strings.Trim(strings.TrimSpace(cell), "`* "))
		switch name {
		case "endpoint", "path", "route":
			pathIndex = index
		case "method", "methods":
			methodIndex = index
		}
	}
	return pathIndex, methodIndex
}

func parseRouteMethods(cell, path string) ([]string, bool, error) {
	cell = strings.ToUpper(strings.TrimSpace(cell))
	if cell == "ALL" {
		if !strings.HasSuffix(path, "/*") {
			return nil, false, errors.New("ALL is valid only for a /* prefix route")
		}
		return []string{"ALL"}, true, nil
	}
	if strings.Contains(cell, "ALL") {
		return nil, false, errors.New("ALL cannot be combined with explicit methods")
	}
	cell = strings.ReplaceAll(cell, ",", "/")
	parts := strings.Split(cell, "/")
	methods := make([]string, 0, len(parts))
	for _, part := range parts {
		method := strings.TrimSpace(part)
		if !supportedMethods[method] {
			return nil, false, fmt.Errorf("unsupported or missing HTTP method %q", method)
		}
		methods = append(methods, method)
	}
	if len(methods) == 0 {
		return nil, false, errors.New("route method is missing")
	}
	return methods, false, nil
}

func expandOptionalPath(path string) ([]string, error) {
	open := strings.IndexByte(path, '[')
	if open < 0 {
		if strings.Contains(path, "]") {
			return nil, errors.New("optional path segment has an unmatched closing bracket")
		}
		return []string{path}, nil
	}
	close := strings.IndexByte(path[open+1:], ']')
	if close < 0 || strings.Contains(path[open+1:], "[") || strings.Contains(path[open+close+2:], "]") {
		return nil, errors.New("optional path segment brackets are malformed")
	}
	close += open + 1
	inner := path[open+1 : close]
	if inner == "" || !strings.HasPrefix(inner, "/") {
		return nil, errors.New("optional path segment must contain a slash-prefixed suffix")
	}
	without := path[:open] + path[close+1:]
	with := path[:open] + inner + path[close+1:]
	return []string{without, with}, nil
}

func classifyRoute(path string, internal []string) RouteClass {
	for _, prefix := range append([]string{"/metrics", "/api/metrics", "/server/metrics", "/api/v1/server/metrics", "/debug", "/tor", "/server/tor", "/api/v1/server/tor", "/api/tor"}, internal...) {
		if path == prefix || strings.HasPrefix(path, strings.TrimRight(prefix, "*")+"/") || strings.HasPrefix(path, prefix+"/") {
			return RouteInternal
		}
	}
	if strings.HasPrefix(path, "/api/") || path == "/mcp" {
		return RouteAPI
	}
	return RoutePage
}

// ClassifyRoute reports the contract class for a concrete path.
func ClassifyRoute(path string, internal []string) RouteClass {
	return classifyRoute(path, internal)
}

func routeCondition(row string) string {
	lower := strings.ToLower(row)
	start := 0
	for {
		index := strings.Index(lower[start:], "when ")
		if index < 0 {
			return ""
		}
		begin := start + index + len("when ")
		remainder := lower[begin:]
		context := lower[:start+index]
		if !strings.Contains(context, "alias") && !strings.Contains(context, "route") && !strings.Contains(context, "mounted") && !strings.Contains(context, "optional") {
			start = begin
			continue
		}
		for _, marker := range []string{" is `true`", " is true", ": true", "=true", " is enabled"} {
			if end := strings.Index(remainder, marker); end >= 0 {
				key := strings.Trim(strings.TrimSpace(remainder[:end]), "`*_ .,:;()")
				if strings.Contains(key, ".") && strings.IndexFunc(key, func(r rune) bool {
					return (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune("_.-", r)
				}) < 0 {
					return key
				}
			}
		}
		start = begin
	}
}

func optionalTableCondition(intro string) string {
	lower := strings.ToLower(intro)
	if strings.Contains(lower, "debug endpoints") && strings.Contains(lower, "debug flag on only") {
		return "DEBUG"
	}
	index := strings.LastIndex(lower, "optional:")
	if index < 0 {
		return ""
	}
	condition := strings.TrimSpace(intro[index+len("optional:"):])
	condition = strings.Trim(condition, "`* .()")
	if condition == "" {
		return ""
	}
	return "OPTIONAL: " + condition
}

func isIllustrativeRouteTable(intro string) bool {
	lower := strings.ToLower(intro)
	for _, marker := range []string{
		"illustrative", "for example", "for illustration", "non-normative",
		"not a route inventory", "example route only", "generic rest row", "generic route example",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isMarkdownTableRow(line string) bool {
	return strings.HasPrefix(line, "|") && strings.HasSuffix(line, "|")
}

func isMarkdownSeparator(line string) bool {
	if !isMarkdownTableRow(line) {
		return false
	}
	for _, cell := range markdownCells(line) {
		cell = strings.TrimSpace(cell)
		if cell == "" || strings.Trim(cell, ":- ") != "" {
			return false
		}
	}
	return true
}

func markdownCells(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSuffix(line, "|")
	return strings.Split(line, "|")
}

func precedingTableIntro(lines []string, index int) string {
	start := index - 1
	for start >= 0 && strings.TrimSpace(lines[start]) == "" {
		start--
	}
	end := start
	for start >= 0 && strings.TrimSpace(lines[start]) != "" && !isMarkdownTableRow(strings.TrimSpace(lines[start])) {
		start--
	}
	return strings.Join(lines[start+1:end+1], " ")
}

// OpenAPIRoutes returns concrete method/path pairs from an OpenAPI JSON document.
func OpenAPIRoutes(document []byte, internal ...string) ([]Route, error) {
	var spec struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &spec); err != nil {
		return nil, fmt.Errorf("decode OpenAPI JSON: %w", err)
	}
	if spec.Paths == nil {
		return nil, errors.New("OpenAPI document has no paths object")
	}
	var routes []Route
	for path, rawItem := range spec.Paths {
		var item struct {
			Servers []struct {
				URL string `json:"url"`
			} `json:"servers"`
			Operations map[string]json.RawMessage `json:"-"`
		}
		var itemMap map[string]json.RawMessage
		if err := json.Unmarshal(rawItem, &itemMap); err != nil {
			return nil, fmt.Errorf("decode OpenAPI path %q: %w", path, err)
		}
		if err := json.Unmarshal(rawItem, &item); err != nil {
			return nil, fmt.Errorf("decode OpenAPI path %q: %w", path, err)
		}
		serverURL := "/api/v1"
		if len(spec.Servers) > 0 {
			serverURL = spec.Servers[0].URL
		}
		if len(item.Servers) > 0 {
			serverURL = item.Servers[0].URL
		}
		fullPath := path
		if serverURL != "/" && serverURL != "" {
			fullPath = strings.TrimRight(serverURL, "/") + "/" + strings.TrimLeft(path, "/")
			if path == "/" {
				fullPath = strings.TrimRight(serverURL, "/") + "/"
			}
		}
		for method := range itemMap {
			method = strings.ToUpper(method)
			if supportedMethods[method] {
				var operation struct {
					MountedWhen string `json:"x-mounted-when"`
				}
				if err := json.Unmarshal(itemMap[strings.ToLower(method)], &operation); err != nil {
					return nil, fmt.Errorf("decode OpenAPI operation %s %s: %w", method, fullPath, err)
				}
				routes = append(routes, Route{Method: method, Path: fullPath, Class: classifyRoute(fullPath, internal), Condition: operation.MountedWhen})
			}
		}
	}
	return strictUniqueRoutes(routes)
}

// GenerateOpenAPIDocument builds the embedded API document from the Go annotations source.
func GenerateOpenAPIDocument(source []byte) ([]byte, error) {
	var document map[string]interface{}
	if err := json.Unmarshal(source, &document); err != nil {
		return nil, fmt.Errorf("decode OpenAPI annotations: %w", err)
	}
	paths, ok := document["paths"].(map[string]interface{})
	if !ok {
		return nil, errors.New("OpenAPI annotations have no paths object")
	}
	globalServer := "/api/v1"
	if servers, ok := document["servers"].([]interface{}); ok && len(servers) > 0 {
		if server, ok := servers[0].(map[string]interface{}); ok {
			if value, ok := server["url"].(string); ok && value != "" {
				globalServer = value
			}
		}
	}
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("OpenAPI path %q is not an object", path)
		}
		serverURL := globalServer
		if servers, ok := item["servers"].([]interface{}); ok && len(servers) > 0 {
			if server, ok := servers[0].(map[string]interface{}); ok {
				if value, ok := server["url"].(string); ok && value != "" {
					serverURL = value
				}
			}
		}
		fullPath := resolveOpenAPIPath(serverURL, path)
		for key := range item {
			method := strings.ToUpper(key)
			if !supportedMethods[method] {
				continue
			}
			if classifyRoute(fullPath, nil) != RouteAPI {
				delete(item, key)
			}
		}
		if !hasOpenAPIOperation(item) {
			delete(paths, path)
		}
	}
	if err := addGraphQLReadOperation(paths); err != nil {
		return nil, err
	}
	for alias, canonical := range map[string]string{
		"/api/swagger": "/server/swagger",
		"/api/graphql": "/server/graphql",
		"/api/healthz": "/server/healthz",
		"/api/mcp":     "/server/mcp",
		"/mcp":         "/server/mcp",
	} {
		canonicalItem, ok := paths[canonical].(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("OpenAPI source is missing alias source %s", canonical)
		}
		cloned, err := cloneOpenAPIValue(canonicalItem)
		if err != nil {
			return nil, err
		}
		cloned["servers"] = []interface{}{map[string]interface{}{"url": "/"}}
		setOpenAPIAliasOperationIDs(alias, cloned)
		paths[alias] = cloned
	}
	if err := validateOpenAPIOperationIDs(paths); err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode generated OpenAPI document: %w", err)
	}
	return append(encoded, '\n'), nil
}

func validateOpenAPIOperationIDs(paths map[string]interface{}) error {
	seen := make(map[string]string)
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]interface{})
		if !ok {
			continue
		}
		for method, rawOperation := range item {
			if !supportedMethods[strings.ToUpper(method)] {
				continue
			}
			operation, ok := rawOperation.(map[string]interface{})
			if !ok {
				return fmt.Errorf("OpenAPI operation %s %s is not an object", strings.ToUpper(method), path)
			}
			operationID, ok := operation["operationId"].(string)
			if !ok || operationID == "" {
				return fmt.Errorf("OpenAPI operation %s %s has no operationId", strings.ToUpper(method), path)
			}
			if previous, exists := seen[operationID]; exists {
				return fmt.Errorf("OpenAPI operationId %q is duplicated by %s and %s %s", operationID, previous, strings.ToUpper(method), path)
			}
			seen[operationID] = strings.ToUpper(method) + " " + path
		}
	}
	return nil
}

// ValidateOpenAPIOperationIDs checks required operation identifiers for the complete document.
func ValidateOpenAPIOperationIDs(document []byte) error {
	var decoded map[string]interface{}
	if err := json.Unmarshal(document, &decoded); err != nil {
		return fmt.Errorf("decode OpenAPI document: %w", err)
	}
	paths, ok := decoded["paths"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI document has no paths object")
	}
	return validateOpenAPIOperationIDs(paths)
}

func setOpenAPIAliasOperationIDs(alias string, item map[string]interface{}) {
	operationIDs := map[string]string{
		"/api/swagger:get":  "getApiSwagger",
		"/api/graphql:get":  "getApiGraphqlQuery",
		"/api/graphql:post": "postApiGraphql",
		"/api/healthz:get":  "getApiHealthz",
		"/api/mcp:post":     "postApiMcp",
		"/mcp:post":         "postRootMcp",
	}
	for method, rawOperation := range item {
		if !supportedMethods[strings.ToUpper(method)] {
			continue
		}
		operation, ok := rawOperation.(map[string]interface{})
		if !ok {
			continue
		}
		if operationID, ok := operationIDs[alias+":"+strings.ToLower(method)]; ok {
			operation["operationId"] = operationID
		}
	}
}

func resolveOpenAPIPath(serverURL, path string) string {
	if serverURL == "/" || serverURL == "" {
		return path
	}
	base := strings.TrimRight(serverURL, "/")
	if path == "/" {
		return base + "/"
	}
	return base + "/" + strings.TrimLeft(path, "/")
}

func hasOpenAPIOperation(item map[string]interface{}) bool {
	for key := range item {
		if supportedMethods[strings.ToUpper(key)] {
			return true
		}
	}
	return false
}

func cloneOpenAPIValue[T any](value T) (T, error) {
	var clone T
	encoded, err := json.Marshal(value)
	if err != nil {
		return clone, err
	}
	if err := json.Unmarshal(encoded, &clone); err != nil {
		return clone, err
	}
	return clone, nil
}

func addGraphQLReadOperation(paths map[string]interface{}) error {
	item, ok := paths["/server/graphql"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI source is missing /server/graphql")
	}
	if _, exists := item["get"]; exists {
		return nil
	}
	item["get"] = map[string]interface{}{
		"summary":     "Execute a read-only GraphQL query over GET",
		"operationId": "getServerGraphqlQuery",
		"description": "GET accepts query, optional variables as a JSON object, and optional operationName. Only query operations are supported. Without query, the endpoint returns usage guidance.",
		"parameters": []interface{}{
			map[string]interface{}{"name": "query", "in": "query", "required": false, "schema": map[string]interface{}{"type": "string", "maxLength": 4096}},
			map[string]interface{}{"name": "variables", "in": "query", "required": false, "schema": map[string]interface{}{"type": "string"}},
			map[string]interface{}{"name": "operationName", "in": "query", "required": false, "schema": map[string]interface{}{"type": "string"}},
		},
		"responses": map[string]interface{}{
			"200": map[string]interface{}{"description": "GraphQL query result or usage guidance", "content": map[string]interface{}{"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object"}}}},
			"400": map[string]interface{}{"description": "Invalid query parameters"},
		},
	}
	return nil
}

func strictUniqueRoutes(routes []Route) ([]Route, error) {
	seen := make(map[string]Route, len(routes))
	for _, route := range routes {
		key := strings.ToUpper(route.Method) + " " + route.Path
		if previous, exists := seen[key]; exists {
			if previous.Class != route.Class || previous.Prefix != route.Prefix || previous.Condition != route.Condition || previous.Enabled != route.Enabled {
				if isRootMetricsAlias(key) && previous.Class == RouteInternal && route.Class == RouteInternal && previous.Condition == "" && isMetricsRootCondition(route.Condition) {
					seen[key] = route
					continue
				}
				if isRootMetricsAlias(key) && previous.Class == RouteInternal && route.Class == RouteInternal && isMetricsRootCondition(previous.Condition) && route.Condition == "" {
					continue
				}
				return nil, fmt.Errorf("route %s has conflicting metadata: (%s, prefix=%t, condition=%q, enabled=%t) and (%s, prefix=%t, condition=%q, enabled=%t)", key, previous.Class, previous.Prefix, previous.Condition, previous.Enabled, route.Class, route.Prefix, route.Condition, route.Enabled)
			}
			continue
		}
		seen[key] = route
	}
	result := make([]Route, 0, len(seen))
	for _, route := range seen {
		result = append(result, route)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Path == result[j].Path {
			return result[i].Method < result[j].Method
		}
		return result[i].Path < result[j].Path
	})
	return result, nil
}

func isRootMetricsAlias(key string) bool {
	return key == "GET /metrics" || key == "GET /metrics/{service}"
}

func isMetricsRootCondition(condition string) bool {
	condition = strings.TrimPrefix(strings.ToLower(condition), "server.")
	return condition == "metrics.root.enabled"
}

// RouteKey provides a stable key for route-set comparisons.
func RouteKey(route Route) string {
	path := route.Path
	if strings.HasSuffix(path, "/*") {
		path = strings.TrimSuffix(path, "*") + "{}"
	}
	parts := strings.Split(pathParameterPattern.ReplaceAllString(path, "{}"), "/")
	for index, part := range parts {
		if strings.Contains(part, "{}") && part != "{}" && !strings.HasPrefix(part, "{}.") {
			suffix := part[strings.LastIndex(part, "}")+1:]
			if suffix == "" {
				parts[index] = "{}"
			}
		}
	}
	return strings.ToUpper(route.Method) + " " + strings.Join(parts, "/")
}
