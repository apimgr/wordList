package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/go-chi/chi/v5"
)

const mcpProtocolVersion = "2026-07-28"

type mcpDispatchContextKey struct{}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
	Method      string         `json:"-"`
	Path        string         `json:"-"`
	Operation   map[string]any `json:"-"`
	Operator    bool           `json:"-"`
}

func mcpHandler(cfg *config.ServerConfig, store *database.Store, api http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		response := &mcpAuditResponseWriter{ResponseWriter: w}
		w = response
		defer func() {
			if response.status >= http.StatusBadRequest && response.status != http.StatusUnauthorized && response.status != http.StatusTooManyRequests {
				recordSecurityAudit(r, "security.suspicious_activity", map[string]any{
					"endpoint": r.URL.Path, "protocol_method": r.Header.Get("Mcp-Method"), "status": response.status,
				}, "MCP request rejected")
			}
		}()
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeAPIErrorKey(w, r, http.StatusMethodNotAllowed, "error.method_not_allowed", nil)
			return
		}
		if !mcpOriginAllowed(cfg, r) {
			writeAPIErrorKey(w, r, http.StatusForbidden, "errors.origin_not_allowed", nil)
			return
		}
		if !validAuthorizationToken(r, cfg, store) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeMCPError(w, http.StatusUnauthorized, nil, -32001, "Unauthorized", nil)
			return
		}
		mediaType, _, mediaTypeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mediaTypeErr != nil || !strings.EqualFold(mediaType, "application/json") {
			writeAPIErrorKey(w, r, http.StatusUnsupportedMediaType, "errors.mcp_json_required", nil)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.invalid_mcp_body", nil)
			return
		}
		if !json.Valid(body) {
			writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.invalid_mcp_body", nil)
			return
		}
		var message any
		if err := json.Unmarshal(body, &message); err != nil {
			writeAPIErrorKey(w, r, http.StatusBadRequest, "errors.invalid_mcp_body", nil)
			return
		}
		fields, ok := message.(map[string]any)
		if !ok {
			writeMCPError(w, http.StatusBadRequest, nil, -32600, "Invalid Request", nil)
			return
		}
		protocolMethod, _ := fields["method"].(string)
		protocolVersion := r.Header.Get("MCP-Protocol-Version")
		if protocolMethod == "initialize" || protocolVersion != "" && protocolVersion != mcpProtocolVersion {
			var request mcpRequest
			var requestID json.RawMessage
			if json.Unmarshal(body, &request) == nil && validMCPRequestShape(message, request) {
				requestID = request.ID
			}
			writeMCPError(w, http.StatusBadRequest, requestID, -32022, "Unsupported protocol version", map[string]any{"supported": []string{mcpProtocolVersion}, "requested": protocolVersion})
			return
		}
		var request mcpRequest
		if err := json.Unmarshal(body, &request); err != nil || !validMCPRequestShape(message, request) {
			writeMCPError(w, http.StatusBadRequest, nil, -32600, "Invalid Request", nil)
			return
		}
		protocolMeta, capabilitiesPresent := mcpProtocolMetadata(request.Params)
		if protocolVersion == "" || request.JSONRPC != "2.0" || protocolMeta != mcpProtocolVersion || !capabilitiesPresent || r.Header.Get("Mcp-Method") != request.Method {
			writeMCPError(w, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch", nil)
			return
		}
		if mcpMethodNeedsNameHeader(request.Method) {
			name, ok := mcpHeaderName(r.Header.Get("Mcp-Name"))
			var params struct {
				Name string `json:"name"`
				URI  string `json:"uri"`
			}
			decodeErr := json.Unmarshal(request.Params, &params)
			expected := params.Name
			if request.Method == "resources/read" {
				expected = params.URI
			}
			if decodeErr != nil || !ok || name == "" || name != expected {
				writeMCPError(w, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch", nil)
				return
			}
		}
		responseWriter := http.ResponseWriter(w)
		var notificationRecorder *mcpResponseRecorder
		if len(bytes.TrimSpace(request.ID)) == 0 {
			notificationRecorder = &mcpResponseRecorder{header: w.Header().Clone()}
			responseWriter = notificationRecorder
		}
		switch request.Method {
		case "tools/list":
			tools, err := mcpToolsForLanguage(i18n.LanguageFromRequest(r), cfg)
			if err != nil {
				writeMCPError(responseWriter, http.StatusInternalServerError, request.ID, -32603, "Internal error", nil)
				return
			}
			writeMCPResult(responseWriter, request.ID, map[string]any{"tools": filterMCPToolsForScope(tools, mcpOperatorToken(cfg, r), tokenScopeForRequest(r, cfg, store))})
		case "tools/call":
			mcpCallTool(responseWriter, r, request, api, cfg, store)
		case "ping":
			writeMCPResult(responseWriter, request.ID, map[string]any{})
		default:
			writeMCPError(responseWriter, http.StatusNotFound, request.ID, -32601, "Method not found", nil)
		}
		if notificationRecorder != nil {
			if notificationRecorder.status >= http.StatusBadRequest {
				for key, values := range notificationRecorder.header {
					w.Header()[key] = append([]string(nil), values...)
				}
				w.WriteHeader(notificationRecorder.status)
				_, _ = w.Write(notificationRecorder.body.Bytes())
				return
			}
			w.WriteHeader(http.StatusAccepted)
		}
	}
}

func mcpProtocolMetadata(params json.RawMessage) (string, bool) {
	var values struct {
		Meta map[string]any `json:"_meta"`
	}
	if len(params) == 0 || json.Unmarshal(params, &values) != nil {
		return "", false
	}
	version, versionOK := values.Meta["io.modelcontextprotocol/protocolVersion"].(string)
	_, capabilitiesOK := values.Meta["io.modelcontextprotocol/clientCapabilities"].(map[string]any)
	return version, versionOK && capabilitiesOK
}

func validMCPRequestShape(message any, request mcpRequest) bool {
	if request.JSONRPC != "2.0" || strings.TrimSpace(request.Method) == "" {
		return false
	}
	fields, ok := message.(map[string]any)
	if !ok {
		return false
	}
	if id, exists := fields["id"]; exists {
		switch id.(type) {
		case string, float64:
		default:
			return false
		}
	}
	if params, exists := fields["params"]; exists {
		switch params.(type) {
		case map[string]any, []any:
		default:
			return false
		}
	}
	return true
}

type mcpAuditResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *mcpAuditResponseWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *mcpAuditResponseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func mcpOriginAllowed(cfg *config.ServerConfig, r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	normalizedOrigin, ok := normalizeMCPOrigin(origin)
	if !ok {
		return false
	}
	publicOrigin, publicOK := normalizeMCPOrigin(originOnly(publicBaseURL(r)))
	if publicOK && normalizedOrigin == publicOrigin {
		return true
	}
	for _, allowed := range mcpResolvedCORSOrigins(cfg) {
		allowed = strings.TrimSpace(allowed)
		configuredOrigin, configuredOK := normalizeMCPOrigin(allowed)
		if allowed != "" && allowed != "*" && configuredOK && normalizedOrigin == configuredOrigin {
			return true
		}
	}
	return false
}

func mcpResolvedCORSOrigins(cfg *config.ServerConfig) []string {
	if cfg == nil {
		return nil
	}
	origins := append([]string(nil), cfg.Server.CORS.AllowedOrigins...)
	if len(origins) == 0 {
		origins = strings.Split(cfg.WebSecurity.CORS, ",")
	}
	if len(origins) == 1 && strings.TrimSpace(origins[0]) == "" {
		return nil
	}
	for _, domain := range configuredDomains() {
		origins = append(origins, "https://"+domain)
	}
	if cfg.Server.URLDetection.Learning && cfg.Server.URLDetection.LiveReload {
		for _, host := range learnedDomainHosts() {
			origins = append(origins, "http://"+host, "https://"+host)
		}
	}
	return origins
}

func normalizeMCPOrigin(value string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.User != nil || parsed.Hostname() == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if scheme == "http" && port == "80" || scheme == "https" && port == "443" {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host, true
}

func originOnly(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

func mcpHeaderName(value string) (string, bool) {
	if value == "" {
		return "", false
	}
	if strings.HasPrefix(value, "=?base64?") && strings.HasSuffix(value, "?=") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(value, "=?base64?"), "?="))
		return string(decoded), err == nil && utf8.Valid(decoded)
	}
	if strings.HasPrefix(value, "=?") || strings.Trim(value, " \t") != value {
		return "", false
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		if char != '\t' && (char < 0x20 || char > 0x7e) {
			return "", false
		}
	}
	return value, true
}

func mcpMethodNeedsNameHeader(method string) bool {
	switch method {
	case "tools/call", "resources/read", "prompts/get":
		return true
	default:
		return false
	}
}

func mcpTools(configs ...*config.ServerConfig) ([]mcpTool, error) {
	return mcpToolsForLanguage("en", configs...)
}

func mcpToolsForLanguage(language string, configs ...*config.ServerConfig) ([]mcpTool, error) {
	var document map[string]any
	openAPISpecData, err := servedOpenAPISpecForLanguage(language, configs...)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(openAPISpecData, &document); err != nil {
		return nil, err
	}
	paths, _ := document["paths"].(map[string]any)
	tools := make([]mcpTool, 0)
	for path, item := range paths {
		if path == "/server/mcp" || path == "/mcp" || path == "/server/auth/check" || path == "/server/preferences" || strings.HasPrefix(path, "/server/preferences/") || strings.HasPrefix(path, "/api/") {
			continue
		}
		operations, _ := item.(map[string]any)
		for method, raw := range operations {
			operation, ok := raw.(map[string]any)
			if !ok || operation["x-mcpEligible"] != true || !mcpHTTPMethod(method) {
				continue
			}
			method = strings.ToUpper(method)
			name, _ := operation["operationId"].(string)
			if name == "" {
				return nil, fmt.Errorf("OpenAPI operation %s %s has no operationId", method, path)
			}
			description, _ := operation["description"].(string)
			if description == "" {
				description, _ = operation["summary"].(string)
			}
			tools = append(tools, mcpTool{
				Name: name, Description: description,
				InputSchema: mcpInputSchema(operation),
				Annotations: mcpToolAnnotations(method),
				Method:      method, Path: path, Operation: operation, Operator: operation["x-operatorOnly"] == true,
			})
		}
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return tools, nil
}

func mcpToolAnnotations(method string) map[string]any {
	method = strings.ToUpper(method)
	return map[string]any{
		"readOnlyHint":    method == http.MethodGet,
		"destructiveHint": method == http.MethodDelete,
		"idempotentHint":  method == http.MethodPut || method == http.MethodDelete,
	}
}

func filterMCPTools(tools []mcpTool, operator bool) []mcpTool {
	filtered := make([]mcpTool, 0, len(tools))
	for _, tool := range tools {
		if !tool.Operator || operator {
			filtered = append(filtered, tool)
		}
	}
	return filtered
}

func filterMCPToolsForScope(tools []mcpTool, operator bool, scope string) []mcpTool {
	filtered := filterMCPTools(tools, operator)
	if scope != "read" {
		return filtered
	}
	readable := make([]mcpTool, 0, len(filtered))
	for _, tool := range filtered {
		if tool.Method == http.MethodGet {
			readable = append(readable, tool)
		}
	}
	return readable
}

func mcpHelpAPIHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tools, err := mcpToolsForLanguage(i18n.LanguageFromRequest(r), cfg)
		if err != nil {
			writeAPIErrorKey(w, r, http.StatusInternalServerError, "errors.mcp_tools_unavailable", nil)
			return
		}
		tools = filterMCPTools(tools, false)
		publicTools := make([]map[string]string, 0, len(tools))
		for _, tool := range tools {
			publicTools = append(publicTools, map[string]string{"name": tool.Name, "description": tool.Description})
		}
		jsonResponse(w, map[string]any{
			"enabled": true,
			"url":     BuildURL(r, "/api/"+configuredAPIVersion(cfg)+"/server/mcp"),
			"aliases": []string{BuildURL(r, "/api/mcp"), BuildURL(r, "/mcp")},
			"auth":    map[string]string{"scheme": "Bearer"},
			"tools":   publicTools,
			"project": mcpProjectHelp(cfg, i18n.LanguageFromRequest(r)),
		})
	}
}

func mcpProjectHelp(cfg *config.ServerConfig, language string) string {
	if cfg != nil {
		if content := strings.TrimSpace(cfg.MCPHelpContent()); content != "" {
			return content
		}
	}
	return i18n.Translate(language, "page.mcp_project")
}

func mcpHTTPMethod(value string) bool {
	switch strings.ToUpper(value) {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func mcpInputSchema(operation map[string]any) map[string]any {
	properties := make(map[string]any)
	required := make([]string, 0)
	parameters, _ := operation["parameters"].([]any)
	for _, raw := range parameters {
		parameter, _ := raw.(map[string]any)
		name, _ := parameter["name"].(string)
		if name == "" || parameter["in"] == "header" {
			continue
		}
		properties[name] = parameter["schema"]
		if parameter["required"] == true {
			required = append(required, name)
		}
	}
	if body, ok := operation["requestBody"].(map[string]any); ok {
		content, _ := body["content"].(map[string]any)
		jsonBody, _ := content["application/json"].(map[string]any)
		schema, _ := jsonBody["schema"].(map[string]any)
		bodyProperties, _ := schema["properties"].(map[string]any)
		for name, property := range bodyProperties {
			properties[name] = property
		}
		bodyRequired, _ := schema["required"].([]any)
		for _, name := range bodyRequired {
			if text, ok := name.(string); ok {
				required = append(required, text)
			}
		}
	}
	sort.Strings(required)
	return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}

func mcpCallTool(w http.ResponseWriter, r *http.Request, request mcpRequest, api http.Handler, cfg *config.ServerConfig, store *database.Store) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(request.Params, &params); err != nil || params.Name == "" {
		writeMCPError(w, http.StatusBadRequest, request.ID, -32602, "Invalid params", nil)
		return
	}
	tools, err := mcpToolsForLanguage(i18n.LanguageFromRequest(r), cfg)
	if err != nil {
		writeMCPError(w, http.StatusInternalServerError, request.ID, -32603, "Internal error", nil)
		return
	}
	selected, found := mcpToolForCaller(tools, params.Name, mcpOperatorToken(cfg, r))
	if !found {
		writeMCPError(w, http.StatusNotFound, request.ID, -32601, "Method not found", nil)
		return
	}
	if tokenScopeForRequest(r, cfg, store) == "read" && selected.Method != http.MethodGet {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		writeMCPError(w, http.StatusForbidden, request.ID, -32003, "Insufficient scope", nil)
		return
	}
	path := selected.Path
	if path == "/" {
		path = ""
	}
	query := url.Values{}
	parameters, _ := selected.Operation["parameters"].([]any)
	for _, raw := range parameters {
		parameter, _ := raw.(map[string]any)
		name, _ := parameter["name"].(string)
		value, exists := params.Arguments[name]
		if !exists {
			continue
		}
		text := fmt.Sprint(value)
		switch parameter["in"] {
		case "path":
			path = strings.ReplaceAll(path, "{"+name+"}", url.PathEscape(text))
		case "query":
			query.Set(name, text)
		}
	}
	if strings.Contains(path, "{") {
		writeMCPError(w, http.StatusBadRequest, request.ID, -32602, "Invalid params", nil)
		return
	}
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var body io.Reader
	if selected.Method != http.MethodGet {
		if len(params.Arguments) > 0 {
			encoded, marshalErr := json.Marshal(params.Arguments)
			if marshalErr != nil {
				writeMCPError(w, http.StatusBadRequest, request.ID, -32602, "Invalid params", nil)
				return
			}
			body = bytes.NewReader(encoded)
		}
	}
	apiPath := "/api/" + configuredAPIVersion(cfg) + path
	if selected.Path == "/healthz" {
		apiPath = path
	}
	apiRequest, err := http.NewRequest(selected.Method, apiPath, body)
	if err != nil {
		writeMCPError(w, http.StatusBadRequest, request.ID, -32602, "Invalid params", nil)
		return
	}
	apiRequest.Host = r.Host
	apiRequest.RemoteAddr = r.RemoteAddr
	apiRequest.TLS = r.TLS
	for _, header := range []string{"Authorization", "Accept-Language", "Origin", "X-Forwarded-Host", "X-Real-Host", "X-Original-Host", "X-Forwarded-Proto", "X-Url-Scheme", "X-Forwarded-Ssl", "X-Forwarded-Port", "X-Forwarded-Prefix"} {
		if value := r.Header.Get(header); value != "" {
			apiRequest.Header.Set(header, value)
		}
	}
	apiRequest.Header.Set("Accept", "application/json")
	apiRequest.Header.Set("User-Agent", "wordList-mcp/"+mcpProtocolVersion)
	if body != nil {
		apiRequest.Header.Set("Content-Type", "application/json")
	}
	apiContext := context.WithValue(r.Context(), chi.RouteCtxKey, chi.NewRouteContext())
	apiRequest = apiRequest.WithContext(context.WithValue(apiContext, mcpDispatchContextKey{}, true))
	response := &mcpResponseRecorder{header: make(http.Header)}
	api.ServeHTTP(response, apiRequest)
	content := response.body.String()
	var structured any
	if json.Unmarshal(response.body.Bytes(), &structured) != nil {
		structured = nil
	}
	result := map[string]any{"content": []map[string]string{{"type": "text", "text": content}}}
	if structured != nil {
		result["structuredContent"] = structured
	}
	if mcpAPIResponseFailed(response.status, structured) {
		result["isError"] = true
	}
	writeMCPResult(w, request.ID, result)
}

func mcpToolForCaller(tools []mcpTool, name string, operator bool) (*mcpTool, bool) {
	for index := range tools {
		if tools[index].Name == name && (!tools[index].Operator || operator) {
			return &tools[index], true
		}
	}
	return nil, false
}

func mcpAPIResponseFailed(status int, structured any) bool {
	if status >= http.StatusBadRequest {
		return true
	}
	object, ok := structured.(map[string]any)
	if !ok {
		return false
	}
	if object["ok"] == false {
		return true
	}
	errors, ok := object["errors"].([]any)
	return ok && len(errors) > 0
}

type mcpResponseRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *mcpResponseRecorder) Header() http.Header { return r.header }

func (r *mcpResponseRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *mcpResponseRecorder) Write(body []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(body)
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": mcpID(id), "result": result, "_meta": mcpResponseMetadata()})
}

func writeMCPError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string, data any) {
	language := w.Header().Get("Content-Language")
	if language != "" && language != "en" {
		if translated, ok := i18n.TranslateMessage(language, message); ok {
			message = translated
		} else {
			key := "error.validation"
			switch status {
			case http.StatusUnauthorized:
				key = "errors.unauthorized"
			case http.StatusForbidden:
				key = "errors.forbidden"
			case http.StatusNotFound:
				key = "error.not_found"
			case http.StatusMethodNotAllowed:
				key = "error.method_not_allowed"
			case http.StatusTooManyRequests:
				key = "contact.rate_limited"
			case http.StatusInternalServerError, http.StatusServiceUnavailable:
				key = "errors.mcp_tools_unavailable"
			}
			message = i18n.Translate(language, key)
		}
	}
	errorObject := map[string]any{"code": code, "message": message}
	if data != nil {
		errorObject["data"] = data
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": mcpID(id), "error": errorObject, "_meta": mcpResponseMetadata()})
}

func mcpResponseMetadata() map[string]any {
	version := strings.TrimSpace(serverVersion)
	if version == "" {
		version = "devel"
	}
	return map[string]any{
		"io.modelcontextprotocol/serverInfo": map[string]string{
			"name":    "WordList API",
			"version": version,
		},
	}
}

func mcpID(id json.RawMessage) any {
	if len(id) == 0 || bytes.Equal(bytes.TrimSpace(id), []byte("null")) {
		return nil
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(id))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return nil
	}
	return value
}

func mcpOperatorToken(cfg *config.ServerConfig, r *http.Request) bool {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || cfg == nil || !cfg.Secrets.OperatorTokenValid() {
		return false
	}
	want := sha256.Sum256([]byte(cfg.Secrets.Server.Token))
	got := sha256.Sum256([]byte(parts[1]))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}
