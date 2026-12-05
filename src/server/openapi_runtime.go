package server

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/swagger"
)

func servedOpenAPISpec(configs ...*config.ServerConfig) ([]byte, error) {
	return servedOpenAPISpecForLanguage("en", configs...)
}

func servedOpenAPISpecForLanguage(language string, configs ...*config.ServerConfig) ([]byte, error) {
	var document map[string]interface{}
	if err := json.Unmarshal(swagger.OpenAPIDocument(), &document); err != nil {
		return nil, err
	}
	paths, ok := document["paths"].(map[string]interface{})
	if !ok {
		return nil, errors.New("OpenAPI paths are unavailable")
	}
	if err := addLinkedTokenScopeSchema(paths); err != nil {
		return nil, err
	}
	if len(configs) > 0 && configuredAPIVersion(configs[0]) != "v1" {
		for path, item := range paths {
			if !strings.HasPrefix(path, "/api/v1/") {
				continue
			}
			paths["/api/"+configuredAPIVersion(configs[0])+strings.TrimPrefix(path, "/api/v1")] = item
			delete(paths, path)
		}
	}
	graphqlPath, ok := paths["/server/graphql"].(map[string]interface{})
	if !ok {
		return nil, errors.New("OpenAPI GraphQL path is unavailable")
	}
	if _, exists := graphqlPath["get"]; !exists {
		graphqlPath["get"] = map[string]interface{}{
			"summary":     "Execute a read-only GraphQL query over GET",
			"operationId": "getServerGraphqlQuery",
			"description": "GET accepts query, optional variables as a JSON object, and optional operationName. Only query operations are supported. Without query, the endpoint returns usage guidance.",
			"parameters": []map[string]interface{}{
				{"name": "query", "in": "query", "required": false, "schema": map[string]interface{}{"type": "string", "maxLength": 4096}},
				{"name": "variables", "in": "query", "required": false, "schema": map[string]interface{}{"type": "string"}},
				{"name": "operationName", "in": "query", "required": false, "schema": map[string]interface{}{"type": "string"}},
			},
			"responses": map[string]interface{}{
				"200": map[string]interface{}{
					"description": "GraphQL query result or usage guidance",
					"content": map[string]interface{}{
						"application/json": map[string]interface{}{"schema": map[string]interface{}{"type": "object"}},
					},
				},
				"400": map[string]interface{}{"description": "Invalid query parameters"},
			},
		}
	}
	for alias, canonical := range map[string]string{
		"/api/swagger": "/server/swagger",
		"/api/graphql": "/server/graphql",
		"/api/healthz": "/server/healthz",
		"/api/mcp":     "/server/mcp",
		"/mcp":         "/server/mcp",
	} {
		canonicalPath, ok := paths[canonical].(map[string]interface{})
		if !ok {
			return nil, errors.New("OpenAPI alias source is unavailable: " + canonical)
		}
		encoded, err := json.Marshal(canonicalPath)
		if err != nil {
			return nil, err
		}
		var aliasPath map[string]interface{}
		if err := json.Unmarshal(encoded, &aliasPath); err != nil {
			return nil, err
		}
		aliasPath["servers"] = []map[string]string{{"url": "/"}}
		setRuntimeAliasOperationIDs(alias, aliasPath)
		paths[alias] = aliasPath
	}
	if len(configs) > 0 && configs[0] != nil && configs[0].Server.Healthz.Root.Enabled {
		canonicalPath, ok := paths["/server/healthz"].(map[string]interface{})
		if !ok {
			return nil, errors.New("OpenAPI health path is unavailable")
		}
		encoded, err := json.Marshal(canonicalPath)
		if err != nil {
			return nil, err
		}
		var aliasPath map[string]interface{}
		if err := json.Unmarshal(encoded, &aliasPath); err != nil {
			return nil, err
		}
		getOperation, ok := aliasPath["get"].(map[string]interface{})
		if !ok {
			return nil, errors.New("OpenAPI health operation is unavailable")
		}
		getOperation["operationId"] = "getRootHealthz"
		getOperation["summary"] = "Optional root health alias"
		aliasPath["servers"] = []map[string]string{{"url": "/"}}
		paths["/healthz"] = aliasPath
	}
	translateRuntimeOpenAPIDescriptions(document, language)
	encoded, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	if err := swagger.ValidateOpenAPIOperationIDs(encoded); err != nil {
		return nil, err
	}
	return encoded, nil
}

func setRuntimeAliasOperationIDs(alias string, item map[string]interface{}) {
	operationIDs := map[string]string{
		"/api/swagger:get":  "getApiSwagger",
		"/api/graphql:get":  "getApiGraphqlQuery",
		"/api/graphql:post": "postApiGraphql",
		"/api/healthz:get":  "getApiHealthz",
		"/api/mcp:post":     "postApiMcp",
		"/mcp:post":         "postRootMcp",
	}
	for method, rawOperation := range item {
		operationID, exists := operationIDs[alias+":"+strings.ToLower(method)]
		if !exists {
			continue
		}
		operation, ok := rawOperation.(map[string]interface{})
		if ok {
			operation["operationId"] = operationID
		}
	}
}

func translateRuntimeOpenAPIDescriptions(value interface{}, language string) {
	switch object := value.(type) {
	case map[string]interface{}:
		for key, item := range object {
			if key == "description" || key == "summary" || key == "x-description" {
				if source, ok := item.(string); ok {
					object[key] = swagger.TranslateOpenAPIText(language, source)
					continue
				}
			}
			translateRuntimeOpenAPIDescriptions(item, language)
		}
	case []interface{}:
		for _, item := range object {
			translateRuntimeOpenAPIDescriptions(item, language)
		}
	}
}

func addLinkedTokenScopeSchema(paths map[string]interface{}) error {
	tokenPath, ok := paths["/server/preferences/tokens"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token path is unavailable")
	}
	listOperation, ok := tokenPath["get"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token list operation is unavailable")
	}
	listResponses, ok := listOperation["responses"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token list responses are unavailable")
	}
	listResponse, ok := listResponses["200"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token list response is unavailable")
	}
	listResponse["description"] = "Masked primary and linked-token metadata; every token object includes its scope (global for the primary token)."
	createOperation, ok := tokenPath["post"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token create operation is unavailable")
	}
	requestBody, ok := createOperation["requestBody"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token request body is unavailable")
	}
	content, ok := requestBody["content"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token content is unavailable")
	}
	jsonContent, ok := content["application/json"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token JSON content is unavailable")
	}
	schema, ok := jsonContent["schema"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token request schema is unavailable")
	}
	properties, ok := schema["properties"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token request properties are unavailable")
	}
	properties["scope"] = map[string]interface{}{
		"type":        "string",
		"enum":        []string{"read", "read-write"},
		"default":     "read-write",
		"description": "Immutable linked-token permission scope. The primary token always has global scope.",
	}
	createOperation["description"] = "Requires the primary bearer token. Creates a linked token with immutable read or read-write scope (default read-write); global is reserved for the primary token. Returns the raw linked token once."
	createResponses, ok := createOperation["responses"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token create responses are unavailable")
	}
	createResponse, ok := createResponses["201"].(map[string]interface{})
	if !ok {
		return errors.New("OpenAPI linked-token create response is unavailable")
	}
	createResponse["description"] = "New linked token metadata including scope and the raw linked-token value, returned once."
	return nil
}
