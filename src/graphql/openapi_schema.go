package graphql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/swagger"
	gql "github.com/graphql-go/graphql"
)

type OperationResolverRequest struct {
	OperationID string
	Path        string
	Args        map[string]interface{}
}

type PublicField struct {
	Name              string
	OperationID       string
	Path              string
	ResultType        string
	Arguments         []string
	ArgumentTypes     map[string]string
	RequiredArguments []string
}

type OperationResolver func(context.Context, OperationResolverRequest) (interface{}, error)

type RESTError struct {
	Code    string
	Status  int
	Message string
}

func (err RESTError) Error() string {
	return err.Message
}

func (err RESTError) Extensions() map[string]interface{} {
	return map[string]interface{}{"code": err.Code, "status": err.Status}
}

type operationResolverKey struct{}

func WithOperationResolver(ctx context.Context, resolver OperationResolver) context.Context {
	return context.WithValue(ctx, operationResolverKey{}, resolver)
}

type openAPIOperation struct {
	field       string
	operationID string
	path        string
	description string
	parameters  []openAPIParameter
	result      map[string]interface{}
}

type openAPIParameter struct {
	name        string
	graphqlName string
	required    bool
	description string
	schema      map[string]interface{}
}

type openAPISchemaBuilder struct {
	components  map[string]interface{}
	objects     map[string]*gql.Object
	enums       map[string]*gql.Enum
	buildErrors []error
	language    string
}

func BuildSchemaFromOpenAPI(document []byte, languages ...string) (gql.Schema, error) {
	language := "en"
	if len(languages) > 0 && strings.TrimSpace(languages[0]) != "" {
		language = i18n.ResolveLanguage(languages[0], "")
	}
	var openAPI map[string]interface{}
	if err := json.Unmarshal(document, &openAPI); err != nil {
		return gql.Schema{}, fmt.Errorf("decode OpenAPI document: %w", err)
	}
	components := map[string]interface{}{}
	if rawComponents, ok := openAPI["components"].(map[string]interface{}); ok {
		components, _ = rawComponents["schemas"].(map[string]interface{})
	}
	operations, err := collectOpenAPIOperations(openAPI, language)
	if err != nil {
		return gql.Schema{}, err
	}
	builder := &openAPISchemaBuilder{
		components: components,
		objects:    map[string]*gql.Object{},
		enums:      map[string]*gql.Enum{},
		language:   language,
	}
	fields := gql.Fields{}
	for _, operation := range operations {
		resultType, err := builder.outputType(operation.result, upperFirst(operation.field)+"Result", map[string]bool{})
		if err != nil {
			return gql.Schema{}, fmt.Errorf("GraphQL field %s result: %w", operation.field, err)
		}
		arguments := gql.FieldConfigArgument{}
		for _, parameter := range operation.parameters {
			argumentType, err := builder.inputType(parameter.schema, upperFirst(operation.field)+upperFirst(parameter.graphqlName)+"Argument", map[string]bool{})
			if err != nil {
				return gql.Schema{}, fmt.Errorf("GraphQL field %s argument %s: %w", operation.field, parameter.graphqlName, err)
			}
			if parameter.required {
				argumentType = gql.NewNonNull(argumentType)
			}
			arguments[parameter.graphqlName] = &gql.ArgumentConfig{Type: argumentType, Description: swagger.TranslateOpenAPIText(language, parameter.description)}
		}
		current := operation
		fields[operation.field] = &gql.Field{
			Type: resultType, Description: current.description, Args: arguments,
			Resolve: func(params gql.ResolveParams) (interface{}, error) {
				resolver, ok := params.Context.Value(operationResolverKey{}).(OperationResolver)
				if !ok || resolver == nil {
					return nil, errors.New("GraphQL operation resolver is unavailable")
				}
				args := make(map[string]interface{}, len(params.Args))
				for _, parameter := range current.parameters {
					if value, exists := params.Args[parameter.graphqlName]; exists {
						args[parameter.name] = value
					}
				}
				result, err := resolver(params.Context, OperationResolverRequest{
					OperationID: current.operationID,
					Path:        current.path,
					Args:        args,
				})
				if err == nil && current.field == "health" {
					result = normalizeHealthResult(result)
				}
				return result, err
			},
		}
	}
	query := gql.NewObject(gql.ObjectConfig{
		Name: "Query", Description: i18n.Translate(language, "graphql.type_descriptions.query"), Fields: fields,
	})
	schema, err := gql.NewSchema(gql.SchemaConfig{Query: query})
	if err != nil {
		return gql.Schema{}, fmt.Errorf("create OpenAPI-derived GraphQL schema: %w", err)
	}
	if len(builder.buildErrors) > 0 {
		return gql.Schema{}, builder.buildErrors[0]
	}
	return schema, nil
}

func FieldsFromOpenAPI(document []byte) ([]PublicField, error) {
	var openAPI map[string]interface{}
	if err := json.Unmarshal(document, &openAPI); err != nil {
		return nil, fmt.Errorf("decode OpenAPI document: %w", err)
	}
	components := map[string]interface{}{}
	if rawComponents, ok := openAPI["components"].(map[string]interface{}); ok {
		components, _ = rawComponents["schemas"].(map[string]interface{})
	}
	operations, err := collectOpenAPIOperations(openAPI, "en")
	if err != nil {
		return nil, err
	}
	fields := make([]PublicField, 0, len(operations))
	builder := &openAPISchemaBuilder{components: components, objects: map[string]*gql.Object{}, enums: map[string]*gql.Enum{}}
	for _, operation := range operations {
		resultType, err := builder.outputType(operation.result, upperFirst(operation.field)+"Result", map[string]bool{})
		if err != nil {
			return nil, fmt.Errorf("GraphQL field %s result: %w", operation.field, err)
		}
		arguments := make([]string, 0, len(operation.parameters))
		argumentTypes := make(map[string]string, len(operation.parameters))
		var requiredArguments []string
		for _, parameter := range operation.parameters {
			arguments = append(arguments, parameter.graphqlName)
			argumentType, err := builder.inputType(parameter.schema, upperFirst(operation.field)+upperFirst(parameter.graphqlName)+"Argument", map[string]bool{})
			if err != nil {
				return nil, fmt.Errorf("GraphQL field %s argument %s: %w", operation.field, parameter.graphqlName, err)
			}
			argumentTypeName := argumentType.String()
			if parameter.required {
				argumentTypeName += "!"
				requiredArguments = append(requiredArguments, parameter.graphqlName)
			}
			argumentTypes[parameter.graphqlName] = argumentTypeName
		}
		sort.Strings(arguments)
		sort.Strings(requiredArguments)
		fields = append(fields, PublicField{
			Name: operation.field, OperationID: operation.operationID,
			Path: operation.path, ResultType: resultType.String(), Arguments: arguments,
			ArgumentTypes: argumentTypes, RequiredArguments: requiredArguments,
		})
	}
	return fields, nil
}

func SchemaSDL(languages ...string) (string, error) {
	schema, err := Schema(languages...)
	if err != nil {
		return "", err
	}
	return PrintSchemaSDL(schema), nil
}

func SchemaSDLFromOpenAPI(document []byte, languages ...string) (string, error) {
	schema, err := BuildSchemaFromOpenAPI(document, languages...)
	if err != nil {
		return "", err
	}
	return PrintSchemaSDL(schema), nil
}

func PrintSchemaSDL(schema gql.Schema) string {
	typeMap := schema.TypeMap()
	names := make([]string, 0, len(typeMap))
	for name := range typeMap {
		if strings.HasPrefix(name, "__") || isBuiltInScalar(name) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var builder strings.Builder
	builder.WriteString("schema { query: Query }\n\n")
	for _, name := range names {
		switch namedType := typeMap[name].(type) {
		case *gql.Object:
			writeDescription(&builder, namedType.Description())
			fmt.Fprintf(&builder, "type %s {\n", namedType.Name())
			fields := namedType.Fields()
			fieldNames := make([]string, 0, len(fields))
			for fieldName := range fields {
				fieldNames = append(fieldNames, fieldName)
			}
			sort.Strings(fieldNames)
			for _, fieldName := range fieldNames {
				field := fields[fieldName]
				builder.WriteString("  ")
				builder.WriteString(fieldName)
				if len(field.Args) > 0 {
					arguments := make([]string, 0, len(field.Args))
					for _, argument := range field.Args {
						arguments = append(arguments, argument.Name()+": "+argument.Type.String())
					}
					sort.Strings(arguments)
					builder.WriteString("(")
					builder.WriteString(strings.Join(arguments, ", "))
					builder.WriteString(")")
				}
				builder.WriteString(": ")
				builder.WriteString(field.Type.String())
				builder.WriteByte('\n')
			}
			builder.WriteString("}\n\n")
		case *gql.Enum:
			writeDescription(&builder, namedType.Description())
			fmt.Fprintf(&builder, "enum %s {\n", namedType.Name())
			values := namedType.Values()
			sort.Slice(values, func(i, j int) bool { return values[i].Name < values[j].Name })
			for _, value := range values {
				fmt.Fprintf(&builder, "  %s\n", value.Name)
			}
			builder.WriteString("}\n\n")
		case *gql.Scalar:
			if !isBuiltInScalar(namedType.Name()) {
				writeDescription(&builder, namedType.Description())
				fmt.Fprintf(&builder, "scalar %s\n\n", namedType.Name())
			}
		}
	}
	return strings.TrimSpace(builder.String()) + "\n"
}

func writeDescription(builder *strings.Builder, description string) {
	if strings.TrimSpace(description) == "" {
		return
	}
	fmt.Fprintf(builder, "\"\"\"%s\"\"\"\n", strings.ReplaceAll(description, "\"\"\"", "\\\"\\\"\\\""))
}

func isBuiltInScalar(name string) bool {
	switch name {
	case "String", "Int", "Float", "Boolean", "ID":
		return true
	default:
		return false
	}
}

func collectOpenAPIOperations(document map[string]interface{}, language string) ([]openAPIOperation, error) {
	paths, ok := document["paths"].(map[string]interface{})
	if !ok {
		return nil, errors.New("OpenAPI paths are unavailable")
	}
	var candidates []openAPIOperation
	pathNames := make([]string, 0, len(paths))
	for path := range paths {
		pathNames = append(pathNames, path)
	}
	sort.Strings(pathNames)
	for _, path := range pathNames {
		rawPath := paths[path]
		pathItem, ok := rawPath.(map[string]interface{})
		if !ok {
			continue
		}
		for method, rawOperation := range pathItem {
			if method != "get" {
				continue
			}
			operation, ok := rawOperation.(map[string]interface{})
			if !ok || isExcludedOpenAPIOperation(path, operation) {
				continue
			}
			operationID, _ := operation["operationId"].(string)
			if strings.TrimSpace(operationID) == "" {
				return nil, fmt.Errorf("public GET %s has no operationId", path)
			}
			field := graphqlFieldName(operationID)
			if isHealthPath(path) {
				field = "health"
			}
			parameters, err := collectOpenAPIParameters(path, pathItem, operation)
			if err != nil {
				return nil, fmt.Errorf("OpenAPI GET %s: %w", path, err)
			}
			result, err := openAPIResultSchema(operation)
			if err != nil {
				return nil, fmt.Errorf("OpenAPI GET %s: %w", path, err)
			}
			if isHealthPath(path) {
				result = healthGraphQLResultSchema(result)
			}
			description, _ := operation["summary"].(string)
			if description == "" {
				description, _ = operation["description"].(string)
			}
			description = swagger.TranslateOpenAPIText(language, description)
			candidates = append(candidates, openAPIOperation{
				field: field, operationID: operationID, path: path,
				description: description, parameters: parameters, result: result,
			})
		}
	}
	return resolveOperationNameCollisions(candidates)
}

func isExcludedOpenAPIOperation(path string, operation map[string]interface{}) bool {
	lowerPath := strings.ToLower(path)
	if lowerPath == "/" || strings.HasSuffix(lowerPath, "/server/graphql") || strings.HasSuffix(lowerPath, "/server/swagger") || lowerPath == "/graphql" || lowerPath == "/api/graphql" || lowerPath == "/api/swagger" ||
		strings.HasSuffix(lowerPath, "/server/preferences") || strings.HasSuffix(lowerPath, "/server/preferences/sync") ||
		strings.HasSuffix(lowerPath, "/server/preferences/sync/import") || strings.HasSuffix(lowerPath, "/server/contact") {
		return true
	}
	if internal, _ := operation["x-internal"].(bool); internal {
		return true
	}
	if _, internal := operation["x-internal-route"]; internal {
		return true
	}
	if hasAuthorizationHeader(operation["parameters"]) {
		return true
	}
	if auth := operation["x-auth"]; auth != nil && auth != false && auth != "" {
		return true
	}
	security, exists := operation["security"]
	if exists {
		if requirements, ok := security.([]interface{}); !ok || len(requirements) > 0 {
			return true
		}
	}
	responses, _ := operation["responses"].(map[string]interface{})
	response, _ := responses["200"].(map[string]interface{})
	content, _ := response["content"].(map[string]interface{})
	for mediaType := range content {
		if strings.HasPrefix(strings.ToLower(mediaType), "image/") || strings.HasPrefix(strings.ToLower(mediaType), "application/octet-stream") {
			return true
		}
		responseContent, _ := content[mediaType].(map[string]interface{})
		responseSchema, _ := responseContent["schema"].(map[string]interface{})
		if containsBinarySchema(responseSchema) {
			return true
		}
	}
	if binary, _ := operation["x-binary"].(bool); binary {
		return true
	}
	if authType, _ := operation["x-auth-type"].(string); authType == "service" || authType == "owner" || authType == "operator" || authType == "token" {
		return true
	}
	if description, _ := operation["description"].(string); strings.Contains(strings.ToLower(description), "requires") && (strings.Contains(strings.ToLower(description), "token") || strings.Contains(strings.ToLower(description), "bearer") || strings.Contains(strings.ToLower(description), "authenticated")) {
		return true
	}
	return false
}

func containsBinarySchema(schema map[string]interface{}) bool {
	if schema == nil {
		return false
	}
	format, _ := schema["format"].(string)
	if strings.EqualFold(format, "binary") || strings.EqualFold(format, "byte") {
		return true
	}
	if items, ok := schema["items"].(map[string]interface{}); ok && containsBinarySchema(items) {
		return true
	}
	if properties, ok := schema["properties"].(map[string]interface{}); ok {
		for _, rawProperty := range properties {
			property, _ := rawProperty.(map[string]interface{})
			if containsBinarySchema(property) {
				return true
			}
		}
	}
	return false
}

func hasAuthorizationHeader(raw interface{}) bool {
	parameters, _ := raw.([]interface{})
	for _, rawParameter := range parameters {
		parameter, _ := rawParameter.(map[string]interface{})
		name, _ := parameter["name"].(string)
		location, _ := parameter["in"].(string)
		if strings.EqualFold(name, "Authorization") && strings.EqualFold(location, "header") {
			return true
		}
	}
	return false
}

func isHealthPath(path string) bool {
	return path == "/healthz" || path == "/api/healthz" || strings.HasSuffix(path, "/server/healthz")
}

func resolveOperationNameCollisions(operations []openAPIOperation) ([]openAPIOperation, error) {
	counts := map[string]int{}
	for _, operation := range operations {
		counts[operation.field]++
	}
	fields := map[string]openAPIOperation{}
	for _, operation := range operations {
		if operation.field != "health" && counts[operation.field] > 1 {
			operation.field = lowerCamel(operation.operationID)
		}
		if existing, ok := fields[operation.field]; ok {
			if operation.field == "health" && isCanonicalHealthPath(operation.path) {
				fields[operation.field] = operation
				continue
			}
			if existing.operationID == operation.operationID && isEquivalentAliasPath(existing.path, operation.path) {
				if isCanonicalAliasPath(operation.path) {
					fields[operation.field] = operation
				}
				continue
			}
			if operation.field == "health" {
				continue
			}
			return nil, fmt.Errorf("GraphQL field collision %q between OpenAPI operations %q and %q", operation.field, existing.operationID, operation.operationID)
		}
		fields[operation.field] = operation
	}
	result := make([]openAPIOperation, 0, len(fields))
	for _, operation := range fields {
		result = append(result, operation)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].field < result[j].field })
	return result, nil
}

func isCanonicalHealthPath(path string) bool {
	return path == "/server/healthz"
}

func isEquivalentAliasPath(first, second string) bool {
	canonical := map[string]string{
		"/api/swagger":    "/server/swagger",
		"/server/swagger": "/server/swagger",
		"/api/healthz":    "/server/healthz",
		"/healthz":        "/server/healthz",
		"/server/healthz": "/server/healthz",
	}
	firstCanonical, firstOK := canonical[first]
	secondCanonical, secondOK := canonical[second]
	return firstOK && secondOK && firstCanonical == secondCanonical
}

func isCanonicalAliasPath(path string) bool {
	return path == "/server/swagger" || path == "/server/healthz"
}

func graphqlFieldName(operationID string) string {
	name := operationID
	for _, verb := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(strings.ToLower(name), verb) && len(name) > len(verb) {
			name = name[len(verb):]
			break
		}
	}
	return lowerCamel(name)
}

func lowerCamel(value string) string {
	if value == "" {
		return value
	}
	letters := []rune(value)
	upperEnd := 0
	for upperEnd < len(letters) && unicode.IsUpper(letters[upperEnd]) {
		upperEnd++
	}
	if upperEnd == 1 {
		letters[0] = unicode.ToLower(letters[0])
	} else if upperEnd > 1 {
		if upperEnd < len(letters) && unicode.IsLower(letters[upperEnd]) {
			upperEnd--
		}
		for index := 0; index < upperEnd; index++ {
			letters[index] = unicode.ToLower(letters[index])
		}
	}
	value = string(letters)
	var builder strings.Builder
	uppercaseNext := false
	for _, character := range value {
		if character == '_' || character == '-' || unicode.IsSpace(character) {
			uppercaseNext = true
			continue
		}
		if uppercaseNext {
			character = unicode.ToUpper(character)
			uppercaseNext = false
		}
		builder.WriteRune(character)
	}
	return graphQLName(builder.String())
}

func graphQLName(value string) string {
	var builder strings.Builder
	for index, character := range value {
		if character == '_' || unicode.IsLetter(character) || (index > 0 && unicode.IsDigit(character)) {
			builder.WriteRune(character)
		}
	}
	result := builder.String()
	if result == "" || unicode.IsDigit([]rune(result)[0]) {
		return "field" + upperFirst(result)
	}
	return result
}

func collectOpenAPIParameters(path string, pathItem, operation map[string]interface{}) ([]openAPIParameter, error) {
	parameterMap := map[string]map[string]interface{}{}
	for _, source := range []map[string]interface{}{pathItem, operation} {
		if rawParameters, ok := source["parameters"].([]interface{}); ok {
			for _, raw := range rawParameters {
				parameter, ok := raw.(map[string]interface{})
				if !ok {
					continue
				}
				name, _ := parameter["name"].(string)
				location, _ := parameter["in"].(string)
				if name != "" && location != "" {
					parameterMap[location+":"+name] = parameter
				}
			}
		}
	}
	parameters := make([]map[string]interface{}, 0, len(parameterMap))
	for _, parameter := range parameterMap {
		parameters = append(parameters, parameter)
	}
	seen := map[string]bool{}
	result := make([]openAPIParameter, 0, len(parameters))
	graphqlNames := map[string]bool{}
	for _, parameter := range parameters {
		location, _ := parameter["in"].(string)
		if location != "path" && location != "query" {
			continue
		}
		name, _ := parameter["name"].(string)
		if name == "" {
			return nil, errors.New("parameter has no name")
		}
		graphqlName := lowerCamel(name)
		if graphqlNames[graphqlName] {
			return nil, fmt.Errorf("parameter names collide after lowerCamel conversion: %q", name)
		}
		graphqlNames[graphqlName] = true
		seen[name] = true
		schema, _ := parameter["schema"].(map[string]interface{})
		if schema == nil {
			return nil, fmt.Errorf("parameter %q has no schema", name)
		}
		description, _ := parameter["description"].(string)
		required, _ := parameter["required"].(bool)
		result = append(result, openAPIParameter{name: name, graphqlName: graphqlName, required: required, description: description, schema: schema})
	}
	for _, segment := range strings.Split(strings.Trim(path, "/"), "/") {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			name := strings.Trim(segment, "{}")
			if !seen[name] {
				return nil, fmt.Errorf("path parameter %q is not declared in the OpenAPI parameters", name)
			}
		}
	}
	return result, nil
}

func openAPIResultSchema(operation map[string]interface{}) (map[string]interface{}, error) {
	responses, _ := operation["responses"].(map[string]interface{})
	response, _ := responses["200"].(map[string]interface{})
	content, _ := response["content"].(map[string]interface{})
	if schemaContent, ok := content["application/json"].(map[string]interface{}); ok {
		schema, _ := schemaContent["schema"].(map[string]interface{})
		if schema == nil {
			return nil, errors.New("200 application/json response has no schema")
		}
		if properties, ok := schema["properties"].(map[string]interface{}); ok {
			if data, ok := properties["data"].(map[string]interface{}); ok {
				if pagination, exists := properties["pagination"]; exists {
					dataProperties, _ := data["properties"].(map[string]interface{})
					if dataProperties != nil {
						dataProperties["pagination"] = pagination
					}
				}
				return data, nil
			}
		}
		return schema, nil
	}
	if textContent, ok := content["text/plain"].(map[string]interface{}); ok {
		schema, _ := textContent["schema"].(map[string]interface{})
		if schema == nil {
			return nil, errors.New("200 text/plain response has no schema")
		}
		return schema, nil
	}
	return nil, errors.New("200 response has no supported typed JSON or text schema")
}

func (builder *openAPISchemaBuilder) outputType(schema map[string]interface{}, name string, resolving map[string]bool) (gql.Output, error) {
	if reference, _ := schema["$ref"].(string); reference != "" {
		componentName := referenceName(reference)
		if object, ok := builder.objects[componentName]; ok {
			return object, nil
		}
		component, ok := builder.components[componentName].(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("schema reference %q is unavailable", reference)
		}
		if values, ok := stringValues(component["enum"]); ok {
			return builder.enumType(componentName, values, false)
		}
		if component["type"] != "object" && !hasSchemaProperties(component) {
			return builder.outputType(component, componentName, resolving)
		}
		return builder.objectType(component, componentName, resolving)
	}
	if enumValues, ok := stringValues(schema["enum"]); ok {
		return builder.enumType(name, enumValues, false)
	}
	if hasSchemaProperties(schema) {
		return builder.objectType(schema, graphQLTypeName(name), resolving)
	}
	switch schema["type"] {
	case "array":
		item, _ := schema["items"].(map[string]interface{})
		if item == nil {
			return nil, errors.New("array schema has no items")
		}
		itemType, err := builder.outputType(item, upperFirst(name)+"Item", resolving)
		if err != nil {
			return nil, err
		}
		return gql.NewList(itemType), nil
	case "object":
		if additional, hasAdditionalProperties := schema["additionalProperties"]; hasAdditionalProperties || schema["properties"] == nil {
			valueSchema, _ := additional.(map[string]interface{})
			if valueSchema == nil {
				valueSchema = map[string]interface{}{"type": "string"}
			}
			valueType, err := builder.outputType(valueSchema, name+"Value", resolving)
			if err != nil {
				return nil, err
			}
			entry := gql.NewObject(gql.ObjectConfig{
				Name: graphQLTypeName(name) + "Entry",
				Fields: gql.Fields{
					"key": &gql.Field{Type: gql.NewNonNull(gql.String), Resolve: func(params gql.ResolveParams) (interface{}, error) { return valueByJSONName(params.Source, "key"), nil }},
					"value": &gql.Field{Type: valueType, Resolve: func(params gql.ResolveParams) (interface{}, error) {
						return valueByJSONName(params.Source, "value"), nil
					}},
				},
			})
			return gql.NewList(entry), nil
		}
		return nil, fmt.Errorf("object schema %q has no typed properties", name)
	case "string":
		return gql.String, nil
	case "integer":
		return gql.Int, nil
	case "number":
		return gql.Float, nil
	case "boolean":
		return gql.Boolean, nil
	default:
		return nil, fmt.Errorf("unsupported OpenAPI type %q", schema["type"])
	}
}

func hasSchemaProperties(schema map[string]interface{}) bool {
	properties, ok := schema["properties"].(map[string]interface{})
	return ok && len(properties) > 0
}

func (builder *openAPISchemaBuilder) inputType(schema map[string]interface{}, name string, resolving map[string]bool) (gql.Input, error) {
	if reference, _ := schema["$ref"].(string); reference != "" {
		componentName := referenceName(reference)
		if enum, ok := builder.enums[graphQLTypeName(componentName)]; ok {
			return enum, nil
		}
		component, ok := builder.components[componentName].(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("schema reference %q is unavailable", reference)
		}
		if values, ok := stringValues(component["enum"]); ok {
			return builder.enumType(componentName, values, false)
		}
		return nil, fmt.Errorf("input schema reference %q is not a scalar or enum", reference)
	}
	if enumValues, ok := stringValues(schema["enum"]); ok {
		return builder.enumType(name, enumValues, true)
	}
	switch schema["type"] {
	case "array":
		item, _ := schema["items"].(map[string]interface{})
		if item == nil {
			return nil, errors.New("array schema has no items")
		}
		itemType, err := builder.inputType(item, upperFirst(name)+"Item", resolving)
		if err != nil {
			return nil, err
		}
		return gql.NewList(itemType), nil
	case "string":
		return gql.String, nil
	case "integer":
		return gql.Int, nil
	case "number":
		return gql.Float, nil
	case "boolean":
		return gql.Boolean, nil
	default:
		return nil, fmt.Errorf("unsupported OpenAPI argument type %q", schema["type"])
	}
}

func (builder *openAPISchemaBuilder) objectType(schema map[string]interface{}, name string, resolving map[string]bool) (*gql.Object, error) {
	if object, ok := builder.objects[name]; ok {
		return object, nil
	}
	properties, _ := schema["properties"].(map[string]interface{})
	if len(properties) == 0 {
		return nil, fmt.Errorf("object schema %q has no typed properties", name)
	}
	required := map[string]bool{}
	if values, ok := schema["required"].([]interface{}); ok {
		for _, raw := range values {
			if value, ok := raw.(string); ok {
				required[value] = true
			}
		}
	}
	description, _ := schema["description"].(string)
	var buildErr error
	object := gql.NewObject(gql.ObjectConfig{
		Name: name, Description: swagger.TranslateOpenAPIText(builder.language, description),
		Fields: gql.FieldsThunk(func() gql.Fields {
			fields := gql.Fields{}
			keys := make([]string, 0, len(properties))
			for key := range properties {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				property, ok := properties[key].(map[string]interface{})
				if !ok {
					buildErr = fmt.Errorf("object property %q has no schema", key)
					builder.buildErrors = append(builder.buildErrors, buildErr)
					return fields
				}
				fieldName := lowerCamel(key)
				fieldType, err := builder.outputType(property, name+upperFirst(fieldName), resolving)
				if err != nil {
					buildErr = fmt.Errorf("property %s: %w", key, err)
					builder.buildErrors = append(builder.buildErrors, buildErr)
					return fields
				}
				if required[key] && property["nullable"] != true {
					fieldType = gql.NewNonNull(fieldType)
				}
				originalName := key
				mapProperty := hasAdditionalProperties(property)
				fieldDescription, _ := property["description"].(string)
				fields[fieldName] = &gql.Field{
					Type: fieldType, Description: swagger.TranslateOpenAPIText(builder.language, fieldDescription),
					Resolve: func(params gql.ResolveParams) (interface{}, error) {
						value := valueByJSONName(params.Source, originalName)
						if mapProperty {
							return mapEntries(value), nil
						}
						return value, nil
					},
				}
			}
			return fields
		}),
	})
	builder.objects[name] = object
	return object, buildErr
}

func hasAdditionalProperties(schema map[string]interface{}) bool {
	_, ok := schema["additionalProperties"]
	return ok
}

func mapEntries(value interface{}) []interface{} {
	entries := map[string]interface{}{}
	switch values := value.(type) {
	case map[string]interface{}:
		entries = values
	case map[string]string:
		for key, item := range values {
			entries[key] = item
		}
	case map[string]int:
		for key, item := range values {
			entries[key] = item
		}
	case map[int]int:
		for key, item := range values {
			entries[fmt.Sprint(key)] = item
		}
	}
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]interface{}, 0, len(keys))
	for _, key := range keys {
		result = append(result, map[string]interface{}{"key": key, "value": entries[key]})
	}
	return result
}

func (builder *openAPISchemaBuilder) enumType(name string, values []string, input bool) (*gql.Enum, error) {
	name = graphQLTypeName(name)
	registry := builder.enums
	if existing, ok := registry[name]; ok {
		return existing, nil
	}
	configs := gql.EnumValueConfigMap{}
	for _, value := range values {
		graphqlValue := graphQLName(value)
		configs[graphqlValue] = &gql.EnumValueConfig{Value: value}
	}
	enum := gql.NewEnum(gql.EnumConfig{Name: name, Values: configs})
	registry[name] = enum
	if err := enum.Error(); err != nil {
		return nil, err
	}
	return enum, nil
}

func valueByJSONName(source interface{}, name string) interface{} {
	switch value := source.(type) {
	case map[string]interface{}:
		return value[name]
	case map[string]string:
		return value[name]
	default:
		return nil
	}
}

func stringValues(raw interface{}) ([]string, bool) {
	values, ok := raw.([]interface{})
	if !ok || len(values) == 0 {
		return nil, false
	}
	result := make([]string, 0, len(values))
	for _, rawValue := range values {
		value, ok := rawValue.(string)
		if !ok {
			return nil, false
		}
		result = append(result, value)
	}
	return result, true
}

func referenceName(reference string) string {
	parts := strings.Split(reference, "/")
	return strings.ReplaceAll(strings.ReplaceAll(parts[len(parts)-1], "~1", "/"), "~0", "~")
}

func graphQLTypeName(value string) string {
	name := graphQLName(value)
	if name == "" {
		return "GeneratedType"
	}
	return upperFirst(name)
}

func upperFirst(value string) string {
	if value == "" {
		return value
	}
	letters := []rune(value)
	letters[0] = unicode.ToUpper(letters[0])
	return string(letters)
}

func healthGraphQLResultSchema(schema map[string]interface{}) map[string]interface{} {
	properties, _ := schema["properties"].(map[string]interface{})
	if properties == nil {
		return schema
	}
	properties["checks"] = map[string]interface{}{
		"type": "array",
		"items": map[string]interface{}{
			"type": "object", "required": []interface{}{"name", "status", "message"},
			"properties": map[string]interface{}{
				"name":    map[string]interface{}{"type": "string"},
				"status":  map[string]interface{}{"type": "string"},
				"message": map[string]interface{}{"type": "string", "nullable": true},
			},
		},
	}
	properties["stats"] = map[string]interface{}{
		"type": "array",
		"items": map[string]interface{}{
			"type": "object", "required": []interface{}{"name", "value"},
			"properties": map[string]interface{}{
				"name":  map[string]interface{}{"type": "string"},
				"value": map[string]interface{}{"type": "string"},
			},
		},
	}
	return schema
}

func normalizeHealthResult(value interface{}) interface{} {
	encoded, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var result map[string]interface{}
	if err := json.Unmarshal(encoded, &result); err != nil {
		return value
	}
	if result == nil {
		return value
	}
	result["checks"] = healthEntries(result["checks"], true)
	result["stats"] = healthEntries(result["stats"], false)
	return result
}

func healthEntries(value interface{}, check bool) []interface{} {
	entries, ok := value.(map[string]interface{})
	if !ok {
		if existing, ok := value.([]interface{}); ok {
			return existing
		}
		return []interface{}{}
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]interface{}, 0, len(names))
	for _, name := range names {
		if check {
			item, _ := entries[name].(map[string]interface{})
			if item == nil {
				item = map[string]interface{}{}
			}
			result = append(result, map[string]interface{}{
				"name": name, "status": item["status"], "message": item["message"],
			})
		} else {
			result = append(result, map[string]interface{}{"name": name, "value": fmt.Sprint(entries[name])})
		}
	}
	return result
}
