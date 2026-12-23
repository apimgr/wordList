package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"

	graphqlapi "github.com/apimgr/wordList/src/graphql"
	"github.com/go-chi/chi/v5"
)

var graphQLPathParameter = regexp.MustCompile(`\{([^{}]+)\}`)

func graphqlOperationResolver(api http.Handler, apiVersion string, incoming *http.Request) graphqlapi.OperationResolver {
	return func(ctx context.Context, operation graphqlapi.OperationResolverRequest) (interface{}, error) {
		path, query, err := graphQLOperationURL(operation.Path, operation.Args, apiVersion)
		if err != nil {
			return nil, graphqlapi.RESTError{Code: "VALIDATION_FAILED", Status: http.StatusBadRequest, Message: err.Error()}
		}
		requestContext := context.WithValue(ctx, chi.RouteCtxKey, chi.NewRouteContext())
		request := incoming.Clone(requestContext)
		request.Method = http.MethodGet
		decodedPath, err := url.PathUnescape(path)
		if err != nil {
			return nil, graphqlapi.RESTError{Code: "VALIDATION_FAILED", Status: http.StatusBadRequest, Message: "GraphQL operation path argument is invalid"}
		}
		request.URL = &url.URL{Path: decodedPath, RawPath: path, RawQuery: query}
		request.RequestURI = request.URL.RequestURI()
		request.Body = http.NoBody
		request.Header = incoming.Header.Clone()
		request.Header.Set("Accept", "application/json")
		request.Header.Del("Authorization")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		result := response.Result()
		body, readErr := io.ReadAll(io.LimitReader(result.Body, 2<<20))
		closeErr := result.Body.Close()
		if readErr != nil {
			return nil, graphqlapi.RESTError{Code: "SERVER_ERROR", Status: http.StatusInternalServerError, Message: "GraphQL operation response could not be read"}
		}
		if closeErr != nil {
			return nil, graphqlapi.RESTError{Code: "SERVER_ERROR", Status: http.StatusInternalServerError, Message: "GraphQL operation response could not be closed"}
		}
		if result.StatusCode < http.StatusOK || result.StatusCode >= http.StatusMultipleChoices {
			return nil, graphQLRESTError(result.StatusCode, body)
		}
		if strings.Contains(strings.ToLower(result.Header.Get("Content-Type")), "text/plain") {
			return string(body), nil
		}
		var payload interface{}
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, graphqlapi.RESTError{Code: "SERVER_ERROR", Status: http.StatusInternalServerError, Message: "GraphQL operation returned an invalid JSON response"}
		}
		if envelope, ok := payload.(map[string]interface{}); ok {
			if data, exists := envelope["data"]; exists {
				if pagination, hasPagination := envelope["pagination"]; hasPagination {
					if result, ok := data.(map[string]interface{}); ok {
						result["pagination"] = pagination
					}
				}
				return data, nil
			}
		}
		return payload, nil
	}
}

func graphQLOperationURL(pathTemplate string, args map[string]interface{}, apiVersion string) (string, string, error) {
	if apiVersion == "" {
		apiVersion = "v1"
	}
	pathArguments := make(map[string]bool)
	for _, match := range graphQLPathParameter.FindAllStringSubmatch(pathTemplate, -1) {
		pathArguments[match[1]] = true
	}
	path := graphQLPathParameter.ReplaceAllStringFunc(pathTemplate, func(placeholder string) string {
		name := strings.Trim(placeholder, "{}")
		value, exists := args[name]
		if !exists {
			return placeholder
		}
		return url.PathEscape(fmt.Sprint(value))
	})
	if strings.Contains(path, "{") || strings.Contains(path, "}") {
		return "", "", fmt.Errorf("required path argument is unavailable for %s", pathTemplate)
	}
	if !strings.HasPrefix(path, "/") {
		return "", "", fmt.Errorf("OpenAPI path %q is invalid", pathTemplate)
	}
	if path == "/" {
		path = "/api/" + apiVersion + "/"
	} else if !strings.HasPrefix(path, "/api/") {
		path = "/api/" + apiVersion + path
	}
	query := url.Values{}
	for name, value := range args {
		if pathArguments[name] || value == nil {
			continue
		}
		switch values := value.(type) {
		case []interface{}:
			for _, item := range values {
				query.Add(name, fmt.Sprint(item))
			}
		case []string:
			for _, item := range values {
				query.Add(name, item)
			}
		default:
			query.Set(name, fmt.Sprint(value))
		}
	}
	return path, query.Encode(), nil
}

func graphQLRESTError(status int, body []byte) error {
	code := http.StatusText(status)
	message := "REST operation failed"
	var response map[string]interface{}
	if json.Unmarshal(body, &response) == nil {
		if value, ok := response["error"].(string); ok && value != "" {
			code = value
		}
		if value, ok := response["message"].(string); ok && value != "" {
			message = value
		}
	}
	if code == "" {
		code = "HTTP_ERROR"
	}
	return graphqlapi.RESTError{Code: code, Status: status, Message: message}
}
