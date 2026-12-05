package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSwaggerTextBrowserRendersOperationsFromServedSpec(t *testing.T) {
	handler := testServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/docs/swagger", nil)
	request.Header.Set("User-Agent", "Lynx/2.8.9")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("Swagger text-browser status = %d", response.Code)
	}
	spec, err := servedOpenAPISpecForLanguage("en")
	if err != nil {
		t.Fatal(err)
	}
	operations, err := swaggerOperationsFromSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(operations) == 0 {
		t.Fatal("served OpenAPI spec has no operations")
	}
	first := operations[0]
	body := response.Body.String()
	for _, value := range []string{first.Method, first.Path, first.Summary, `href="/api/v1/server/swagger"`} {
		if !strings.Contains(body, value) {
			t.Errorf("Swagger text-browser fallback omitted %q", value)
		}
	}
	if strings.Contains(body, `src="/static/js/docs-swagger.js`) || strings.Contains(body, `src="/static/vendor/swagger-ui/`) {
		t.Fatal("Swagger text-browser fallback loaded interactive scripts")
	}
}

func TestSwaggerOperationParserRejectsMissingSummaries(t *testing.T) {
	if _, err := swaggerOperationsFromSpec([]byte(`{"paths":{"/example":{"get":{"operationId":"example"}}}}`)); err == nil {
		t.Fatal("Swagger operation parser accepted a missing summary")
	}
}
