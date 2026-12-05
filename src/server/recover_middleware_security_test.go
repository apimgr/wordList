package server

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecoverMiddlewareDoesNotLogPanicValue(t *testing.T) {
	const secret = "adm_test-secret-value-that-must-not-be-logged"
	var output bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previousOutput) })

	handler := recoverMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(secret)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))

	if response.Code != http.StatusInternalServerError {
		t.Fatalf("recovered panic status = %d, want %d", response.Code, http.StatusInternalServerError)
	}
	if strings.Contains(output.String(), secret) {
		t.Fatalf("panic value was logged: %q", output.String())
	}
}
