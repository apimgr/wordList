package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLinkedTokenAPIsRejectUnknownFieldsAndTrailingJSON(t *testing.T) {
	handler, _ := testTokenServer(t)
	issue := httptest.NewRecorder()
	handler.ServeHTTP(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var issued struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(issue.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	primary := issued.Data["owner_token"]
	if issue.Code != http.StatusCreated || primary == "" {
		t.Fatalf("primary issue status/body = %d %s", issue.Code, issue.Body.String())
	}

	create := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(body))
		request.RemoteAddr = "192.0.2.2:1234"
		request.Header.Set("Authorization", "Bearer "+primary)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	created := create(`{"name":"automation"}`)
	var linked struct {
		Data map[string]interface{} `json:"data"`
	}
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &linked) != nil {
		t.Fatalf("linked token create status/body = %d %s", created.Code, created.Body.String())
	}
	linkedID, ok := linked.Data["id"].(string)
	if !ok || linkedID == "" {
		t.Fatalf("linked token response has no ID: %#v", linked.Data)
	}
	for _, body := range []string{
		`{"name":"unknown-field","unexpected":true}`,
		`{"name":"trailing-value"}{"name":"ignored"}`,
	} {
		if response := create(body); response.Code != http.StatusBadRequest {
			t.Errorf("linked token create body %q status = %d, want 400", body, response.Code)
		}
	}

	for _, body := range []string{
		`{"name":"renamed","unexpected":true}`,
		`{"name":"renamed"}{"name":"ignored"}`,
	} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/preferences/tokens/"+linkedID, strings.NewReader(body))
		request.RemoteAddr = "192.0.2.3:1234"
		request.Header.Set("Authorization", "Bearer "+primary)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("linked token update body %q status = %d, want 400", body, response.Code)
		}
	}
}
