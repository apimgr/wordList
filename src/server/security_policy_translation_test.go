package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDefaultSecurityPolicyUsesRequestedLanguage(t *testing.T) {
	for _, test := range []struct {
		language string
		headings []string
	}{
		{language: "en", headings: []string{"Scope", "Out of scope"}},
		{language: "fr", headings: []string{"Périmètre", "Hors périmètre"}},
		{language: "de", headings: []string{"Geltungsbereich", "Nicht im Geltungsbereich"}},
		{language: "es", headings: []string{"Alcance", "Fuera del alcance"}},
		{language: "it", headings: []string{"Ambito", "Esclusioni"}},
		{language: "ar", headings: []string{"النطاق", "خارج النطاق"}},
	} {
		t.Run(test.language, func(t *testing.T) {
			handler := testServer(t)
			path := "/server/security/policy?lang=" + test.language
			pageRequest := httptest.NewRequest(http.MethodGet, path, nil)
			pageRequest.Header.Set("Accept", "text/html")
			pageResponse := httptest.NewRecorder()
			handler.ServeHTTP(pageResponse, pageRequest)
			if pageResponse.Code != http.StatusOK {
				t.Fatalf("policy page status = %d", pageResponse.Code)
			}
			for _, heading := range test.headings {
				if !strings.Contains(pageResponse.Body.String(), heading) {
					t.Errorf("policy page is missing localized heading %q", heading)
				}
			}

			apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/security/policy?lang="+test.language, nil)
			apiRequest.Header.Set("Accept", "application/json")
			apiResponse := httptest.NewRecorder()
			handler.ServeHTTP(apiResponse, apiRequest)
			var envelope struct {
				Data struct {
					Policy string `json:"policy"`
				} `json:"data"`
			}
			if apiResponse.Code != http.StatusOK || json.Unmarshal(apiResponse.Body.Bytes(), &envelope) != nil {
				t.Fatalf("policy API status/body = %d %s", apiResponse.Code, apiResponse.Body.String())
			}
			for _, heading := range test.headings {
				if !strings.Contains(envelope.Data.Policy, "## "+heading) {
					t.Errorf("policy API is missing localized heading %q", heading)
				}
			}
		})
	}
}
