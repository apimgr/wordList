package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
)

func TestHomepageAPIUsesCanonicalEnvelopeAndFields(t *testing.T) {
	cfg := &config.ServerConfig{}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest("GET", "/api/v1/homepage", nil)
	homepageAPIHandler(cfg).ServeHTTP(recorder, request)
	if recorder.Code != 200 {
		t.Fatalf("homepage status = %d, body %s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("homepage content type = %q", got)
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Title       string            `json:"title"`
			Description string            `json:"description"`
			Actions     []homepageAction  `json:"actions"`
			Sections    []homepageSection `json:"sections"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode homepage response: %v", err)
	}
	if !response.OK || response.Data.Title != "WordList API" || response.Data.Description != "Generate secure, memorable passphrases from 7,776 words." {
		t.Fatalf("homepage response = %#v", response)
	}
	if response.Data.Actions == nil || len(response.Data.Actions) != 0 || len(response.Data.Sections) != 1 || response.Data.Sections[0].ID != "word-tools" || response.Data.Sections[0].Component != homepagePassphraseGeneratorComponent || response.Data.Sections[0].Items != nil {
		t.Fatalf("homepage sections = %#v, want the configured word-tools section", response.Data.Sections)
	}
}

func TestHomepageContentUsesLocalizedDefaults(t *testing.T) {
	content := homepageContent("en")
	if content.Title != "WordList API" || content.Description != "Generate secure, memorable passphrases from 7,776 words." {
		t.Fatalf("homepage content = %#v", content)
	}
	if len(content.Sections) != 1 || content.Sections[0].ID != "word-tools" || content.Sections[0].Component != homepagePassphraseGeneratorComponent || content.Sections[0].Items != nil {
		t.Fatalf("homepage sections = %#v", content.Sections)
	}
	if err := validateHomepageContent(content); err != nil {
		t.Fatalf("validate default homepage content: %v", err)
	}
}

func TestHomepageContentLocalizesDefaultDescription(t *testing.T) {
	english := homepageContent("en")
	arabic := homepageContent("ar")
	if english.Title == "" || arabic.Title == "" || english.Description == arabic.Description || english.Sections[0].Title != "" || arabic.Sections[0].Title != "" || english.Sections[0].Description != "" || arabic.Sections[0].Description != "" {
		t.Fatalf("homepage content did not preserve title and localize description: en=%#v ar=%#v", english, arabic)
	}
}

func TestHomepageRequestLanguageMatchesPageConsentRules(t *testing.T) {
	cfg := &config.ServerConfig{}
	request := httptest.NewRequest("GET", "/api/v1/homepage", nil)
	request.Header.Set("Accept-Language", "ar")
	request.AddCookie(&http.Cookie{Name: "lang", Value: "en"})
	if got := homepageRequestLanguage(cfg, request); got != "ar" {
		t.Fatalf("unconsented language cookie overrode Accept-Language: got %q", got)
	}
	request = httptest.NewRequest("GET", "/api/v1/homepage?lang=fr", nil)
	if got := homepageRequestLanguage(cfg, request); got != "fr" {
		t.Fatalf("homepage query language = %q, want fr", got)
	}
}

func TestHomepageHTMLAndAPIUseTheSameModel(t *testing.T) {
	cfg := &config.ServerConfig{}
	handler := New(cfg, "test").Handler

	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, httptest.NewRequest("GET", "/api/v1/homepage?lang=en", nil))
	if apiResponse.Code != 200 {
		t.Fatalf("homepage API status = %d", apiResponse.Code)
	}
	var envelope struct {
		Data homepageData `json:"data"`
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode homepage API: %v", err)
	}

	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, httptest.NewRequest("GET", "/?lang=en", nil))
	if pageResponse.Code != 200 {
		t.Fatalf("homepage page status = %d", pageResponse.Code)
	}
	for _, expected := range []string{envelope.Data.Title, envelope.Data.Description} {
		if expected != "" && !strings.Contains(pageResponse.Body.String(), expected) {
			t.Errorf("homepage HTML does not render API content %q", expected)
		}
	}
	if !strings.Contains(pageResponse.Body.String(), `id="word-count"`) || !strings.Contains(pageResponse.Body.String(), `action="/"`) || strings.Contains(pageResponse.Body.String(), `class="section-card stack" id="homepage-section-word-tools"`) || strings.Contains(pageResponse.Body.String(), `homepage-section-title-word-tools`) {
		t.Fatal("homepage HTML does not render the functional passphrase generator component")
	}
}

func TestHomepagePostGeneratesWithoutCardOrHeading(t *testing.T) {
	handler := testBrowserHandlerWithStore(t, &config.ServerConfig{})
	csrf := csrfCookieForOwner(t, handler, nil)
	form := "csrf_token=" + csrf.Value + "&count=2&separator=-"
	post := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(csrf)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, post)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `class="result-card"`) || strings.Contains(response.Body.String(), `class="section-card stack" id="homepage-section-word-tools"`) || strings.Contains(response.Body.String(), `<h2 id="homepage-section-title-word-tools">`) {
		t.Fatalf("homepage POST = %d, expected direct tool result without a card or heading", response.Code)
	}
}

func TestHomepageAPIUsesFunctionalComponentWithoutItems(t *testing.T) {
	recorder := httptest.NewRecorder()
	homepageAPIHandler(&config.ServerConfig{}).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/homepage", nil))
	var envelope struct {
		Data struct {
			Sections []map[string]json.RawMessage `json:"sections"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode homepage API: %v", err)
	}
	if len(envelope.Data.Sections) != 1 {
		t.Fatalf("homepage sections = %v", envelope.Data.Sections)
	}
	section := envelope.Data.Sections[0]
	if _, ok := section["items"]; ok {
		t.Fatal("functional homepage section included items")
	}
	var component string
	if err := json.Unmarshal(section["component"], &component); err != nil || component != homepagePassphraseGeneratorComponent {
		t.Fatalf("homepage component = %q, err %v", component, err)
	}
}

func TestHomepageHTMLPreservesSectionAndItemIDs(t *testing.T) {
	page := shellPage{
		Request:        httptest.NewRequest(http.MethodGet, "/", nil),
		CurrentPath:    "/",
		Lang:           "en",
		GenerateAction: "/generate",
		HomepageActions: []homepageAction{{
			ID: "generate", Label: "Generate", URL: "/generate", Primary: true,
		}},
		Cards: []pageCard{{
			ID: "features", TitleID: "features-title", Title: "Features",
			Links: []pageLink{{
				ID:    "generate",
				URL:   "/generate",
				Title: "Generate",
			}},
		}},
	}
	response := httptest.NewRecorder()
	page.render(response)
	for _, expected := range []string{`id="features"`, `id="generate"`, `class="btn btn-primary btn-lg" href="/generate"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("homepage HTML does not preserve stable ID %q", expected)
		}
	}
}

func TestValidateHomepageActions(t *testing.T) {
	valid := homepageContent("en")
	valid.Actions = []homepageAction{{ID: "generate", Label: "Generate", URL: "/generate", Primary: true}, {ID: "search", Label: "Search", URL: "/search"}}
	if err := validateHomepageContent(valid); err != nil {
		t.Fatalf("valid homepage actions were rejected: %v", err)
	}
	invalid := []struct {
		name    string
		actions []homepageAction
	}{
		{name: "missing primary", actions: []homepageAction{{ID: "generate", Label: "Generate", URL: "/generate"}}},
		{name: "second primary", actions: []homepageAction{{ID: "generate", Label: "Generate", URL: "/generate", Primary: true}, {ID: "search", Label: "Search", URL: "/search", Primary: true}}},
		{name: "duplicate IDs", actions: []homepageAction{{ID: "generate", Label: "Generate", URL: "/generate", Primary: true}, {ID: "generate", Label: "Search", URL: "/search"}}},
		{name: "too many", actions: []homepageAction{{ID: "one", Label: "One", URL: "/one", Primary: true}, {ID: "two", Label: "Two", URL: "/two"}, {ID: "three", Label: "Three", URL: "/three"}}},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			content := homepageContent("en")
			content.Actions = test.actions
			if err := validateHomepageContent(content); err == nil {
				t.Fatal("invalid homepage actions were accepted")
			}
		})
	}
}

func TestOpenAPIAliasAndVersionedSwaggerRoutesRespond(t *testing.T) {
	handler := New(&config.ServerConfig{}, "test").Handler
	for _, path := range []string{"/api/v1/server/swagger", "/api/swagger"} {
		t.Run(path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest("GET", path, nil))
			if recorder.Code != 200 || !strings.Contains(recorder.Body.String(), `"openapi": "3.0.3"`) {
				t.Fatalf("GET %s = %d, response did not contain an OpenAPI document", path, recorder.Code)
			}
		})
	}
}

func TestValidateHomepageContent(t *testing.T) {
	tests := []struct {
		name    string
		content homepageData
		wantErr bool
	}{
		{
			name: "valid local and HTTPS links",
			content: homepageData{Title: "WordList", Actions: []homepageAction{}, Sections: []homepageSection{{
				ID: "features", Title: "Features", Description: "Available tools", Items: []homepageItem{{ID: "generate", URL: "/generate"}, {ID: "docs", URL: "https://example.org/docs"}},
			}}},
		},
		{
			name: "duplicate section IDs",
			content: homepageData{Title: "WordList", Actions: []homepageAction{}, Sections: []homepageSection{
				{ID: "features", Items: []homepageItem{}}, {ID: "features", Items: []homepageItem{}},
			}},
			wantErr: true,
		},
		{
			name: "whitespace-only component title is invalid",
			content: homepageData{Title: "WordList", Actions: []homepageAction{}, Sections: []homepageSection{{
				ID: "tool", Title: " ", Component: homepagePassphraseGeneratorComponent,
			}}},
			wantErr: true,
		},
		{
			name: "untitled component requires empty description",
			content: homepageData{Title: "WordList", Actions: []homepageAction{}, Sections: []homepageSection{{
				ID: "tool", Description: " ", Component: homepagePassphraseGeneratorComponent,
			}}},
			wantErr: true,
		},
		{
			name:    "invalid section ID",
			content: homepageData{Title: "WordList", Actions: []homepageAction{}, Sections: []homepageSection{{ID: "Bad ID", Items: []homepageItem{}}}},
			wantErr: true,
		},
		{
			name:    "invalid item ID",
			content: homepageData{Title: "WordList", Actions: []homepageAction{}, Sections: []homepageSection{{ID: "features", Items: []homepageItem{{ID: "Bad ID", URL: "/generate"}}}}},
			wantErr: true,
		},
		{
			name: "duplicate item IDs within a section",
			content: homepageData{Title: "WordList", Actions: []homepageAction{}, Sections: []homepageSection{{ID: "features", Items: []homepageItem{
				{ID: "generate", URL: "/generate"}, {ID: "generate", URL: "/search"},
			}}}},
			wantErr: true,
		},
		{
			name:    "external HTTP URL",
			content: homepageData{Title: "WordList", Actions: []homepageAction{}, Sections: []homepageSection{{ID: "features", Items: []homepageItem{{ID: "site", URL: "http://example.org"}}}}},
			wantErr: true,
		},
		{
			name:    "protocol-relative URL",
			content: homepageData{Title: "WordList", Actions: []homepageAction{}, Sections: []homepageSection{{ID: "features", Items: []homepageItem{{ID: "site", URL: "//example.org"}}}}},
			wantErr: true,
		},
		{
			name:    "path traversal",
			content: homepageData{Title: "WordList", Actions: []homepageAction{}, Sections: []homepageSection{{ID: "features", Items: []homepageItem{{ID: "admin", URL: "/../admin"}}}}},
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateHomepageContent(test.content)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateHomepageContent() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}
