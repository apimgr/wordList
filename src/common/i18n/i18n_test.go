package i18n

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var interpolationPattern = regexp.MustCompile(`\{[a-zA-Z][a-zA-Z0-9_]*\}`)

func TestKeyConsistency(t *testing.T) {
	want := make([]string, 0, len(messages["en"]))
	for key := range messages["en"] {
		want = append(want, key)
	}
	sort.Strings(want)
	for _, lang := range Codes() {
		got := make([]string, 0, len(messages[lang]))
		for key := range messages[lang] {
			got = append(got, key)
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("locale %s keys do not match English", lang)
		}
		for key, value := range messages[lang] {
			if strings.TrimSpace(value) == "" {
				t.Errorf("locale %s has an empty value for %s", lang, key)
			}
			if key == "meta.version" || strings.HasPrefix(key, "meta.") {
				continue
			}
			if got, expected := interpolationPattern.FindAllString(value, -1), interpolationPattern.FindAllString(messages["en"][key], -1); !reflect.DeepEqual(sorted(got), sorted(expected)) {
				t.Errorf("locale %s placeholders for %s = %v, want %v", lang, key, got, expected)
			}
		}
	}
}

func TestTranslationKeysInSourceExist(t *testing.T) {
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate translation test source")
	}
	sourceDir := filepath.Dir(currentFile)
	if !filepath.IsAbs(sourceDir) {
		sourceDir, _ = os.Getwd()
	}
	repoRoot := sourceDir
	for {
		if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(repoRoot)
		if parent == repoRoot {
			t.Fatal("could not locate project go.mod for translation source scan")
		}
		repoRoot = parent
	}
	known := make(map[string]struct{}, len(messages["en"]))
	for key := range messages["en"] {
		known[key] = struct{}{}
	}

	translationTemplateCall := regexp.MustCompile(`\bt(?:f|p)?\s+(?:(?:\$?\.)?[A-Za-z_][A-Za-z0-9_]*\s+)?"([a-z][a-z0-9_.-]+)"`)
	javascriptTranslationCall := regexp.MustCompile(`(?:i18n|translations?)\.t\(\s*["']([a-z][a-z0-9_.-]+)["']`)
	translationKeyPattern := regexp.MustCompile(`^[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*$`)
	var failures []string
	err := filepath.WalkDir(filepath.Join(repoRoot, "src"), func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == "vendor" || strings.HasPrefix(entry.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		ext := filepath.Ext(path)
		if ext != ".go" && ext != ".rs" && ext != ".js" && ext != ".html" && ext != ".tmpl" {
			return nil
		}
		if ext == ".go" && strings.HasSuffix(path, "_test.go") {
			return nil
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		keys := make(map[string]struct{})
		if ext == ".go" {
			file, err := parser.ParseFile(token.NewFileSet(), path, contents, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok || len(call.Args) < 2 {
					return true
				}
				name := ""
				switch function := call.Fun.(type) {
				case *ast.Ident:
					name = function.Name
				case *ast.SelectorExpr:
					name = function.Sel.Name
				}
				if name != "Translate" && name != "TranslateFormat" && name != "TranslatePlural" && name != "TranslatePluralNumber" {
					return true
				}
				if name == "TranslatePlural" || name == "TranslatePluralNumber" {
					return true
				}
				literal, ok := call.Args[1].(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				key, err := strconv.Unquote(literal.Value)
				if err == nil && translationKeyPattern.MatchString(key) {
					keys[key] = struct{}{}
				}
				return true
			})
			ast.Inspect(file, func(node ast.Node) bool {
				field, ok := node.(*ast.KeyValueExpr)
				if !ok {
					return true
				}
				name, ok := field.Key.(*ast.Ident)
				if !ok || !strings.HasSuffix(strings.ToLower(name.Name), "titlekey") && !strings.HasSuffix(strings.ToLower(name.Name), "desckey") {
					return true
				}
				literal, ok := field.Value.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				key, err := strconv.Unquote(literal.Value)
				if err == nil && translationKeyPattern.MatchString(key) {
					keys[key] = struct{}{}
				}
				return true
			})
		} else {
			for _, pattern := range []*regexp.Regexp{translationTemplateCall, javascriptTranslationCall} {
				for _, match := range pattern.FindAllSubmatch(contents, -1) {
					key := string(match[1])
					if translationKeyPattern.MatchString(key) {
						keys[key] = struct{}{}
					}
				}
			}
		}
		for key := range keys {
			if _, ok := known[key]; !ok {
				relative, _ := filepath.Rel(repoRoot, path)
				failures = append(failures, relative+": "+key)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan translation source: %v", err)
	}
	sort.Strings(failures)
	if len(failures) > 0 {
		t.Errorf("source uses translation keys missing from en.json:\n%s", strings.Join(failures, "\n"))
	}
}

func TestPluralConsistency(t *testing.T) {
	wantKeys := make([]string, 0, len(pluralMessages["en"]))
	for key := range pluralMessages["en"] {
		wantKeys = append(wantKeys, key)
	}
	sort.Strings(wantKeys)
	for _, lang := range registry {
		gotKeys := make([]string, 0, len(pluralMessages[lang.Code]))
		for key, categories := range pluralMessages[lang.Code] {
			gotKeys = append(gotKeys, key)
			allowed := append([]string(nil), lang.PluralCategories...)
			allowed = append(allowed, "zero")
			for category, text := range categories {
				if strings.TrimSpace(text) == "" {
					t.Errorf("locale %s has empty plural %s/%s", lang.Code, key, category)
				}
				if !contains(allowed, category) {
					t.Errorf("locale %s has unsupported category %s for %s", lang.Code, category, key)
				}
			}
			for _, category := range lang.PluralCategories {
				if _, ok := categories[category]; !ok {
					t.Errorf("locale %s is missing %s for %s", lang.Code, category, key)
				}
			}
			wantPlaceholders := withoutCount(interpolationPattern.FindAllString(pluralMessages["en"][key]["other"], -1))
			for category, text := range categories {
				got := withoutCount(interpolationPattern.FindAllString(text, -1))
				if !reflect.DeepEqual(sorted(got), sorted(wantPlaceholders)) {
					t.Errorf("locale %s plural %s/%s placeholders = %v, want %v", lang.Code, key, category, got, wantPlaceholders)
				}
			}
		}
		sort.Strings(gotKeys)
		if !reflect.DeepEqual(gotKeys, wantKeys) {
			t.Errorf("locale %s plural keys = %v, want %v", lang.Code, gotKeys, wantKeys)
		}
	}
}

func TestPluralTranslationAndFormat(t *testing.T) {
	for _, test := range []struct {
		lang  string
		count int
		want  string
	}{
		{"en", 1, "1 item"}, {"en", 3, "3 items"}, {"fr", 0, "0 élément"},
		{"ar", 0, "لا عناصر"}, {"ar", 2, "عنصران"}, {"it", 1000000, "1000000 elementi"},
	} {
		if got := TranslatePlural(test.lang, "items", test.count); got != test.want {
			t.Errorf("TranslatePlural(%q, items, %d) = %q, want %q", test.lang, test.count, got, test.want)
		}
	}
	if got := TranslatePlural("xx", "items", 2); got != "2 items" {
		t.Errorf("unsupported-language plural fallback = %q", got)
	}
	if got := TranslateFormat("en", "token.primary_help", map[string]string{"resources": "%s {count}"}); got != "Full access to your %s {count}. Keep it private." {
		t.Errorf("literal interpolation = %q", got)
	}
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
func withoutCount(values []string) []string {
	result := values[:0]
	for _, value := range values {
		if value != "{count}" {
			result = append(result, value)
		}
	}
	return result
}

func TestLocalesFS(t *testing.T) {
	entries, err := fs.Glob(localeFiles, "locales/*.json")
	if err != nil {
		t.Fatal(err)
	}
	registryCodes := Codes()
	fileCodes := make([]string, 0, len(entries))
	for _, entry := range entries {
		fileCodes = append(fileCodes, strings.TrimSuffix(strings.TrimPrefix(entry, "locales/"), ".json"))
	}
	sort.Strings(fileCodes)
	if !reflect.DeepEqual(fileCodes, registryCodes) {
		t.Fatalf("embedded locale files = %v, registry = %v", fileCodes, registryCodes)
	}
	for _, language := range registry {
		data, err := localeFiles.ReadFile("locales/" + language.Code + ".json")
		if err != nil {
			t.Fatalf("read %s: %v", language.Code, err)
		}
		var locale struct {
			Meta struct {
				Language   string `json:"language"`
				Name       string `json:"name"`
				NativeName string `json:"native_name"`
				Direction  string `json:"direction"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(data, &locale); err != nil {
			t.Fatalf("decode %s: %v", language.Code, err)
		}
		if locale.Meta.Language != language.Code || locale.Meta.Name != language.Name || locale.Meta.NativeName != language.Native || locale.Meta.Direction != language.Direction {
			t.Errorf("locale %s metadata does not match the registry", language.Code)
		}
		if len(language.PluralCategories) == 0 || language.PluralCategories[len(language.PluralCategories)-1] != "other" {
			t.Errorf("locale %s has invalid plural category metadata: %v", language.Code, language.PluralCategories)
		}
	}
}

func sorted(values []string) []string {
	result := append([]string(nil), values...)
	sort.Strings(result)
	return result
}

func TestLanguageSelection(t *testing.T) {
	tests := []struct {
		name   string
		url    string
		cookie string
		accept string
		want   string
	}{
		{name: "query", url: "/?lang=fr", accept: "de", want: "fr"},
		{name: "regional cookie", url: "/", cookie: "es-MX", accept: "de", want: "es"},
		{name: "weighted header", url: "/", accept: "de;q=0.4, fr-CA;q=0.9", want: "fr"},
		{name: "invalid quality ignored", url: "/", accept: "de;q=2, fr;q=0.8", want: "fr"},
		{name: "unsupported", url: "/", accept: "ja", want: "en"},
		{name: "default", url: "/", want: "en"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", test.url, nil)
			if test.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "lang", Value: test.cookie})
			}
			r.Header.Set("Accept-Language", test.accept)
			if got := LanguageFromRequest(r); got != test.want {
				t.Errorf("LanguageFromRequest() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestLanguageFromRequestUsesConfiguredDefaultForUnsupportedPreferences(t *testing.T) {
	r := httptest.NewRequest("GET", "/?lang=ja", nil)
	r.AddCookie(&http.Cookie{Name: "lang", Value: "zh"})
	r.Header.Set("Accept-Language", "ja,zh;q=0.8")
	if got := LanguageFromRequestWithDefault(r, "de"); got != "de" {
		t.Fatalf("unsupported request preferences = %q, want de", got)
	}
	r.Header.Set("Accept-Language", "fr-CA,fr;q=0.9")
	if got := LanguageFromRequestWithDefault(r, "de"); got != "fr" {
		t.Fatalf("supported Accept-Language = %q, want fr", got)
	}
	r = httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(WithDefaultLanguage(r.Context(), "es"))
	if got := LanguageFromRequest(r); got != "es" {
		t.Fatalf("context default language = %q, want es", got)
	}
}

func TestResolveLanguagePriorityAndFallback(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LANG", "es_MX.UTF-8")
	if got := ResolveLanguage("fr", "de"); got != "fr" {
		t.Fatalf("flag language = %q, want fr", got)
	}
	if got := ResolveLanguage("", "de"); got != "de" {
		t.Fatalf("configured language = %q, want de", got)
	}
	if got := ResolveLanguage("", ""); got != "es" {
		t.Fatalf("system language = %q, want es", got)
	}
	if got := ResolveLanguage("unsupported", "de"); got != "de" {
		t.Fatalf("unsupported flag language = %q, want configured de", got)
	}
}

func TestTranslationFallbackAndDirection(t *testing.T) {
	if got := Translate("xx", "common.home"); got != Translate("en", "common.home") {
		t.Fatalf("unsupported language fallback = %q", got)
	}
	if got := Direction("ar"); got != "rtl" {
		t.Fatalf("Arabic direction = %q, want rtl", got)
	}
	if got := Direction("en"); got != "ltr" {
		t.Fatalf("English direction = %q, want ltr", got)
	}
}

func TestTranslateMessageMatchesEnglishAndActiveLocale(t *testing.T) {
	translated, ok := TranslateMessage("es", Translate("en", "error.method_not_allowed"))
	if !ok || translated != Translate("es", "error.method_not_allowed") {
		t.Fatalf("English message translation = %q, %v", translated, ok)
	}
	translated, ok = TranslateMessage("es", Translate("es", "error.method_not_allowed"))
	if !ok || translated != Translate("es", "error.method_not_allowed") {
		t.Fatalf("active-locale message match = %q, %v", translated, ok)
	}
	if _, ok := TranslateMessage("es", "internal failure at /private/path"); ok {
		t.Fatal("matched an unknown message")
	}
}

func TestLanguageFromRequestFallsBackAfterInvalidCookie(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "lang", Value: "unsupported"})
	r.Header.Set("Accept-Language", "fr-CA,fr;q=0.9,en;q=0.8")
	if got := LanguageFromRequest(r); got != "fr" {
		t.Fatalf("LanguageFromRequest() = %q, want fr", got)
	}
}
