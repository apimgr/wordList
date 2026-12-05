package i18n

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

//go:embed locales/*.json
var localeFiles embed.FS

type Language struct {
	Code             string
	Name             string
	Native           string
	Direction        string
	PluralCategories []string
	Required         bool
}

var registry = []Language{
	{Code: "ar", Name: "Arabic", Native: "العربية", Direction: "rtl", PluralCategories: []string{"zero", "one", "two", "few", "many", "other"}, Required: true},
	{Code: "de", Name: "German", Native: "Deutsch", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "en", Name: "English", Native: "English", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "es", Name: "Spanish", Native: "Español", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "fr", Name: "French", Native: "Français", Direction: "ltr", PluralCategories: []string{"one", "other"}, Required: true},
	{Code: "it", Name: "Italian", Native: "Italiano", Direction: "ltr", PluralCategories: []string{"one", "many", "other"}, Required: true},
}

var messages = loadMessages()
var pluralMessages = loadPluralMessages()
var messageKeys = sortedMessageKeys()

var pluralKeys = map[plural.Form]string{
	plural.Zero: "zero", plural.One: "one", plural.Two: "two",
	plural.Few: "few", plural.Many: "many", plural.Other: "other",
}

func loadMessages() map[string]map[string]string {
	out := make(map[string]map[string]string, len(registry))
	for _, lang := range registry {
		data, err := localeFiles.ReadFile("locales/" + lang.Code + ".json")
		if err != nil {
			panic(fmt.Sprintf("missing locale %s: %v", lang.Code, err))
		}
		var nested map[string]any
		if err := json.Unmarshal(data, &nested); err != nil {
			panic(fmt.Sprintf("invalid locale %s: %v", lang.Code, err))
		}
		flat := make(map[string]string)
		for key, value := range nested {
			if key == "plurals" {
				continue
			}
			if child, ok := value.(map[string]any); ok {
				flatten(key, child, flat)
			} else if text, ok := value.(string); ok {
				flat[key] = text
			}
		}
		out[lang.Code] = flat
	}
	return out
}

func sortedMessageKeys() []string {
	keys := make([]string, 0, len(messages["en"]))
	for key := range messages["en"] {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func loadPluralMessages() map[string]map[string]map[string]string {
	out := make(map[string]map[string]map[string]string, len(registry))
	for _, lang := range registry {
		data, err := localeFiles.ReadFile("locales/" + lang.Code + ".json")
		if err != nil {
			panic(fmt.Sprintf("missing locale %s: %v", lang.Code, err))
		}
		var root struct {
			Plurals map[string]any `json:"plurals"`
		}
		if err := json.Unmarshal(data, &root); err != nil {
			panic(fmt.Sprintf("invalid locale %s: %v", lang.Code, err))
		}
		out[lang.Code] = make(map[string]map[string]string)
		flattenPlural("", root.Plurals, out[lang.Code])
	}
	return out
}

func flattenPlural(prefix string, source map[string]any, out map[string]map[string]string) {
	for key, value := range source {
		full := key
		if prefix != "" {
			full = prefix + "." + key
		}
		children, ok := value.(map[string]any)
		if !ok {
			continue
		}
		categories := make(map[string]string, len(children))
		isMessage := true
		for category, text := range children {
			value, ok := text.(string)
			if !ok {
				isMessage = false
				break
			}
			categories[category] = value
		}
		if isMessage {
			out[full] = categories
			continue
		}
		flattenPlural(full, children, out)
	}
}

func flatten(prefix string, source map[string]any, out map[string]string) {
	for key, value := range source {
		full := key
		if prefix != "" {
			full = prefix + "." + key
		}
		switch value := value.(type) {
		case string:
			out[full] = value
		case map[string]any:
			flatten(full, value, out)
		}
	}
}

func Supported() []Language {
	result := append([]Language(nil), registry...)
	return result
}

func Codes() []string {
	result := make([]string, 0, len(registry))
	for _, lang := range registry {
		result = append(result, lang.Code)
	}
	sort.Strings(result)
	return result
}

func RequiredCodes() []string {
	var result []string
	for _, lang := range registry {
		if lang.Required {
			result = append(result, lang.Code)
		}
	}
	sort.Strings(result)
	return result
}

func IsSupported(code string) bool {
	_, ok := messages[normalize(code)]
	return ok
}

// ResolveLanguage applies CLI, configuration, and system-locale precedence.
func ResolveLanguage(flagLanguage, configuredLanguage string) string {
	flagLanguage = strings.TrimSpace(flagLanguage)
	configuredLanguage = strings.TrimSpace(configuredLanguage)
	if flagLanguage != "" && !strings.EqualFold(flagLanguage, "auto") {
		if candidate := normalize(flagLanguage); IsSupported(candidate) {
			return candidate
		}
	}
	if configuredLanguage != "" && !strings.EqualFold(configuredLanguage, "auto") {
		if candidate := normalize(configuredLanguage); IsSupported(candidate) {
			return candidate
		}
		return "en"
	}
	for _, value := range []string{os.Getenv("LC_ALL"), os.Getenv("LANG")} {
		if strings.TrimSpace(value) == "" {
			continue
		}
		value = strings.SplitN(value, ".", 2)[0]
		value = strings.SplitN(value, "@", 2)[0]
		value = strings.SplitN(value, "_", 2)[0]
		language := normalize(value)
		if IsSupported(language) {
			return language
		}
		return "en"
	}
	return "en"
}

func Direction(code string) string {
	for _, lang := range registry {
		if lang.Code == normalize(code) {
			return lang.Direction
		}
	}
	return "ltr"
}

func NativeName(code string) string {
	for _, lang := range registry {
		if lang.Code == normalize(code) {
			return lang.Native
		}
	}
	return registry[2].Native
}

func normalize(code string) string {
	return strings.ToLower(strings.TrimSpace(strings.SplitN(code, "-", 2)[0]))
}

func Translate(lang, key string) string {
	lang = normalize(lang)
	if value, ok := messages[lang][key]; ok {
		return value
	}
	if value, ok := messages["en"][key]; ok {
		return value
	}
	return key
}

// TranslateMessage matches an existing English or active-locale message to its key.
func TranslateMessage(lang, message string) (string, bool) {
	lang = normalize(lang)
	if !IsSupported(lang) {
		lang = "en"
	}
	for _, key := range messageKeys {
		if messages[lang][key] == message {
			return message, true
		}
	}
	for _, key := range messageKeys {
		if messages["en"][key] == message {
			return Translate(lang, key), true
		}
	}
	return message, false
}

// TranslateFormat replaces named placeholders literally; missing placeholders remain visible.
func TranslateFormat(lang, key string, args map[string]string) string {
	text := Translate(lang, key)
	for name, value := range args {
		text = strings.ReplaceAll(text, "{"+name+"}", value)
	}
	return text
}

// TranslatePlural selects a CLDR cardinal form, honoring an explicit zero form when present.
func TranslatePlural(lang, key string, count int) string {
	return translatePlural(lang, key, count, fmt.Sprint(count))
}

// TranslatePluralNumber formats a selected plural form with a locale-formatted number.
func TranslatePluralNumber(lang, key string, count int, display string) string {
	return translatePlural(lang, key, count, display)
}

func translatePlural(lang, key string, count int, display string) string {
	key = strings.TrimPrefix(key, "plurals.")
	lang = normalize(lang)
	texts, ok := pluralMessages[lang][key]
	if !ok {
		texts = pluralMessages["en"][key]
	}
	if len(texts) == 0 {
		return key
	}
	if count == 0 {
		if text, exists := texts["zero"]; exists {
			return strings.ReplaceAll(text, "{count}", display)
		}
	}
	code := lang
	if !IsSupported(code) {
		code = "en"
	}
	tag := language.MustParse(code)
	form := plural.Cardinal.MatchPlural(tag, count, 0, 0, 0, 0)
	text, exists := texts[pluralKeys[form]]
	if !exists {
		text = texts["other"]
	}
	return strings.ReplaceAll(text, "{count}", display)
}

// TranslatePluralOther formats a non-integer quantity using the required other form.
func TranslatePluralOther(lang, key, value string) string {
	key = strings.TrimPrefix(key, "plurals.")
	lang = normalize(lang)
	text, ok := pluralMessages[lang][key]["other"]
	if !ok {
		text = pluralMessages["en"][key]["other"]
	}
	if text == "" {
		return key
	}
	return strings.ReplaceAll(text, "{count}", value)
}

func LanguageFromRequest(r *http.Request) string {
	return LanguageFromRequestWithDefault(r, requestDefaultLanguage(r))
}

// LanguageFromRequestWithDefault applies request preferences before a supported configured default.
func LanguageFromRequestWithDefault(r *http.Request, defaultLanguage string) string {
	defaultLanguage = supportedDefault(defaultLanguage)
	if value := r.URL.Query().Get("lang"); value != "" {
		if IsSupported(value) {
			return normalize(value)
		}
	}
	if cookie, err := r.Cookie("lang"); err == nil {
		if IsSupported(cookie.Value) {
			return normalize(cookie.Value)
		}
	}
	return AcceptLanguageWithDefault(r.Header.Get("Accept-Language"), defaultLanguage)
}

func AcceptLanguage(header string) string {
	return AcceptLanguageWithDefault(header, "en")
}

// AcceptLanguageWithDefault selects the best supported header value or the supplied default.
func AcceptLanguageWithDefault(header, defaultLanguage string) string {
	defaultLanguage = supportedDefault(defaultLanguage)
	type candidate struct {
		code string
		q    float64
		ord  int
	}
	var candidates []candidate
	for index, part := range strings.Split(header, ",") {
		pieces := strings.Split(strings.TrimSpace(part), ";")
		code := normalize(pieces[0])
		if !IsSupported(code) {
			continue
		}
		quality := 1.0
		for _, option := range pieces[1:] {
			option = strings.TrimSpace(option)
			if strings.HasPrefix(option, "q=") {
				var parsed float64
				if _, err := fmt.Sscanf(strings.TrimPrefix(option, "q="), "%f", &parsed); err != nil || parsed <= 0 || parsed > 1 {
					quality = 0
					break
				}
				quality = parsed
			}
		}
		if quality > 0 {
			candidates = append(candidates, candidate{code: code, q: quality, ord: index})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].q > candidates[j].q })
	if len(candidates) > 0 {
		return candidates[0].code
	}
	return defaultLanguage
}

type defaultLanguageContextKey struct{}

// WithDefaultLanguage records the active server language fallback for a request.
func WithDefaultLanguage(ctx context.Context, language string) context.Context {
	return context.WithValue(ctx, defaultLanguageContextKey{}, supportedDefault(language))
}

func requestDefaultLanguage(request *http.Request) string {
	if request != nil {
		if language, ok := request.Context().Value(defaultLanguageContextKey{}).(string); ok {
			return supportedDefault(language)
		}
	}
	return "en"
}

func supportedDefault(language string) string {
	language = normalize(language)
	if IsSupported(language) {
		return language
	}
	return "en"
}

func LocaleJSON(lang string) ([]byte, bool) {
	if !IsSupported(lang) {
		return nil, false
	}
	data, err := localeFiles.ReadFile("locales/" + normalize(lang) + ".json")
	return data, err == nil
}
