package swagger

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/apimgr/wordList/src/common/i18n"
)

//go:embed openapi.json
var openAPIDocument []byte

// OpenAPIDocument returns the checked-in OpenAPI document localized for the requested language.
func OpenAPIDocument(languages ...string) []byte {
	document := append([]byte(nil), openAPIDocument...)
	if len(languages) == 0 || languages[0] == "" || i18n.ResolveLanguage(languages[0], "") == "en" {
		return document
	}
	var value interface{}
	if err := json.Unmarshal(document, &value); err != nil {
		return document
	}
	if err := translateOpenAPIValue(value, i18n.ResolveLanguage(languages[0], "")); err != nil {
		return document
	}
	localized, err := json.Marshal(value)
	if err != nil {
		return document
	}
	return localized
}

// TranslateOpenAPIText translates a generated or runtime OpenAPI description.
// English text is returned unchanged; text without a matching locale key falls
// back to its source text so a missing key never appears in an API response.
func TranslateOpenAPIText(language, source string) string {
	resolved := i18n.ResolveLanguage(language, "")
	if resolved == "en" {
		return source
	}
	key := openAPITranslationKey(source)
	translated := i18n.Translate(resolved, key)
	if translated == key {
		return source
	}
	return translated
}

func translateOpenAPIValue(value interface{}, language string) error {
	switch object := value.(type) {
	case map[string]interface{}:
		for key, item := range object {
			if key == "description" || key == "summary" || key == "x-description" {
				if source, ok := item.(string); ok {
					object[key] = TranslateOpenAPIText(language, source)
					continue
				}
			}
			if err := translateOpenAPIValue(item, language); err != nil {
				return err
			}
		}
	case []interface{}:
		for _, item := range object {
			if err := translateOpenAPIValue(item, language); err != nil {
				return err
			}
		}
	}
	return nil
}

func openAPITranslationKey(source string) string {
	digest := sha256.Sum256([]byte(source))
	return fmt.Sprintf("swagger.descriptions.text_%s", hex.EncodeToString(digest[:8]))
}
