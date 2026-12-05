package graphql

import (
	"context"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/common/theme"
)

func TestExecuteWordListQueries(t *testing.T) {
	ctx := WithOperationResolver(context.Background(), func(_ context.Context, operation OperationResolverRequest) (interface{}, error) {
		if operation.OperationID != "getCount" || operation.Path != "/count" {
			t.Fatalf("unexpected operation: %#v", operation)
		}
		return map[string]interface{}{"count": 7776}, nil
	})
	result, err := Execute(ctx, `{ count { count } }`, "", nil)
	if err != nil || len(result.Errors) != 0 {
		t.Fatalf("Execute() error=%v result=%#v", err, result)
	}
	data, ok := result.Data.(map[string]interface{})
	if !ok || data["count"].(map[string]interface{})["count"] != 7776 {
		t.Fatalf("GraphQL data = %#v", result.Data)
	}
}

func TestRESTErrorUsesRESTCodeAndStatusExtensions(t *testing.T) {
	ctx := WithOperationResolver(context.Background(), func(_ context.Context, _ OperationResolverRequest) (interface{}, error) {
		return nil, RESTError{Code: "NOT_FOUND", Status: 404, Message: "word not found"}
	})
	result, err := Execute(ctx, `{ count { count } }`, "", nil)
	if err != nil || len(result.Errors) != 1 {
		t.Fatalf("GraphQL REST error = err %v, result %#v", err, result)
	}
	if result.Errors[0].Extensions["code"] != "NOT_FOUND" || result.Errors[0].Extensions["status"] != 404 {
		t.Fatalf("GraphQL REST error extensions = %#v", result.Errors[0].Extensions)
	}
}

func TestOpenAPIDerivedSchemaIncludesPublicWordOperations(t *testing.T) {
	schema, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"count", "stats", "words", "diceByCode", "searchByQuery"} {
		if _, ok := schema.QueryType().Fields()[field]; !ok {
			t.Errorf("OpenAPI-derived Query has no %q field", field)
		}
	}
}

func TestGeneratedSchemaSnapshotAndMapEntryShape(t *testing.T) {
	generated, err := SchemaSDL()
	if err != nil {
		t.Fatal(err)
	}
	if generated != EmbeddedSchemaSDL {
		t.Fatal("embedded GraphQL schema snapshot differs from the OpenAPI-derived schema")
	}
	repeated, err := SchemaSDL()
	if err != nil {
		t.Fatal(err)
	}
	if generated != repeated {
		t.Fatal("OpenAPI-derived GraphQL schema generation is not deterministic")
	}
	if strings.Contains(generated, "scalar JSON") {
		t.Fatal("generated GraphQL schema uses an untyped JSON scalar for a map")
	}
	entries := mapEntries(map[string]int{"z": 2, "a": 1})
	if len(entries) != 2 || entries[0].(map[string]interface{})["key"] != "a" || entries[0].(map[string]interface{})["value"] != 1 {
		t.Fatalf("map entries are not key ordered: %#v", entries)
	}
}

func TestSchemaDescriptionsUseRequestedLanguage(t *testing.T) {
	spanish, err := Schema("es")
	if err != nil {
		t.Fatal(err)
	}
	query := spanish.QueryType()
	if got, want := query.Description(), i18n.Translate("es", "graphql.type_descriptions.query"); got != want {
		t.Fatalf("Spanish Query description = %q, want %q", got, want)
	}
	if got := query.Fields()["count"].Description; got == "" {
		t.Fatal("OpenAPI-derived count description is empty")
	}
	english, err := Schema("en")
	if err != nil {
		t.Fatal(err)
	}
	if english.QueryType().Description() == query.Description() {
		t.Fatal("English and Spanish schemas share the same translated description")
	}
}

func TestExecuteSearchAndValidation(t *testing.T) {
	result, err := Execute(context.Background(), `{ missingField }`, "", nil)
	if err != nil || len(result.Errors) == 0 {
		t.Fatalf("invalid selection should fail schema validation: err=%v result=%#v", err, result)
	}
	ctx := WithOperationResolver(context.Background(), func(context.Context, OperationResolverRequest) (interface{}, error) {
		return map[string]interface{}{"count": 1}, nil
	})
	result, err = Execute(ctx, `{ count { count } }`, "", nil)
	if err != nil || len(result.Errors) != 0 {
		t.Fatalf("schema execution error = %v", err)
	}
}

func TestQueryComplexityLimits(t *testing.T) {
	fields := make([]string, maxQueryFields+1)
	for index := range fields {
		fields[index] = "count { count }"
	}
	query := "{ " + strings.Join(fields, " ") + " }"
	result, err := Execute(context.Background(), query, "", nil)
	if err != nil || len(result.Errors) != 1 || !strings.Contains(result.Errors[0].Message, "query complexity exceeds") {
		t.Fatalf("field limit result = err %v, result %#v", err, result)
	}
	query = "{ count { count " + strings.Repeat("a { ", maxQueryDepth) + "count" + strings.Repeat(" }", maxQueryDepth) + " } }"
	result, err = Execute(context.Background(), query, "", nil)
	if err != nil || len(result.Errors) != 1 || !strings.Contains(result.Errors[0].Message, "query depth exceeds") {
		t.Fatalf("depth limit result = err %v, result %#v", err, result)
	}
}

func TestThemeCSSUsesSharedPalette(t *testing.T) {
	css := CSS()
	if !strings.Contains(css, "#282a36") || !strings.Contains(css, "#ffffff") || !strings.Contains(css, "color-base: 231, 15%, 18%") || !strings.Contains(css, ".graphiql-session-header") {
		t.Fatalf("theme CSS does not include shared dark and light palettes: %s", css)
	}
	if !strings.Contains(css, "flex-direction: column") || !strings.Contains(css, "@media (min-width: 768px)") || strings.Contains(css, "max-width:") || !strings.Contains(css, "min-block-size: var(--tap-target)") || !strings.Contains(css, "overflow: hidden") || !strings.Contains(css, ".graphiql-response-header { height: auto") || !strings.Contains(css, ".graphiql-transport-upgrade-banner { min-inline-size: 0") {
		t.Fatalf("theme CSS does not include responsive and touch-target rules: %s", css)
	}
	if got := hsl("invalid"); got != "0, 0%, 50%" {
		t.Fatalf("invalid color conversion = %q", got)
	}
}

func TestMonacoThemeColorsUseSharedPalette(t *testing.T) {
	themes := MonacoThemes()
	dark := themes["dark"]
	light := themes["light"]
	if dark["base"] != "vs-dark" || light["base"] != "vs" {
		t.Fatalf("Monaco theme bases = dark %v, light %v", dark["base"], light["base"])
	}
	darkColors, ok := dark["colors"].(map[string]string)
	if !ok || darkColors["editor.background"] != theme.ThemePaletteDark.Background || darkColors["editor.foreground"] != theme.ThemePaletteDark.Foreground {
		t.Fatalf("dark Monaco colors = %#v", dark["colors"])
	}
	lightColors, ok := light["colors"].(map[string]string)
	if !ok || lightColors["editor.background"] != theme.ThemePaletteLight.Background || lightColors["editor.foreground"] != theme.ThemePaletteLight.Foreground {
		t.Fatalf("light Monaco colors = %#v", light["colors"])
	}
}
