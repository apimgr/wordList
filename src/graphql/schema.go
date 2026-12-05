package graphql

import (
	_ "embed"

	"github.com/apimgr/wordList/src/swagger"
	gql "github.com/graphql-go/graphql"
)

//go:embed schema.graphql
var EmbeddedSchemaSDL string

func buildSchema(language string) (gql.Schema, error) {
	return BuildSchemaFromOpenAPI(swagger.OpenAPIDocument(), language)
}
