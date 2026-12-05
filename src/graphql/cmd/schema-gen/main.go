package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	graphqlapi "github.com/apimgr/wordList/src/graphql"
)

func main() {
	inputPath := flag.String("input", "src/swagger/openapi.json", "OpenAPI JSON input")
	outputPath := flag.String("output", "src/graphql/schema.graphql", "generated GraphQL SDL output")
	flag.Parse()

	document, err := os.ReadFile(*inputPath)
	if err != nil {
		fatal(err)
	}
	schema, err := graphqlapi.SchemaSDLFromOpenAPI(document)
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*outputPath), 0o755); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*outputPath, []byte(schema), 0o644); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
