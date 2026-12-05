package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/apimgr/wordList/src/swagger"
)

func main() {
	outputPath := flag.String("output", "src/swagger/openapi.json", "generated OpenAPI JSON output")
	flag.Parse()

	source, err := swagger.OpenAPISource()
	if err != nil {
		fatal(err)
	}
	generated, err := swagger.GenerateOpenAPIDocument(source)
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*outputPath), 0o755); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*outputPath, generated, 0o644); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
