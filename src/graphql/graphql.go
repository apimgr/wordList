package graphql

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/apimgr/wordList/src/common/i18n"
	gql "github.com/graphql-go/graphql"
	"github.com/graphql-go/graphql/gqlerrors"
	"github.com/graphql-go/graphql/language/ast"
	"github.com/graphql-go/graphql/language/parser"
	"github.com/graphql-go/graphql/language/visitor"
)

const (
	maxQueryFields = 250
	maxQueryDepth  = 12
)

var (
	schemaMu    sync.Mutex
	schemaCache = make(map[string]schemaResult)
)

type schemaResult struct {
	schema gql.Schema
	err    error
}

func Schema(languages ...string) (gql.Schema, error) {
	language := "en"
	if len(languages) > 0 && strings.TrimSpace(languages[0]) != "" {
		language = i18n.ResolveLanguage(languages[0], "")
	}
	schemaMu.Lock()
	defer schemaMu.Unlock()
	if cached, ok := schemaCache[language]; ok {
		return cached.schema, cached.err
	}
	schema, err := buildSchema(language)
	schemaCache[language] = schemaResult{schema: schema, err: err}
	return schema, err
}

func Execute(ctx context.Context, query, operationName string, variables map[string]interface{}, languages ...string) (*gql.Result, error) {
	if err := checkComplexity(query); err != nil {
		return &gql.Result{Data: nil, Errors: []gqlerrors.FormattedError{gqlerrors.NewFormattedError(err.Error())}}, nil
	}
	schema, err := Schema(languages...)
	if err != nil {
		return nil, err
	}
	return gql.Do(gql.Params{
		Schema: schema, RequestString: query, OperationName: operationName,
		VariableValues: variables, Context: ctx,
	}), nil
}

func checkComplexity(query string) error {
	document, err := parser.Parse(parser.ParseParams{Source: query})
	if err != nil {
		return nil
	}
	fieldCount, maxDepth := 0, 0
	visitor.Visit(document, &visitor.VisitorOptions{
		EnterKindMap: map[string]visitor.VisitFunc{
			"Field": func(params visitor.VisitFuncParams) (string, interface{}) {
				fieldCount++
				depth := 1
				for _, ancestor := range params.Ancestors {
					if _, ok := ancestor.(*ast.Field); ok {
						depth++
					}
				}
				if depth > maxDepth {
					maxDepth = depth
				}
				return visitor.ActionNoChange, nil
			},
		},
	}, nil)
	if fieldCount > maxQueryFields {
		return fmt.Errorf("query complexity exceeds the maximum of %d fields", maxQueryFields)
	}
	if maxDepth > maxQueryDepth {
		return fmt.Errorf("query depth exceeds the maximum of %d", maxQueryDepth)
	}
	return nil
}
