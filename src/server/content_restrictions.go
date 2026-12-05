package server

import (
	"context"
	"net/http"

	"github.com/apimgr/wordList/src/words"
)

type contentRestrictionContextKey struct{}

func deniedContentIDs(restrictions map[string][]string, selectors ...string) map[string]struct{} {
	denied := make(map[string]struct{})
	for _, selector := range selectors {
		for _, contentID := range restrictions[selector] {
			denied[contentID] = struct{}{}
		}
	}
	if len(denied) == 0 {
		return nil
	}
	return denied
}

func restrictedContentIDs(ctx context.Context) map[string]struct{} {
	denied, _ := ctx.Value(contentRestrictionContextKey{}).(map[string]struct{})
	return denied
}

func filterRestrictedWords(request *http.Request, values []string) []string {
	denied := restrictedContentIDs(request.Context())
	if len(denied) == 0 || len(values) == 0 {
		return values
	}
	filtered := make([]string, 0, len(values))
	for _, word := range values {
		code, ok := words.DiceCodeByWord(word)
		if !ok {
			continue
		}
		if _, restricted := denied["word:"+code]; !restricted {
			filtered = append(filtered, word)
		}
	}
	return filtered
}

func requestWordPool(request *http.Request) []string {
	return filterRestrictedWords(request, words.All())
}

func contentWordRestricted(request *http.Request, code string) bool {
	_, restricted := restrictedContentIDs(request.Context())["word:"+code]
	return restricted
}
