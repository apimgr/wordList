package main

import "testing"

func TestClientResponseCacheKeyVariesByLanguage(t *testing.T) {
	english := clientResponseCacheKey("https://api.example.test/", "/api/v1/words", "en")
	french := clientResponseCacheKey("https://api.example.test", "/api/v1/words", "fr")
	if english == french {
		t.Fatal("cache key reused a localized response across languages")
	}
	if english != clientResponseCacheKey("https://api.example.test", "/api/v1/words", "EN") {
		t.Fatal("cache key changed for equivalent normalized language codes")
	}
}
