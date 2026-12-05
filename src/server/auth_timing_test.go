package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFailedAuthenticationResponseHasMinimumTiming(t *testing.T) {
	response := httptest.NewRecorder()
	started := time.Now()
	handler := failedAuthenticationTimingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if elapsed := time.Since(started); elapsed < failedAuthenticationResponseFloor {
		t.Fatalf("unauthorized response elapsed %s, want at least %s", elapsed, failedAuthenticationResponseFloor)
	}
}

func TestSuccessfulResponseIsNotPadded(t *testing.T) {
	response := httptest.NewRecorder()
	started := time.Now()
	handler := failedAuthenticationTimingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if elapsed := time.Since(started); elapsed >= failedAuthenticationResponseFloor {
		t.Fatalf("successful response was padded for %s", elapsed)
	}
}
