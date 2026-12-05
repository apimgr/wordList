package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestSEORequestSkipsNestedReadLockWhenReloadWriterIsQueued(t *testing.T) {
	cfg := &config.ServerConfig{}
	cfg.ApplyReload(&config.ServerConfig{})
	cfg.ReadLock()

	writerDone := make(chan struct{})
	go func() {
		cfg.ApplyReload(&config.ServerConfig{})
		close(writerDone)
	}()
	time.Sleep(25 * time.Millisecond)

	request := httptest.NewRequest(http.MethodGet, "/server/terms", nil)
	request = request.WithContext(context.WithValue(request.Context(), configReadLockContextKey{}, true))
	requestDone := make(chan struct{})
	go func() {
		seoRobotsMiddleware(cfg)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), request)
		close(requestDone)
	}()

	select {
	case <-requestDone:
		cfg.ReadUnlock()
	case <-time.After(time.Second):
		cfg.ReadUnlock()
		<-requestDone
		<-writerDone
		t.Fatal("SEO middleware deadlocked on a nested read lock")
	}
	select {
	case <-writerDone:
	case <-time.After(time.Second):
		t.Fatal("configuration reload did not finish after request released its lock")
	}
}
