package app

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/update"
)

func startUpdateReadinessWatchdog(attempt string) (mark func(*http.Server, string) error, stop func()) {
	if attempt == "" {
		return func(*http.Server, string) error { return nil }, func() {}
	}
	done := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(done) }) }
	go func() {
		timer := time.NewTimer(60 * time.Second)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			log.Printf("ERROR: staged update %s did not reach readiness within 60 seconds", attempt)
			os.Exit(1)
		}
	}()
	mark = func(server *http.Server, dataDir string) error {
		if server == nil || server.Handler == nil {
			return errors.New("server readiness handler is unavailable")
		}
		request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, request)
		if response.Code < http.StatusOK || response.Code >= http.StatusMultipleChoices {
			return fmt.Errorf("local readiness returned HTTP %d", response.Code)
		}
		if err := update.MarkReady(dataDir, attempt); err != nil {
			return err
		}
		finish()
		return nil
	}
	return mark, finish
}
