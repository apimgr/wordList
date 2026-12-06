package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubmissionGuardSharesConcurrentAndRecentResponses(t *testing.T) {
	guard := newSubmissionGuard(time.Second)
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	handler := guard.wrap(func(w http.ResponseWriter, _ *http.Request) {
		call := calls.Add(1)
		if call == 1 {
			close(started)
			<-release
		}
		w.Header().Set("X-Action", fmt.Sprint(call))
		http.Redirect(w, httptest.NewRequest(http.MethodGet, "/done", nil), "/done", http.StatusSeeOther)
	})
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=dark"))
		r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "session-a"})
		return r
	}
	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, request())
		close(firstDone)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first submission did not start")
	}
	duplicate := httptest.NewRecorder()
	duplicateDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(duplicate, request())
		close(duplicateDone)
	}()
	close(release)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first submission did not finish")
	}
	select {
	case <-duplicateDone:
	case <-time.After(time.Second):
		t.Fatal("duplicate did not receive the first response")
	}
	if first.Code != http.StatusSeeOther || duplicate.Code != first.Code || duplicate.Header().Get("Location") != first.Header().Get("Location") || duplicate.Header().Get("X-Action") != "1" || duplicate.Body.String() != first.Body.String() {
		t.Fatalf("responses differ: first=%d %v %q, duplicate=%d %v %q", first.Code, first.Header(), first.Body.String(), duplicate.Code, duplicate.Header(), duplicate.Body.String())
	}
	if calls.Load() != 1 {
		t.Fatalf("same submission ran %d actions, want one", calls.Load())
	}
	recent := httptest.NewRecorder()
	handler.ServeHTTP(recent, request())
	if recent.Code != first.Code || recent.Header().Get("Location") != first.Header().Get("Location") || calls.Load() != 1 {
		t.Fatal("recent duplicate did not replay the first response")
	}
}

func TestSubmissionGuardReleasesDuplicatesWhenHandlerPanics(t *testing.T) {
	guard := newSubmissionGuard(time.Second)
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	handler := recoverMiddleware(guard.wrap(func(http.ResponseWriter, *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		panic("handler failure")
	}))
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=dark"))
		r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "session-a"})
		return r
	}
	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, request())
		close(firstDone)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first submission did not start")
	}
	duplicate := httptest.NewRecorder()
	duplicateDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(duplicate, request())
		close(duplicateDone)
	}()
	close(release)
	for name, done := range map[string]<-chan struct{}{"first": firstDone, "duplicate": duplicateDone} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("%s submission did not receive a response after the handler panic", name)
		}
	}
	if first.Code != http.StatusInternalServerError || duplicate.Code != first.Code || duplicate.Header().Get("Content-Type") != first.Header().Get("Content-Type") || duplicate.Body.String() != first.Body.String() {
		t.Fatalf("panic responses differ: first=%d %v %q, duplicate=%d %v %q", first.Code, first.Header(), first.Body.String(), duplicate.Code, duplicate.Header(), duplicate.Body.String())
	}
	if calls.Load() != 1 {
		t.Fatalf("panicking submission ran %d actions, want one", calls.Load())
	}
}

func TestSubmissionGuardExpiresKeysAfterConfiguredWindow(t *testing.T) {
	guard := newSubmissionGuard(20 * time.Millisecond)
	var calls atomic.Int32
	handler := guard.wrap(func(w http.ResponseWriter, _ *http.Request) {
		writeSubmissionTestCount(t, w, calls.Add(1))
	})
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=dark"))
		r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "session-a"})
		return r
	}
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, request())
	time.Sleep(40 * time.Millisecond)
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, request())
	if first.Body.String() != "1" || second.Body.String() != "2" || calls.Load() != 2 {
		t.Fatalf("expired guard result = %q then %q, calls=%d", first.Body.String(), second.Body.String(), calls.Load())
	}
}

func TestSubmissionGuardUsesSessionMethodPathAndBody(t *testing.T) {
	guard := newSubmissionGuard(time.Second)
	var calls atomic.Int32
	handler := guard.wrap(func(w http.ResponseWriter, _ *http.Request) { writeSubmissionTestCount(t, w, calls.Add(1)) })
	request := func(method, path, body, session string) *http.Request {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: "csrf_token", Value: session})
		return r
	}
	for _, r := range []*http.Request{
		request(http.MethodPost, "/one", "x=1", "session-a"),
		request(http.MethodPost, "/one", "x=1", "session-a"),
		request(http.MethodPost, "/one", "x=2", "session-a"),
		request(http.MethodPost, "/two", "x=1", "session-a"),
		request(http.MethodPost, "/one", "x=1", "session-b"),
		request(http.MethodPut, "/one", "x=1", "session-a"),
	} {
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}
	if calls.Load() != 5 {
		t.Fatalf("guard ran %d actions, want five unique requests", calls.Load())
	}
	anonymousRequest := func(remoteAddr string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/anonymous", strings.NewReader("x=1"))
		r.RemoteAddr = remoteAddr
		return r
	}
	firstAnonymous := httptest.NewRecorder()
	handler.ServeHTTP(firstAnonymous, anonymousRequest("192.0.2.1:1234"))
	sameAnonymous := httptest.NewRecorder()
	handler.ServeHTTP(sameAnonymous, anonymousRequest("192.0.2.1:4321"))
	differentAnonymous := httptest.NewRecorder()
	handler.ServeHTTP(differentAnonymous, anonymousRequest("192.0.2.2:1234"))
	if firstAnonymous.Body.String() != sameAnonymous.Body.String() || differentAnonymous.Body.String() == sameAnonymous.Body.String() || calls.Load() != 7 {
		t.Fatalf("anonymous address scoping = %q, %q, %q; calls=%d", firstAnonymous.Body.String(), sameAnonymous.Body.String(), differentAnonymous.Body.String(), calls.Load())
	}
}

func TestSubmissionGuardPrefersOwnerCookieOverCSRFSession(t *testing.T) {
	guard := newSubmissionGuard(time.Second)
	var calls atomic.Int32
	handler := guard.wrap(func(w http.ResponseWriter, _ *http.Request) { writeSubmissionTestCount(t, w, calls.Add(1)) })
	request := func(session, owner string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/server/preferences/token/rotate", strings.NewReader("rotate=true"))
		r.AddCookie(&http.Cookie{Name: "csrf_token", Value: session})
		r.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: owner})
		return r
	}
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, request("csrf-one", "owner-one"))
	sameOwner := httptest.NewRecorder()
	handler.ServeHTTP(sameOwner, request("csrf-two", "owner-one"))
	differentOwner := httptest.NewRecorder()
	handler.ServeHTTP(differentOwner, request("csrf-one", "owner-two"))
	if first.Body.String() != sameOwner.Body.String() || differentOwner.Body.String() == first.Body.String() || calls.Load() != 2 {
		t.Fatalf("owner cookie scoping = %q, %q, %q; calls=%d", first.Body.String(), sameOwner.Body.String(), differentOwner.Body.String(), calls.Load())
	}
}

func TestSubmissionGuardExemptsPassphraseGeneration(t *testing.T) {
	guard := newSubmissionGuard(time.Second)
	var calls atomic.Int32
	handler := guard.wrap(func(w http.ResponseWriter, _ *http.Request) { writeSubmissionTestCount(t, w, calls.Add(1)) })
	for _, path := range []string{"/", "/generate"} {
		for range 2 {
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, strings.NewReader("count=3")))
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("generation requests ran %d actions, want four", calls.Load())
	}
}

func TestSubmissionGuardKeepsContactBodyLimit(t *testing.T) {
	calls := 0
	handler := newSubmissionGuard(time.Second).wrap(func(http.ResponseWriter, *http.Request) { calls++ })
	request := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(strings.Repeat("x", (256<<10)+1)))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge || calls != 0 {
		t.Fatalf("oversized contact request status/actions = %d/%d, want 413/0", response.Code, calls)
	}
}

func writeSubmissionTestCount(t *testing.T, w http.ResponseWriter, count int32) {
	t.Helper()
	if _, err := fmt.Fprint(w, count); err != nil {
		t.Errorf("write response count: %v", err)
	}
}
