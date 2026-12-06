package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/config"
)

const submissionGuardWindow = 5 * time.Second
const submissionGuardMaxBody = 1 << 20

type submissionGuardRouter struct {
	routes interface {
		Get(string, http.HandlerFunc)
		Post(string, http.HandlerFunc)
	}
}

func (router submissionGuardRouter) Get(path string, handler http.HandlerFunc) {
	router.routes.Get(path, handler)
}

func (router submissionGuardRouter) Post(path string, handler http.HandlerFunc) {
	router.routes.Post(path, globalSubmissionGuard.wrap(handler))
}

type submissionResponse struct {
	header http.Header
	status int
	body   []byte
}

type submissionEntry struct {
	done     chan struct{}
	response submissionResponse
}

type submissionGuard struct {
	mu      sync.Mutex
	entries map[string]*submissionEntry
	window  time.Duration
}

var globalSubmissionGuard = newSubmissionGuard(submissionGuardWindow)

func newSubmissionGuard(window time.Duration) *submissionGuard {
	return &submissionGuard{entries: make(map[string]*submissionEntry), window: window}
}

func (guard *submissionGuard) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path == "/" || request.URL.Path == "/generate" {
			next(w, request)
			return
		}
		maxBody := int64(submissionGuardMaxBody)
		if request.URL.Path == "/server/contact" {
			maxBody = 256 << 10
		}
		request.Body = http.MaxBytesReader(w, request.Body, maxBody)
		body, err := io.ReadAll(request.Body)
		if err != nil {
			status := http.StatusBadRequest
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			http.Error(w, "The form could not be processed.", status)
			return
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		key := submissionKey(request, body)
		if response, duplicate := guard.begin(key); duplicate {
			writeSubmissionResponse(w, response)
			return
		}

		capture := &submissionCapture{header: make(http.Header)}
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					failure := &submissionCapture{header: make(http.Header)}
					renderFallbackError(failure, request.Header.Get("Accept"), http.StatusInternalServerError)
					guard.finish(key, failure.result())
					panic(recovered)
				}
			}()
			next(capture, request)
		}()
		response := capture.result()
		guard.finish(key, response)
		writeSubmissionResponse(w, response)
	}
}

func (guard *submissionGuard) begin(key string) (submissionResponse, bool) {
	guard.mu.Lock()
	if entry, ok := guard.entries[key]; ok {
		done := entry.done
		guard.mu.Unlock()
		<-done
		return cloneSubmissionResponse(entry.response), true
	}
	guard.entries[key] = &submissionEntry{done: make(chan struct{})}
	guard.mu.Unlock()
	return submissionResponse{}, false
}

func (guard *submissionGuard) finish(key string, response submissionResponse) {
	guard.mu.Lock()
	entry := guard.entries[key]
	if entry == nil {
		guard.mu.Unlock()
		return
	}
	entry.response = cloneSubmissionResponse(response)
	close(entry.done)
	guard.mu.Unlock()

	time.AfterFunc(guard.window, func() {
		guard.mu.Lock()
		if guard.entries[key] == entry {
			delete(guard.entries, key)
		}
		guard.mu.Unlock()
	})
}

func submissionKey(request *http.Request, body []byte) string {
	identity := ""
	for _, cookieName := range []string{ownerTokenCookieName, "csrf_token", ownerTokenViewCookieName} {
		if cookie, err := request.Cookie(cookieName); err == nil && cookie.Value != "" {
			identity = cookieName + "\x00" + cookie.Value
			break
		}
	}
	if identity == "" {
		identity = submissionClientAddress(request.RemoteAddr)
		if cfg, ok := request.Context().Value(csrfConfigContextKey{}).(*config.ServerConfig); ok {
			if address, valid := resolveClientIP(cfg, request); valid {
				identity = address.String()
			}
		}
	}
	bodyHash := sha256.Sum256(body)
	material := strings.Join([]string{identity, request.Method, request.URL.Path, hex.EncodeToString(bodyHash[:])}, "\x00")
	key := sha256.Sum256([]byte(material))
	return hex.EncodeToString(key[:])
}

func submissionClientAddress(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

func (capture *submissionCapture) Header() http.Header { return capture.header }

func (capture *submissionCapture) WriteHeader(status int) {
	if capture.status == 0 {
		capture.status = status
	}
}

func (capture *submissionCapture) Write(body []byte) (int, error) {
	if capture.status == 0 {
		capture.status = http.StatusOK
	}
	return capture.body.Write(body)
}

type submissionCapture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (capture *submissionCapture) result() submissionResponse {
	status := capture.status
	if status == 0 {
		status = http.StatusOK
	}
	return submissionResponse{header: capture.header.Clone(), status: status, body: append([]byte(nil), capture.body.Bytes()...)}
}

func cloneSubmissionResponse(response submissionResponse) submissionResponse {
	return submissionResponse{header: response.header.Clone(), status: response.status, body: append([]byte(nil), response.body...)}
}

func writeSubmissionResponse(w http.ResponseWriter, response submissionResponse) {
	for key, values := range response.header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}
