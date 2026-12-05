package pgp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testPublicKey = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: test\n\nYWJjZGVmZ2hpamtsbW5vcA==\n-----END PGP PUBLIC KEY BLOCK-----\n"

func TestKeyserverStateRetryPersistence(t *testing.T) {
	configDir := t.TempDir()
	state, err := OpenKeyserverState(configDir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	const fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567"
	record, err := state.RecordFailure("keys.example.org", fingerprint, now, true, "temporary outage")
	if err != nil {
		t.Fatal(err)
	}
	if record.Attempts != 1 || !record.NextAttempt.Equal(now.Add(time.Minute)) {
		t.Fatalf("unexpected first retry record: %+v", record)
	}
	reopened, err := OpenKeyserverState(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.Due(now)) != 0 || len(reopened.Due(now.Add(time.Minute))) != 1 {
		t.Fatal("persisted retry was not due at the expected time")
	}
	if err := reopened.RecordPublished("keys.example.org", fingerprint, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !reopened.AlreadyPublished("keys.example.org", fingerprint) {
		t.Fatal("published host/fingerprint pair was not recorded")
	}
}

func TestPublishRejectsMismatchedVKSFingerprint(t *testing.T) {
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := `{"key_fpr":"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF","status":"uploaded"}`
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: ioNopCloser(strings.NewReader(body)), Request: request}, nil
	})
	client := &http.Client{Transport: transport}
	const fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567"
	if retryable, err := Publish(client, "keys.openpgp.org", fingerprint, []byte(testPublicKey)); err == nil || retryable {
		t.Fatalf("Publish() = retryable %v, err %v; want permanent fingerprint mismatch", retryable, err)
	}
}

func TestPublishVKSAcceptsMatchingFingerprint(t *testing.T) {
	const fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/vks/v1/upload" {
			t.Errorf("unexpected VKS request: %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"key_fpr":"` + fingerprint + `","status":"uploaded"}`))
	}))
	defer server.Close()
	client := server.Client()
	client.Transport = rewriteHostTransport{base: client.Transport, host: server.URL}
	if retryable, err := Publish(client, "keys.openpgp.org", fingerprint, []byte(testPublicKey)); err != nil || retryable {
		t.Fatalf("Publish() = retryable %v, err %v", retryable, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (roundTrip roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

type rewriteHostTransport struct {
	base http.RoundTripper
	host string
}

func (transport rewriteHostTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	serverURL, err := url.Parse(transport.host)
	if err != nil {
		return nil, err
	}
	clone.URL.Scheme = serverURL.Scheme
	clone.URL.Host = serverURL.Host
	return transport.base.RoundTrip(clone)
}

type nopReadCloser struct{ *strings.Reader }

func (reader nopReadCloser) Close() error { return nil }

func ioNopCloser(reader *strings.Reader) nopReadCloser { return nopReadCloser{Reader: reader} }
