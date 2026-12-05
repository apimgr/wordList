package pgp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type keyserverRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip keyserverRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func TestKeyserverPublisherRecordsAndRetries(t *testing.T) {
	pair := newTestKeyPair(t, "publisher@example.test")
	state, err := OpenKeyserverState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	var requests int
	var messages []string
	client := &http.Client{Transport: keyserverRoundTripper(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Method != http.MethodPost || request.URL.Scheme != "https" || request.URL.Host != "keyserver.ubuntu.com" || request.URL.Path != "/pks/add" {
			t.Errorf("keyserver request = %s %s", request.Method, request.URL)
		}
		if request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("keyserver content type = %q", request.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(request.Body)
		if err != nil || !strings.Contains(string(body), "BEGIN+PGP+PUBLIC+KEY+BLOCK") {
			t.Errorf("keyserver form body = %q, %v", body, err)
		}
		status := http.StatusOK
		if requests == 1 {
			status = http.StatusServiceUnavailable
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header), Request: request}, nil
	})}
	publisher := &KeyserverPublisher{
		State: state, Client: client, Now: func() time.Time { return now },
		LoadPublicKey: func(fingerprint string) ([]byte, error) {
			if fingerprint != pair.Fingerprint {
				return nil, errors.New("unexpected fingerprint")
			}
			return pair.Public, nil
		},
		Log: func(host, fingerprint, message string) { messages = append(messages, host+" "+fingerprint+" "+message) },
	}
	if err := publisher.Publish(pair.Fingerprint, pair.Public, []string{"KEYSERVER.UBUNTU.COM", "keyserver.ubuntu.com"}); err == nil {
		t.Fatal("HTTP 503 did not report a publish failure")
	}
	if requests != 1 || len(messages) != 1 {
		t.Fatalf("initial requests/logs = %d/%d", requests, len(messages))
	}
	if records := state.Records(); len(records) != 1 || records[0].Attempts != 1 || !records[0].NextAttempt.Equal(now.Add(time.Minute)) {
		t.Fatalf("first retry record = %+v", records)
	}
	if len(state.Due(now)) != 0 {
		t.Fatal("publication was due before next_attempt")
	}
	now = now.Add(time.Minute)
	if err := publisher.RetryDue(context.Background()); err != nil {
		t.Fatalf("due retry failed: %v", err)
	}
	if requests != 2 || !state.AlreadyPublished("keyserver.ubuntu.com", pair.Fingerprint) {
		t.Fatalf("retried request count=%d published=%v", requests, state.AlreadyPublished("keyserver.ubuntu.com", pair.Fingerprint))
	}
	if records := state.Due(now.Add(time.Hour)); len(records) != 0 {
		t.Fatalf("successful publish remains due: %+v", records)
	}
	if err := publisher.Publish(pair.Fingerprint, pair.Public, []string{"keyserver.ubuntu.com"}); err != nil || requests != 2 {
		t.Fatalf("already published key was sent again: err=%v requests=%d", err, requests)
	}
	if got := publisher.client(context.Background()).Timeout; got != keyserverRequestTimeout {
		t.Fatalf("bounded client timeout = %s", got)
	}
	if publisher.client(context.Background()).CheckRedirect == nil {
		t.Fatal("redirect policy was not installed")
	}
}

func TestKeyserverPublisherValidationAndFinalFailure(t *testing.T) {
	pair := newTestKeyPair(t, "publisher@example.test")
	if err := ((*KeyserverPublisher)(nil)).Publish(pair.Fingerprint, pair.Public, nil); err == nil {
		t.Fatal("nil publisher accepted")
	}
	state, err := OpenKeyserverState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	publisher := &KeyserverPublisher{State: state, Client: &http.Client{Transport: keyserverRoundTripper(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader("bad request")), Header: make(http.Header), Request: request}, nil
	})}}
	if err := publisher.Publish(pair.Fingerprint, pair.Public, []string{"127.0.0.1"}); err == nil {
		t.Fatal("IP address was accepted as a keyserver host")
	}
	if err := publisher.Publish("invalid", pair.Public, []string{"keyserver.ubuntu.com"}); err == nil {
		t.Fatal("invalid fingerprint was accepted")
	}
	if err := publisher.Publish(pair.Fingerprint, pair.Public, []string{"keyserver.ubuntu.com"}); err == nil {
		t.Fatal("HTTP 400 did not report a final failure")
	}
	if records := state.Records(); len(records) != 1 || !records[0].NextAttempt.IsZero() || records[0].FinalError == "" {
		t.Fatalf("HTTP 400 retry record = %+v", records)
	}
	if err := ((*KeyserverPublisher)(nil)).RetryDue(context.Background()); err == nil {
		t.Fatal("nil publisher retried due records")
	}
	if err := (&KeyserverPublisher{State: state}).RetryDue(context.Background()); err == nil {
		t.Fatal("retry without key lookup was accepted")
	}
}

func TestKeyserverPublisherContextCancellationDoesNotConsumeRetry(t *testing.T) {
	pair := newTestKeyPair(t, "publisher@example.test")
	state, err := OpenKeyserverState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	client := &http.Client{Transport: keyserverRoundTripper(func(request *http.Request) (*http.Response, error) {
		close(entered)
		<-request.Context().Done()
		return nil, request.Context().Err()
	})}
	publisher := &KeyserverPublisher{State: state, Client: client}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		result <- publisher.PublishContext(ctx, pair.Fingerprint, pair.Public, []string{"keyserver.ubuntu.com"})
	}()
	<-entered
	cancel()
	if err := <-result; err == nil {
		t.Fatal("canceled publication succeeded")
	}
	if records := state.Records(); len(records) != 0 {
		t.Fatalf("canceled request consumed a retry: %+v", records)
	}
}
