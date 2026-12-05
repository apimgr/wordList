package pgp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const keyserverRequestTimeout = 15 * time.Second

// KeyserverPublisher submits public keys and records durable retry state.
// LoadPublicKey retrieves a key matching an older fingerprint for retries.
type KeyserverPublisher struct {
	State         *KeyserverState
	Client        *http.Client
	Now           func() time.Time
	LoadPublicKey func(string) ([]byte, error)
	Log           func(host, fingerprint, message string)
}

// PublishKey submits a key to the configured hosts and stores per-host retry
// state. The context cancels active network requests.
func PublishKey(ctx context.Context, state *KeyserverState, hosts []string, fingerprint string, publicKey []byte, now func() time.Time, logger func(host, fingerprint, message string)) error {
	return (&KeyserverPublisher{State: state, Now: now, Log: logger}).PublishContext(ctx, fingerprint, publicKey, hosts)
}

// RetryDue submits due keys through the supplied fingerprint-to-key lookup.
func RetryDue(ctx context.Context, state *KeyserverState, loadPublicKey func(string) ([]byte, error), now func() time.Time, logger func(host, fingerprint, message string)) error {
	return (&KeyserverPublisher{State: state, Now: now, LoadPublicKey: loadPublicKey, Log: logger}).RetryDue(ctx)
}

// Publish submits one public key to each configured keyserver. A failure at
// one host does not prevent submissions to the remaining hosts.
func (publisher *KeyserverPublisher) Publish(fingerprint string, publicKey []byte, hosts []string) error {
	return publisher.PublishContext(context.Background(), fingerprint, publicKey, hosts)
}

// PublishContext is Publish with cancellation for each outbound request.
func (publisher *KeyserverPublisher) PublishContext(ctx context.Context, fingerprint string, publicKey []byte, hosts []string) error {
	if publisher == nil || publisher.State == nil {
		return errors.New("keyserver publisher is unavailable")
	}
	if ctx == nil {
		return errors.New("keyserver publication context is required")
	}
	if !validFingerprint(fingerprint) || !validArmored(publicKey, "PUBLIC") {
		return errors.New("valid fingerprint and armored public key are required")
	}
	actualFingerprint, err := Fingerprint(publicKey)
	if err != nil || actualFingerprint != fingerprint {
		return errors.New("public key does not match the requested fingerprint")
	}
	seen := make(map[string]struct{}, len(hosts))
	var failures []error
	for _, rawHost := range hosts {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		host, err := normalizeKeyserverHost(rawHost)
		if err != nil {
			failures = append(failures, fmt.Errorf("invalid keyserver %q: %w", rawHost, err))
			continue
		}
		if _, duplicate := seen[host]; duplicate {
			continue
		}
		seen[host] = struct{}{}
		if publisher.State.AlreadyPublished(host, fingerprint) {
			continue
		}
		if err := publisher.publishOne(ctx, host, fingerprint, publicKey); err != nil {
			failures = append(failures, fmt.Errorf("publish to %s: %w", host, err))
		}
	}
	return errors.Join(failures...)
}

// RetryDue submits all due records using their recorded fingerprints. A
// failed key lookup is recorded as final because retrying cannot succeed until
// the corresponding public key becomes available again.
func (publisher *KeyserverPublisher) RetryDue(ctx context.Context) error {
	if publisher == nil || publisher.State == nil || publisher.LoadPublicKey == nil {
		return errors.New("keyserver retry is not configured")
	}
	if ctx == nil {
		return errors.New("keyserver retry context is required")
	}
	var failures []error
	for _, record := range publisher.State.Due(publisher.now()) {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		publicKey, err := publisher.LoadPublicKey(record.Fingerprint)
		if err != nil {
			if _, saveErr := publisher.State.RecordFailure(record.Host, record.Fingerprint, publisher.now(), false, "public key is unavailable"); saveErr != nil {
				failures = append(failures, fmt.Errorf("record unavailable key for %s: %w", record.Host, saveErr))
			}
			publisher.log(record.Host, record.Fingerprint, "public key is unavailable")
			failures = append(failures, fmt.Errorf("load public key for %s: %w", record.Fingerprint, err))
			continue
		}
		fingerprint, fingerprintErr := Fingerprint(publicKey)
		if fingerprintErr != nil || fingerprint != record.Fingerprint {
			if _, saveErr := publisher.State.RecordFailure(record.Host, record.Fingerprint, publisher.now(), false, "public key fingerprint does not match retry record"); saveErr != nil {
				failures = append(failures, fmt.Errorf("record mismatched key for %s: %w", record.Host, saveErr))
			}
			publisher.log(record.Host, record.Fingerprint, "public key fingerprint does not match retry record")
			failures = append(failures, fmt.Errorf("loaded public key does not match fingerprint %s", record.Fingerprint))
			continue
		}
		if err := publisher.publishOne(ctx, record.Host, record.Fingerprint, publicKey); err != nil {
			failures = append(failures, fmt.Errorf("retry publication to %s: %w", record.Host, err))
		}
	}
	return errors.Join(failures...)
}

func (publisher *KeyserverPublisher) publishOne(ctx context.Context, host, fingerprint string, publicKey []byte) error {
	retryable, err := Publish(publisher.client(ctx), host, fingerprint, publicKey)
	if err == nil {
		if err := publisher.State.RecordPublished(host, fingerprint, publisher.now()); err != nil {
			return fmt.Errorf("record successful publication: %w", err)
		}
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	record, saveErr := publisher.State.RecordFailure(host, fingerprint, publisher.now(), retryable, err.Error())
	publisher.log(host, fingerprint, err.Error())
	if saveErr != nil {
		return errors.Join(err, fmt.Errorf("persist publication failure: %w", saveErr))
	}
	if retryable && record.NextAttempt.IsZero() {
		return fmt.Errorf("%w (retry limit reached)", err)
	}
	return err
}

func (publisher *KeyserverPublisher) client(ctx context.Context) *http.Client {
	client := publisher.Client
	if client == nil {
		client = &http.Client{}
	} else {
		copy := *client
		client = &copy
	}
	if client.Timeout <= 0 || client.Timeout > keyserverRequestTimeout {
		client.Timeout = keyserverRequestTimeout
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	client.Transport = contextTransport{ctx: ctx, base: transport}
	return client
}

type contextTransport struct {
	ctx  context.Context
	base http.RoundTripper
}

func (transport contextTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(request.Context())
	stop := context.AfterFunc(transport.ctx, cancel)
	defer func() {
		stop()
		cancel()
	}()
	return transport.base.RoundTrip(request.WithContext(ctx))
}

func (publisher *KeyserverPublisher) now() time.Time {
	if publisher.Now == nil {
		return time.Now().UTC()
	}
	return publisher.Now().UTC()
}

func (publisher *KeyserverPublisher) log(host, fingerprint, message string) {
	if publisher.Log != nil {
		publisher.Log(host, fingerprint, strings.Join(strings.Fields(message), " "))
	}
}
