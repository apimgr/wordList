package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
)

const (
	contactFormMinimumAge   = 3 * time.Second
	contactFormMaximumAge   = 12 * time.Hour
	contactReviewMinimumAge = 2 * time.Second
	contactReviewMaximumAge = 15 * time.Minute
	contactTokenLimit       = 50000
)

type usedContactNonce struct {
	expires time.Time
}

var contactTokenNonces = struct {
	sync.Mutex
	used map[string]usedContactNonce
}{used: make(map[string]usedContactNonce)}

func issueContactFormToken(ctx context.Context, store *database.Store, now time.Time) (string, error) {
	secret, err := contactTokenSecret(ctx, store)
	if err != nil {
		return "", err
	}
	nonce, err := contactNonce()
	if err != nil {
		return "", err
	}
	issued := strconv.FormatInt(now.Unix(), 10)
	message := "contact-form|" + issued + "|" + nonce
	return issued + "." + nonce + "." + signContactToken(secret, message), nil
}

func consumeContactFormToken(ctx context.Context, store *database.Store, token string, now time.Time) bool {
	ok, _ := consumeContactFormTokenForConfig(ctx, store, token, now, nil)
	return ok
}

func consumeContactFormTokenForConfig(ctx context.Context, store *database.Store, token string, now time.Time, cfg *config.ServerConfig) (bool, string) {
	minimumAge, maximumAge := contactFormTokenDurations(cfg)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false, "fill_time"
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false, "fill_time"
	}
	age := now.Sub(time.Unix(issued, 0))
	if age < minimumAge || age > maximumAge {
		return false, "fill_time"
	}
	secrets, err := contactTokenSecrets(ctx, store)
	if err != nil {
		return false, "fill_time"
	}
	message := "contact-form|" + parts[0] + "|" + parts[1]
	if !validContactTokenSignature(secrets, parts[2], message) {
		return false, "fill_time"
	}
	if !consumeContactNonce(parts[1], time.Unix(issued, 0).Add(maximumAge), now) {
		return false, "replay"
	}
	return true, ""
}

func issueContactReviewToken(ctx context.Context, store *database.Store, values url.Values, honeypot bool, now time.Time) (string, error) {
	secret, err := contactTokenSecret(ctx, store)
	if err != nil {
		return "", err
	}
	nonce, err := contactNonce()
	if err != nil {
		return "", err
	}
	issued := strconv.FormatInt(now.Unix(), 10)
	flags := "-"
	if honeypot {
		flags = "d"
	}
	digest := contactPayloadHash(values)
	message := "contact-review|" + issued + "|" + nonce + "|" + flags + "|" + digest
	return issued + "." + nonce + "." + flags + "." + signContactToken(secret, message), nil
}

func consumeContactReviewToken(ctx context.Context, store *database.Store, token string, values url.Values, now time.Time) (bool, bool) {
	valid, discard, _ := consumeContactReviewTokenForConfig(ctx, store, token, values, now, nil)
	return valid, discard
}

func consumeContactReviewTokenForConfig(ctx context.Context, store *database.Store, token string, values url.Values, now time.Time, cfg *config.ServerConfig) (bool, bool, string) {
	minimumAge, maximumAge := contactReviewTokenDurations(cfg)
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[2] != "-" && parts[2] != "d" {
		return false, false, "review"
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false, false, "review"
	}
	age := now.Sub(time.Unix(issued, 0))
	if age < minimumAge || age > maximumAge {
		return false, false, "review"
	}
	secrets, err := contactTokenSecrets(ctx, store)
	if err != nil {
		return false, false, "review"
	}
	digest := contactPayloadHash(values)
	message := "contact-review|" + parts[0] + "|" + parts[1] + "|" + parts[2] + "|" + digest
	if !validContactTokenSignature(secrets, parts[3], message) {
		return false, false, "review"
	}
	if !consumeContactNonce(parts[1], time.Unix(issued, 0).Add(maximumAge), now) {
		return false, false, "replay"
	}
	return true, parts[2] == "d", ""
}

func contactReviewTimestamp(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return ""
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return ""
	}
	return time.Unix(issued, 0).UTC().Format(time.RFC3339)
}

func contactTokenSecret(ctx context.Context, store *database.Store) ([]byte, error) {
	if store == nil {
		return nil, errors.New("contact token storage is unavailable")
	}
	return store.InstallationSecret(ctx)
}

func contactTokenSecrets(ctx context.Context, store *database.Store) ([][]byte, error) {
	if store == nil {
		return nil, errors.New("contact token storage is unavailable")
	}
	current, previous, err := store.InstallationSecretsForValidation(ctx, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	secrets := [][]byte{current}
	if len(previous) == 32 {
		secrets = append(secrets, previous)
	}
	return secrets, nil
}

func validContactTokenSignature(secrets [][]byte, supplied, message string) bool {
	valid := 0
	for _, secret := range secrets {
		if len(secret) == 32 {
			valid |= subtle.ConstantTimeCompare([]byte(supplied), []byte(signContactToken(secret, message)))
		}
	}
	return valid == 1
}

func contactNonce() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("generate contact token nonce: %w", err)
	}
	return hex.EncodeToString(nonce[:]), nil
}

func signContactToken(secret []byte, message string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

func contactPayloadHash(values url.Values) string {
	ignored := map[string]bool{
		"csrf_token": true, "form_token": true, "captcha_id": true, "captcha_answer": true,
		"captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true,
		"review_token": true, "confirmed": true, "step": true,
		"app_version": true, "commit_hash": true, "timestamp": true, "request_user_agent": true,
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		if !ignored[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var normalized strings.Builder
	for _, key := range keys {
		items := append([]string(nil), values[key]...)
		sort.Strings(items)
		for _, value := range items {
			value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
			_, _ = fmt.Fprintf(&normalized, "%d:%s=%d:%s\n", len(key), key, len(value), value)
		}
	}
	digest := sha256.Sum256([]byte(normalized.String()))
	return hex.EncodeToString(digest[:])
}

func consumeContactNonce(nonce string, expires, now time.Time) bool {
	contactTokenNonces.Lock()
	defer contactTokenNonces.Unlock()
	for key, item := range contactTokenNonces.used {
		if !now.Before(item.expires) {
			delete(contactTokenNonces.used, key)
		}
	}
	if _, exists := contactTokenNonces.used[nonce]; exists || len(contactTokenNonces.used) >= contactTokenLimit {
		return false
	}
	contactTokenNonces.used[nonce] = usedContactNonce{expires: expires}
	return true
}
