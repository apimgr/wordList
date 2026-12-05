package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
)

// WebhookEvent is a summary-safe server event for configured contact webhooks.
type WebhookEvent struct {
	Role       string `json:"role"`
	Event      string `json:"event"`
	Subject    string `json:"subject"`
	Body       string `json:"body"`
	Severity   string `json:"severity"`
	Timestamp  string `json:"timestamp"`
	TrackingID string `json:"tracking_id,omitempty"`
}

var webhookRuntime struct {
	sync.RWMutex
	cfg   *config.ServerConfig
	store *database.Store
}

var webhookFailureWarnings = struct {
	sync.Mutex
	last map[string]time.Time
}{last: make(map[string]time.Time)}

// registerWebhookRuntime installs process configuration and durable storage.
func registerWebhookRuntime(cfg *config.ServerConfig, store *database.Store) {
	webhookRuntime.Lock()
	webhookRuntime.cfg, webhookRuntime.store = cfg, store
	webhookRuntime.Unlock()
}

// EnqueueWebhookEvent queues a summary for all configured transports of the resolved role.
func EnqueueWebhookEvent(ctx context.Context, event WebhookEvent) error {
	webhookRuntime.RLock()
	cfg, store := webhookRuntime.cfg, webhookRuntime.store
	webhookRuntime.RUnlock()
	if cfg == nil || store == nil {
		return errors.New("webhook delivery is unavailable")
	}
	if event.Role == "" || event.Event == "" || event.Subject == "" || event.Severity == "" {
		return errors.New("webhook event is incomplete")
	}
	if event.Timestamp == "" {
		event.Timestamp = time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	roleWebhooks := configuredRoleWebhooks(cfg, event.Role)
	if len(roleWebhooks) == 0 {
		return nil
	}
	var failures []error
	for transport := range roleWebhooks {
		resolved := resolvedWebhookRole(cfg, event.Role)
		deliveryEvent := event
		deliveryEvent.Role = resolved
		payload, err := json.Marshal(deliveryEvent)
		if err != nil {
			return fmt.Errorf("encode webhook event: %w", err)
		}
		id, idErr := newWebhookID(time.Now())
		if idErr != nil {
			failures = append(failures, idErr)
			continue
		}
		if err := store.EnqueueWebhookDelivery(ctx, database.WebhookDelivery{ID: id, Role: resolvedWebhookRole(cfg, event.Role), Transport: transport, Event: event.Event, Payload: payload}); err != nil {
			failures = append(failures, fmt.Errorf("queue %s webhook: %w", transport, err))
			continue
		}
	}
	return errors.Join(failures...)
}

func configuredRoleWebhooks(cfg *config.ServerConfig, role string) map[string]string {
	chain := map[string][]string{"security": {"security", "admin"}, "abuse": {"abuse", "general", "admin"}, "general": {"general", "admin"}, "admin": {"admin"}, "privacy": {"general", "admin"}}
	for _, candidate := range chain[role] {
		filtered := directRoleWebhooks(cfg, candidate)
		if len(filtered) > 0 {
			return filtered
		}
	}
	return nil
}

func resolvedWebhookRole(cfg *config.ServerConfig, role string) string {
	for _, candidate := range map[string][]string{"security": {"security", "admin"}, "abuse": {"abuse", "general", "admin"}, "general": {"general", "admin"}, "admin": {"admin"}, "privacy": {"general", "admin"}}[role] {
		if len(directRoleWebhooks(cfg, candidate)) > 0 {
			return candidate
		}
	}
	return role
}

func directRoleWebhooks(cfg *config.ServerConfig, role string) map[string]string {
	if cfg == nil {
		return nil
	}
	roles := map[string]map[string]string{
		"admin":    cfg.Server.Contact.Admin.Webhooks,
		"security": cfg.Server.Contact.Security.Webhooks,
		"abuse":    cfg.Server.Contact.Abuse.Webhooks,
		"general":  cfg.Server.Contact.General.Webhooks,
	}
	filtered := make(map[string]string)
	for name, endpoint := range roles[role] {
		if strings.TrimSpace(endpoint) != "" {
			filtered[name] = strings.TrimSpace(endpoint)
		}
	}
	return filtered
}

// ProcessWebhookDeliveries sends a bounded batch of due durable webhook events.
func ProcessWebhookDeliveries(ctx context.Context, batchLimit int) error {
	webhookRuntime.RLock()
	cfg, store := webhookRuntime.cfg, webhookRuntime.store
	webhookRuntime.RUnlock()
	if cfg == nil || store == nil {
		return errors.New("webhook delivery is unavailable")
	}
	due, err := store.DueWebhookDeliveries(ctx, time.Now().UTC(), batchLimit)
	if err != nil {
		return err
	}
	var failures []error
	for _, item := range due {
		endpoint := configuredRoleWebhooks(cfg, item.Role)[item.Transport]
		if endpoint == "" {
			if err := store.DeleteWebhookDelivery(ctx, item.ID); err != nil {
				failures = append(failures, err)
			}
			continue
		}
		if err := deliverWebhook(ctx, cfg, item, endpoint); err == nil {
			if err := store.DeleteWebhookDelivery(ctx, item.ID); err != nil {
				failures = append(failures, err)
			}
			continue
		} else if item.Attempt >= 6 {
			logWebhookFailure(item)
			if deleteErr := store.DeleteWebhookDelivery(ctx, item.ID); deleteErr != nil {
				failures = append(failures, deleteErr)
			}
			continue
		} else {
			logWebhookFailure(item)
			delays := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}
			if retryErr := store.UpdateWebhookDelivery(ctx, item.ID, item.Attempt+1, time.Now().UTC().Add(delays[item.Attempt])); retryErr != nil {
				failures = append(failures, retryErr)
			}
		}
	}
	return errors.Join(failures...)
}

func deliverWebhook(ctx context.Context, cfg *config.ServerConfig, item database.WebhookDelivery, endpoint string) (returnErr error) {
	parsed, err := url.ParseRequestURI(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
		return errors.New("webhook endpoint must be an HTTPS URL")
	}
	body, err := webhookTransportBody(cfg, item.Transport, item.Payload)
	if err != nil {
		return err
	}
	contentType := "application/json"
	var event WebhookEvent
	if err := json.Unmarshal(item.Payload, &event); err != nil {
		return err
	}
	switch item.Transport {
	case "telegram":
		query := parsed.Query()
		query.Set("text", event.Subject+"\n"+event.Body)
		parsed.RawQuery = query.Encode()
		endpoint, body = parsed.String(), nil
	case "pushover":
		query := parsed.Query()
		form := url.Values{"user": {query.Get("user")}, "token": {query.Get("token")}, "title": {event.Subject}, "message": {event.Body}, "priority": {"0"}}
		if event.Severity == "critical" {
			form.Set("priority", "1")
		}
		body, contentType = []byte(form.Encode()), "application/x-www-form-urlencoded"
	case "gotify":
		query := parsed.Query()
		query.Set("token", query.Get("token"))
		parsed.Path = strings.TrimRight(parsed.Path, "/") + "/message"
		parsed.RawQuery = query.Encode()
		priority := 2
		switch event.Severity {
		case "warning":
			priority = 5
		case "critical":
			priority = 8
		}
		body, err = json.Marshal(map[string]any{"title": event.Subject, "message": event.Body, "priority": priority})
		if err != nil {
			return err
		}
		endpoint = parsed.String()
	}
	secret := webhookSecret(cfg, item.Role, item.Transport)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Webhook-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-Webhook-Timestamp", fmt.Sprint(time.Now().UTC().Unix()))
	req.Header.Set("X-Webhook-ID", item.ID)
	req.Header.Set("X-Webhook-Event", item.Event)
	appURL := BuildURL(nil, "/")
	req.Header.Set("User-Agent", "wordList/"+serverVersion+" (+"+appURL+")")
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close webhook response: %w", err))
		}
	}()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", response.StatusCode)
	}
	return nil
}

func logWebhookFailure(item database.WebhookDelivery) {
	key := item.Role + "." + item.Transport
	now := time.Now()
	webhookFailureWarnings.Lock()
	last := webhookFailureWarnings.last[key]
	if now.Sub(last) >= time.Minute {
		webhookFailureWarnings.last[key] = now
		log.Printf("WARN: notify.webhook_failed role=%q transport=%q", item.Role, item.Transport)
	}
	webhookFailureWarnings.Unlock()
}

func webhookTransportBody(cfg *config.ServerConfig, transport string, payload []byte) ([]byte, error) {
	var event WebhookEvent
	if err := json.Unmarshal(payload, &event); err != nil {
		return nil, err
	}
	var body any
	switch transport {
	case "discord":
		body = map[string]string{"content": event.Subject + "\n" + event.Body, "username": cfgSiteTitle(cfg)}
	case "slack", "mattermost":
		body = map[string]string{"text": event.Subject + "\n" + event.Body}
	case "telegram":
		body = map[string]string{"text": event.Subject + "\n" + event.Body}
	default:
		body = map[string]any{"role": event.Role, "event": event.Event, "subject": event.Subject, "body": event.Body, "severity": event.Severity, "timestamp": event.Timestamp, "project_name": "wordList", "project_version": serverVersion, "app_url": BuildURL(nil, "/")}
		if event.TrackingID != "" {
			body.(map[string]any)["tracking_id"] = event.TrackingID
		}
	}
	return json.Marshal(body)
}

func webhookSecret(cfg *config.ServerConfig, role, transport string) []byte {
	if cfg == nil || cfg.Secrets.Raw == nil {
		return nil
	}
	server, _ := cfg.Secrets.Raw["server"].(map[string]interface{})
	contact, _ := server["contact"].(map[string]interface{})
	roleConfig, _ := contact[role].(map[string]interface{})
	webhooks, _ := roleConfig["webhooks"].(map[string]interface{})
	secret, _ := webhooks[transport+"_secret"].(string)
	decoded, _ := base64.RawStdEncoding.DecodeString(secret)
	if len(decoded) == 0 {
		decoded, _ = base64.StdEncoding.DecodeString(secret)
	}
	if len(decoded) == 0 {
		decoded, _ = hex.DecodeString(secret)
	}
	return decoded
}

func newWebhookID(now time.Time) (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[6:]); err != nil {
		return "", err
	}
	ms := uint64(now.UTC().UnixMilli())
	value[0], value[1], value[2], value[3], value[4], value[5] = byte(ms>>40), byte(ms>>32), byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
	value[6] = value[6]&0x0f | 0x70
	value[8] = value[8]&0x3f | 0x80
	encoded := hex.EncodeToString(value[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}
