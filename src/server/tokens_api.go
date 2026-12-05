package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/go-chi/chi/v5"
)

const (
	strictTokenAttemptLimit  = 10
	strictTokenAttemptWindow = 15 * time.Minute
)

func authCheckAPIHandler(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeTokenAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", i18n.Translate(i18n.LanguageFromRequest(r), "errors.unauthorized"))
			return
		}
		if cfg != nil && cfg.Secrets.OperatorTokenValid() {
			provided := sha256.Sum256([]byte(parts[1]))
			expected := sha256.Sum256([]byte(cfg.Secrets.Server.Token))
			if subtle.ConstantTimeCompare(provided[:], expected[:]) == 1 {
				writeTokenAPISuccess(w, http.StatusOK, map[string]string{"kind": "operator"})
				return
			}
		}
		if store == nil {
			writeTokenAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "token validation is unavailable")
			return
		}
		_, err := store.CheckToken(r.Context(), parts[1])
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeTokenAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", i18n.Translate(i18n.LanguageFromRequest(r), "errors.unauthorized"))
			return
		}
		writeTokenAPISuccess(w, http.StatusOK, map[string]string{"kind": "owner"})
	}
}

func ownerTokenListAPI(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		primary, status := primaryBearer(r, store)
		if status != http.StatusOK {
			writePrimaryAuthError(w, r, status)
			return
		}
		tokens, err := store.ListOwnerTokens(r.Context(), primary.OwnerID)
		if err != nil {
			writeTokenAPIError(w, http.StatusInternalServerError, "REQUEST_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.unavailable"))
			return
		}
		var primaryToken interface{}
		linked := make([]map[string]interface{}, 0)
		for _, token := range tokens {
			if token.Kind == "primary" {
				primaryToken = tokenAPIObject(token)
			} else {
				linked = append(linked, tokenAPIObject(token))
			}
		}
		maxLinked := cfg.Server.Tokens.MaxLinked
		if maxLinked <= 0 {
			maxLinked = 25
		}
		writeTokenAPISuccess(w, http.StatusOK, map[string]interface{}{"primary": primaryToken, "linked": linked, "max_linked": maxLinked})
	}
}

func ownerTokenLinkedCreateAPI(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitTokenAction(w, r, store, cfg) {
			return
		}
		primary, status := primaryBearer(r, store)
		if status != http.StatusOK {
			writePrimaryAuthError(w, r, status)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		var payload struct {
			Name      string          `json:"name"`
			Scope     json.RawMessage `json:"scope"`
			Expires   string          `json:"expires"`
			ExpiresOn string          `json:"expires_on"`
		}
		if err := decodeTokenJSON(r.Body, &payload); err != nil {
			writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
			return
		}
		expires, err := parseTokenExpiry(payload.Expires, payload.ExpiresOn)
		if err != nil {
			writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
			return
		}
		scope := "read-write"
		if len(payload.Scope) > 0 {
			if strings.TrimSpace(string(payload.Scope)) == "null" {
				writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
				return
			}
			if err := json.Unmarshal(payload.Scope, &scope); err != nil {
				writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
				return
			}
		}
		record, raw, err := store.CreateLinkedToken(r.Context(), cfg.Secrets.EncryptionKey, primary.OwnerID, payload.Name, expires, cfg.Server.Tokens.MaxLinked, scope)
		if err != nil {
			writeLinkedTokenStoreError(w, r, err)
			return
		}
		data := tokenAPIObject(record)
		data["linked_token"] = raw
		recordTokenAudit(r, "token.created", record.OwnerID, record.ID, record.Prefix)
		writeTokenAPISuccess(w, http.StatusCreated, data)
	}
}

func ownerTokenLinkedRevealAPI(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitTokenAction(w, r, store, cfg) {
			return
		}
		primary, status := primaryBearer(r, store)
		if status != http.StatusOK {
			writePrimaryAuthError(w, r, status)
			return
		}
		id := chi.URLParam(r, "id")
		token, err := store.RevealToken(r.Context(), cfg.Secrets.EncryptionKey, primary.OwnerID, id)
		if err != nil {
			writeLinkedTokenStoreError(w, r, database.ErrInvalidToken)
			return
		}
		record, err := linkedTokenRecord(r, store, primary.OwnerID, id)
		if err != nil {
			writeLinkedTokenStoreError(w, r, err)
			return
		}
		data := tokenAPIObject(record)
		data["linked_token"] = token
		recordTokenAudit(r, "token.revealed", record.OwnerID, record.ID, record.Prefix)
		writeTokenAPISuccess(w, http.StatusOK, data)
	}
}

func ownerTokenLinkedRotateAPI(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitTokenAction(w, r, store, cfg) {
			return
		}
		primary, status := primaryBearer(r, store)
		if status != http.StatusOK {
			writePrimaryAuthError(w, r, status)
			return
		}
		id := chi.URLParam(r, "id")
		token, err := store.RotateLinkedToken(r.Context(), cfg.Secrets.EncryptionKey, primary.OwnerID, id)
		if err != nil {
			writeLinkedTokenStoreError(w, r, err)
			return
		}
		record, err := linkedTokenRecord(r, store, primary.OwnerID, id)
		if err != nil {
			writeLinkedTokenStoreError(w, r, err)
			return
		}
		data := tokenAPIObject(record)
		data["linked_token"] = token
		recordTokenAudit(r, "token.rotated", record.OwnerID, record.ID, token[:12])
		writeTokenAPISuccess(w, http.StatusOK, data)
	}
}

func ownerTokenLinkedUpdateAPI(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitTokenAction(w, r, store, cfg) {
			return
		}
		primary, status := primaryBearer(r, store)
		if status != http.StatusOK {
			writePrimaryAuthError(w, r, status)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		var payload map[string]json.RawMessage
		if err := decodeTokenJSON(r.Body, &payload); err != nil {
			writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
			return
		}
		for key := range payload {
			if key != "name" && key != "expires" && key != "expires_on" {
				writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
				return
			}
		}
		var name *string
		if value, ok := payload["name"]; ok {
			name = new(string)
			if err := json.Unmarshal(value, name); err != nil {
				writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
				return
			}
		}
		_, hasExpires := payload["expires"]
		_, hasExpiresOn := payload["expires_on"]
		if hasExpires && hasExpiresOn {
			writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
			return
		}
		var expiry *time.Time
		setExpiry := hasExpires || hasExpiresOn
		var err error
		if hasExpires {
			var value string
			if err := json.Unmarshal(payload["expires"], &value); err != nil {
				writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
				return
			}
			expiry, err = parseTokenExpiry(value, "")
		} else if hasExpiresOn {
			var value string
			if err := json.Unmarshal(payload["expires_on"], &value); err != nil {
				writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
				return
			}
			expiry, err = parseTokenExpiry("", value)
		}
		if err != nil || (name == nil && !setExpiry) {
			writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(i18n.LanguageFromRequest(r), "token.invalid"))
			return
		}
		id := chi.URLParam(r, "id")
		if err := store.UpdateLinkedToken(r.Context(), primary.OwnerID, id, name, expiry, setExpiry); err != nil {
			writeLinkedTokenStoreError(w, r, err)
			return
		}
		record, err := linkedTokenRecord(r, store, primary.OwnerID, id)
		if err != nil {
			writeLinkedTokenStoreError(w, r, err)
			return
		}
		writeTokenAPISuccess(w, http.StatusOK, tokenAPIObject(record))
	}
}

func ownerTokenLinkedRevokeAPI(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if limitTokenAction(w, r, store, cfg) {
			return
		}
		primary, status := primaryBearer(r, store)
		if status != http.StatusOK {
			writePrimaryAuthError(w, r, status)
			return
		}
		id := chi.URLParam(r, "id")
		record, err := linkedTokenRecord(r, store, primary.OwnerID, id)
		if err != nil {
			writeLinkedTokenStoreError(w, r, err)
			return
		}
		if err := store.RevokeLinkedToken(r.Context(), primary.OwnerID, id); err != nil {
			writeLinkedTokenStoreError(w, r, err)
			return
		}
		recordTokenAudit(r, "token.revoked", primary.OwnerID, id, record.Prefix)
		writeTokenAPISuccess(w, http.StatusOK, map[string]string{"id": id, "status": "revoked"})
	}
}

func limitTokenAction(w http.ResponseWriter, r *http.Request, store *database.Store, configs ...*config.ServerConfig) bool {
	if store == nil {
		writeTokenAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", i18n.Translate(i18n.LanguageFromRequest(r), "token.unavailable"))
		return true
	}
	key := "token-strict:" + tokenActionIdentity(r, store, configs...)
	now := time.Now().UTC().Unix()
	limit, window := strictTokenLimitConfig(r, configs...)
	count, windowStart, err := store.IncrementRateLimit(r.Context(), key, now, window)
	if err != nil {
		writeTokenAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", i18n.Translate(i18n.LanguageFromRequest(r), "token.unavailable"))
		return true
	}
	if count <= int64(limit) {
		return false
	}
	retryAfter := max(int64(1), windowStart+window-now)
	w.Header().Set("Retry-After", fmt.Sprint(retryAfter))
	recordSecurityAudit(r, "security.rate_limit_exceeded", map[string]any{"endpoint": r.URL.Path, "limit": limit}, "strict token-action rate limit exceeded")
	writeTokenAPIError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many requests; retry later")
	return true
}

func strictTokenLimitConfig(request *http.Request, configs ...*config.ServerConfig) (int64, int64) {
	limit := strictTokenAttemptLimit
	window := int64(strictTokenAttemptWindow.Seconds())
	if len(configs) == 0 || configs[0] == nil {
		return int64(limit), window
	}
	unlockConfig := requestConfigReadLock(configs[0], request)
	settings := configs[0].Server.RateLimit.Strict
	if settings.Requests > 0 {
		limit = settings.Requests
	}
	if settings.Window > 0 {
		window = int64(settings.Window)
	}
	unlockConfig()
	return int64(limit), window
}

func tokenActionIdentity(r *http.Request, store *database.Store, configs ...*config.ServerConfig) string {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		if record, err := store.AuthenticateToken(r.Context(), parts[1]); err == nil {
			return "owner:" + record.OwnerID
		}
	}
	if IsTorRequest(r) {
		if strings.HasPrefix(r.RemoteAddr, "tor:") {
			return r.RemoteAddr
		}
		return "tor"
	}
	if IsI2PRequest(r) {
		return "i2p"
	}
	var cfg *config.ServerConfig
	if len(configs) > 0 {
		cfg = configs[0]
	}
	if ip, ok := requestClientIP(cfg, r); ok {
		return "ip:" + ip.String()
	}
	return "ip:unknown"
}

func linkedTokenRecord(r *http.Request, store *database.Store, ownerID, id string) (database.OwnerToken, error) {
	tokens, err := store.ListOwnerTokens(r.Context(), ownerID)
	if err != nil {
		return database.OwnerToken{}, err
	}
	for _, record := range tokens {
		if record.ID == id && record.Kind == "linked" {
			return record, nil
		}
	}
	return database.OwnerToken{}, database.ErrInvalidToken
}

func parseTokenExpiry(expires, expiresOn string) (*time.Time, error) {
	if expires != "" && expiresOn != "" {
		return nil, errors.New("expires and expires_on cannot both be set")
	}
	if expiresOn != "" {
		date, err := time.Parse("2006-01-02", expiresOn)
		if err != nil {
			return nil, errors.New("expires_on must be a UTC date")
		}
		date = date.UTC()
		today := time.Now().UTC().Truncate(24 * time.Hour)
		if date.Before(today) {
			return nil, errors.New("expires_on cannot be in the past")
		}
		until := date.Add(24 * time.Hour)
		return &until, nil
	}
	if expires == "" || expires == "never" {
		return nil, nil
	}
	durations := map[string]time.Duration{"7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "90d": 90 * 24 * time.Hour, "1y": 365 * 24 * time.Hour}
	duration, ok := durations[expires]
	if !ok {
		return nil, errors.New("unsupported token expiry")
	}
	value := time.Now().UTC().Add(duration)
	return &value, nil
}

func decodeTokenJSON(reader io.Reader, destination any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values are not allowed")
		}
		return err
	}
	return nil
}

func tokenAPIObject(record database.OwnerToken) map[string]interface{} {
	var lastUsed, expires interface{}
	scope := record.Scope
	if record.Kind == "primary" {
		scope = "global"
	} else if scope == "" {
		scope = "read-write"
	}
	if record.LastUsed != nil {
		lastUsed = record.LastUsed.UTC().Format(time.RFC3339)
	}
	if record.ExpiresAt != nil {
		expires = record.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return map[string]interface{}{
		"id": record.ID, "name": record.Name, "kind": record.Kind, "scope": scope,
		"token_masked": "own_••••" + record.Last4,
		"created_at":   record.CreatedAt.UTC().Format(time.RFC3339),
		"last_used_at": lastUsed, "expires_at": expires, "status": record.Status,
	}
}

func writeLinkedTokenStoreError(w http.ResponseWriter, r *http.Request, err error) {
	lang := i18n.LanguageFromRequest(r)
	switch {
	case errors.Is(err, database.ErrInvalidTokenName):
		writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(lang, "token.invalid"))
	case errors.Is(err, database.ErrInvalidTokenScope):
		writeTokenAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Translate(lang, "token.invalid"))
	case errors.Is(err, database.ErrTokenLimit), errors.Is(err, database.ErrDuplicateTokenName):
		writeTokenAPIError(w, http.StatusConflict, "CONFLICT", i18n.Translate(lang, "token.exists"))
	case errors.Is(err, database.ErrInvalidToken):
		writeTokenAPIError(w, http.StatusNotFound, "NOT_FOUND", i18n.Translate(lang, "token.invalid"))
	default:
		writeTokenAPIError(w, http.StatusInternalServerError, "REQUEST_FAILED", i18n.Translate(lang, "token.unavailable"))
	}
}
