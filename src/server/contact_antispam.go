package server

import (
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/go-chi/chi/v5"
)

const (
	contactDuplicateLimit = 10000
	contactCounterLimit   = 50000
)

type contactDuplicateEntry struct {
	key     string
	expires time.Time
}

type contactAntispamState struct {
	sync.Mutex
	counts     map[string][]time.Time
	strikes    map[string][]time.Time
	banned     map[string]time.Time
	duplicates map[string]*list.Element
	pending    map[string]chan struct{}
	lru        *list.List
}

var contactSpam = contactAntispamState{
	counts:     make(map[string][]time.Time),
	strikes:    make(map[string][]time.Time),
	banned:     make(map[string]time.Time),
	duplicates: make(map[string]*list.Element),
	pending:    make(map[string]chan struct{}),
	lru:        list.New(),
}

var (
	contactURLPattern = regexp.MustCompile(`(?i)(?:[a-z][a-z0-9+.-]*://[^\s<>"']+|www\.[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?)`)
	contactMarkupTag  = regexp.MustCompile(`(?is)<\s*(?:/?[a-z]|!)`)
	contactBBCode     = regexp.MustCompile(`(?i)\[(?:/?(?:url|img|b|i|u|quote|code))(?:\s|=|\])`)
	contactEntity     = regexp.MustCompile(`(?i)&(?:lt|gt|#0*60|#0*62|#x0*3c|#x0*3e);?`)
)

func contactAntispamOptions(cfg *config.ServerConfig) config.ContactAntispamConfig {
	if cfg == nil {
		return config.ContactAntispamConfig{Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200, PerIP: 5, PerEmail: 3, Global: 60, Window: "1h", MaxLinks: 10, RejectMarkup: true, Strikes: 3, BanHours: 24, ReviewMinSeconds: 2, ReviewMaxSeconds: 900, DuplicateWindowHours: 24}
	}
	return cfg.Server.Pages.Contact.Antispam
}

func contactCaptchaProvider(cfg *config.ServerConfig, request *http.Request) string {
	if contactIsOverlayRequest(request) || isTextBrowser(request) {
		return "simple"
	}
	provider := "simple"
	if cfg != nil {
		provider = strings.ToLower(strings.TrimSpace(cfg.Server.Pages.Contact.Captcha))
	}
	if provider != "recaptcha" && provider != "hcaptcha" {
		return "simple"
	}
	return provider
}

func contactIsOverlayRequest(request *http.Request) bool {
	if request == nil {
		return false
	}
	if IsTorRequest(request) || IsI2PRequest(request) {
		return true
	}
	host := strings.ToLower(strings.TrimSuffix(request.URL.Hostname(), "."))
	if host == "" {
		host, _, _ = net.SplitHostPort(request.Host)
		if host == "" {
			host = request.Host
		}
	}
	host = strings.ToLower(host)
	return strings.HasSuffix(strings.TrimSuffix(host, "."), ".onion") || strings.HasSuffix(strings.TrimSuffix(host, "."), ".i2p")
}

func setContactCaptchaCSP(writer http.ResponseWriter, provider string) {
	policy := "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data: https:; connect-src 'self'; media-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
	switch provider {
	case "recaptcha":
		policy = strings.Replace(policy, "script-src 'self'", "script-src 'self' https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/", 1)
		policy = strings.Replace(policy, "connect-src 'self'", "connect-src 'self' https://www.google.com/recaptcha/", 1)
		policy = strings.Replace(policy, "frame-ancestors 'none'", "frame-src https://www.google.com/recaptcha/; frame-ancestors 'none'", 1)
	case "hcaptcha":
		policy = strings.Replace(policy, "script-src 'self'", "script-src 'self' https://hcaptcha.com https://*.hcaptcha.com", 1)
		policy = strings.Replace(policy, "connect-src 'self'", "connect-src 'self' https://hcaptcha.com https://*.hcaptcha.com", 1)
		policy = strings.Replace(policy, "frame-ancestors 'none'", "frame-src https://hcaptcha.com https://*.hcaptcha.com; frame-ancestors 'none'", 1)
	}
	writer.Header().Set("Content-Security-Policy", policy)
}

func verifyContactProviderCaptcha(ctx context.Context, cfg *config.ServerConfig, request *http.Request, response string) (bool, bool) {
	provider := contactCaptchaProvider(cfg, request)
	if provider == "simple" || strings.TrimSpace(response) == "" || cfg == nil {
		return false, false
	}
	endpoint := "https://www.google.com/recaptcha/api/siteverify"
	if provider == "hcaptcha" {
		endpoint = "https://api.hcaptcha.com/siteverify"
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 3 * time.Second,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return verifyContactProviderCaptchaAt(ctx, cfg, request, response, endpoint, client)
}

func verifyContactProviderCaptchaAt(ctx context.Context, cfg *config.ServerConfig, request *http.Request, response, endpoint string, client *http.Client) (bool, bool) {
	if cfg == nil || strings.TrimSpace(response) == "" || client == nil {
		return false, false
	}
	provider := contactCaptchaProvider(cfg, request)
	if provider == "simple" {
		return false, false
	}
	form := url.Values{"secret": {cfg.Server.Pages.Contact.CaptchaSecretKey}, "response": {response}}
	if provider == "recaptcha" && request != nil {
		if ip, ok := requestClientIP(cfg, request); ok {
			form.Set("remoteip", ip.String())
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false, true
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return false, true
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Printf("contact CAPTCHA response close failed: %v", err)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return false, true
	}
	var result struct {
		Success bool `json:"success"`
	}
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 16*1024))
	if decoder.Decode(&result) != nil {
		return false, true
	}
	var extra interface{}
	if decoder.Decode(&extra) != io.EOF {
		return false, true
	}
	return result.Success, false
}

func contactCaptchaResponse(provider string, values url.Values) string {
	for _, field := range []string{"captcha_response", "g-recaptcha-response", "h-captcha-response"} {
		if value := strings.TrimSpace(values.Get(field)); value != "" {
			return value
		}
	}
	return ""
}

func validateContactCaptcha(ctx context.Context, cfg *config.ServerConfig, request *http.Request, store *database.Store, values url.Values, now time.Time) (bool, bool) {
	provider := contactCaptchaProvider(cfg, request)
	response := contactCaptchaResponse(provider, values)
	if response != "" {
		if provider == "simple" {
			return false, false
		}
		return verifyContactProviderCaptcha(ctx, cfg, request, response)
	}
	return consumeStoredContactChallenge(ctx, store, values.Get("captcha_id"), values.Get("captcha_answer"), now), false
}

func contactCaptchaDescriptor(ctx context.Context, cfg *config.ServerConfig, request *http.Request, store *database.Store, lang string) (map[string]interface{}, error) {
	id, question, err := newStoredContactChallenge(ctx, store, lang)
	if err != nil {
		return nil, err
	}
	fallback := map[string]interface{}{"provider": "simple", "captcha_id": id, "question": question}
	provider := contactCaptchaProvider(cfg, request)
	if provider == "simple" {
		return fallback, nil
	}
	return map[string]interface{}{"provider": provider, "site_key": cfg.Server.Pages.Contact.CaptchaSiteKey, "fallback": fallback}, nil
}

func contactClientIP(cfg *config.ServerConfig, request *http.Request) string {
	if request == nil {
		return "unknown"
	}
	if ip, ok := requestClientIP(cfg, request); ok {
		return ip.String()
	}
	return "unknown"
}

func contactAntispamWindow(options config.ContactAntispamConfig) time.Duration {
	window, err := time.ParseDuration(strings.TrimSpace(options.Window))
	if err != nil || window <= 0 {
		return time.Hour
	}
	return window
}

func checkContactRate(cfg *config.ServerConfig, request *http.Request, senderEmail string, now time.Time, count bool) (string, time.Duration) {
	options := contactAntispamOptions(cfg)
	window := contactAntispamWindow(options)
	ip := contactClientIP(cfg, request)
	overlay := contactIsOverlayRequest(request)
	contactSpam.Lock()
	defer contactSpam.Unlock()
	pruneContactSpamLocked(now, window)
	if !overlay && ip != "unknown" {
		if until, ok := contactSpam.banned[ip]; ok {
			if now.Before(until) {
				return "banned", until.Sub(now)
			}
			delete(contactSpam.banned, ip)
		}
	}
	checks := []struct {
		key    string
		limit  int
		reason string
	}{
		{key: "global", limit: options.Global, reason: "rate_global"},
		{key: "email:" + strings.ToLower(strings.TrimSpace(senderEmail)), limit: options.PerEmail, reason: "rate_email"},
	}
	if !overlay && ip != "unknown" {
		checks = append(checks, struct {
			key    string
			limit  int
			reason string
		}{key: "ip:" + ip, limit: options.PerIP, reason: "rate_ip"})
	}
	for _, check := range checks {
		if check.limit <= 0 {
			continue
		}
		used := len(contactSpam.counts[check.key])
		if used >= check.limit {
			oldest := contactSpam.counts[check.key][0]
			return check.reason, window - now.Sub(oldest)
		}
	}
	if count {
		for _, check := range checks {
			if check.limit > 0 {
				if _, exists := contactSpam.counts[check.key]; !exists && len(contactSpam.counts) >= contactCounterLimit {
					for key := range contactSpam.counts {
						if key != "global" {
							delete(contactSpam.counts, key)
							break
						}
					}
				}
				contactSpam.counts[check.key] = append(contactSpam.counts[check.key], now)
			}
		}
	}
	return "", 0
}

func pruneContactSpamLocked(now time.Time, window time.Duration) {
	for key, entries := range contactSpam.counts {
		first := 0
		for first < len(entries) && now.Sub(entries[first]) >= window {
			first++
		}
		if first == len(entries) {
			delete(contactSpam.counts, key)
		} else if first > 0 {
			contactSpam.counts[key] = append([]time.Time(nil), entries[first:]...)
		}
	}
	for key, entries := range contactSpam.strikes {
		first := 0
		for first < len(entries) && now.Sub(entries[first]) >= window {
			first++
		}
		if first == len(entries) {
			delete(contactSpam.strikes, key)
		} else if first > 0 {
			contactSpam.strikes[key] = append([]time.Time(nil), entries[first:]...)
		}
	}
	for key, element := range contactSpam.duplicates {
		entry := element.Value.(contactDuplicateEntry)
		if !now.Before(entry.expires) {
			delete(contactSpam.duplicates, key)
			contactSpam.lru.Remove(element)
		}
	}
	for key, until := range contactSpam.banned {
		if !now.Before(until) {
			delete(contactSpam.banned, key)
		}
	}
}

func recordContactStrike(cfg *config.ServerConfig, request *http.Request, now time.Time) bool {
	options := contactAntispamOptions(cfg)
	if options.Strikes <= 0 || request == nil || contactIsOverlayRequest(request) {
		return false
	}
	ip := contactClientIP(cfg, request)
	if ip == "unknown" {
		return false
	}
	contactSpam.Lock()
	defer contactSpam.Unlock()
	window := contactAntispamWindow(options)
	pruneContactSpamLocked(now, window)
	if _, exists := contactSpam.strikes[ip]; !exists && len(contactSpam.strikes) >= contactCounterLimit {
		for key := range contactSpam.strikes {
			delete(contactSpam.strikes, key)
			break
		}
	}
	if len(contactSpam.strikes[ip]) < options.Strikes {
		contactSpam.strikes[ip] = append(contactSpam.strikes[ip], now)
	}
	if len(contactSpam.strikes[ip]) >= options.Strikes {
		banDuration := time.Duration(options.BanHours) * time.Hour
		if banDuration > 0 {
			if _, exists := contactSpam.banned[ip]; !exists && len(contactSpam.banned) >= contactCounterLimit {
				for key := range contactSpam.banned {
					delete(contactSpam.banned, key)
					break
				}
			}
			contactSpam.banned[ip] = now.Add(banDuration)
			return true
		}
	}
	return false
}

func recordContactBlock(cfg *config.ServerConfig, request *http.Request, reason string, strike bool) {
	if reason == "" {
		return
	}
	ip := contactClientIP(cfg, request)
	if strike {
		recordContactStrike(cfg, request, time.Now())
	}
	log.Printf("contact.spam_blocked reason=%s ip=%s", sanitizeContactLog(reason), sanitizeContactLog(ip))
	if registry := metricsRegistry(); registry != nil {
		registry.RecordContactBlocked(reason)
	}
}

func sanitizeContactLog(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._:-", r) {
			return r
		}
		return -1
	}, value)
}

func normalizedContactDuplicateKey(values url.Values) string {
	parts := make([]string, 0, 3)
	for _, name := range []string{"email", "subject", "message"} {
		value := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(values.Get(name))), " "))
		parts = append(parts, value)
	}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(digest[:])
}

// reserveContactSubmission serializes delivery for one normalized message so
// concurrent confirmations cannot both pass duplicate detection before either
// delivery is recorded.
func reserveContactSubmission(cfg *config.ServerConfig, values url.Values, now time.Time) (bool, func(bool), bool) {
	options := contactAntispamOptions(cfg)
	if options.DuplicateWindowHours <= 0 {
		return false, func(bool) {}, true
	}
	key := normalizedContactDuplicateKey(values)
	window := time.Duration(options.DuplicateWindowHours) * time.Hour
	for {
		contactSpam.Lock()
		pruneContactSpamLocked(now, window)
		if element := contactSpam.duplicates[key]; element != nil {
			contactSpam.lru.MoveToFront(element)
			contactSpam.Unlock()
			return true, nil, true
		}
		if pending := contactSpam.pending[key]; pending != nil {
			contactSpam.Unlock()
			<-pending
			now = time.Now()
			continue
		}
		if len(contactSpam.pending) >= contactDuplicateLimit {
			contactSpam.Unlock()
			return false, nil, false
		}
		pending := make(chan struct{})
		contactSpam.pending[key] = pending
		contactSpam.Unlock()

		var once sync.Once
		finish := func(delivered bool) {
			once.Do(func() {
				contactSpam.Lock()
				if contactSpam.pending[key] == pending {
					delete(contactSpam.pending, key)
					if delivered {
						rememberContactSubmissionLocked(key, time.Now(), window)
					}
					close(pending)
				}
				contactSpam.Unlock()
			})
		}
		return false, finish, true
	}
}

func rememberContactSubmissionLocked(key string, now time.Time, window time.Duration) {
	if element := contactSpam.duplicates[key]; element != nil {
		contactSpam.lru.MoveToFront(element)
		element.Value = contactDuplicateEntry{key: key, expires: now.Add(window)}
		return
	}
	element := contactSpam.lru.PushFront(contactDuplicateEntry{key: key, expires: now.Add(window)})
	contactSpam.duplicates[key] = element
	for contactSpam.lru.Len() > contactDuplicateLimit {
		last := contactSpam.lru.Back()
		entry := last.Value.(contactDuplicateEntry)
		delete(contactSpam.duplicates, entry.key)
		contactSpam.lru.Remove(last)
	}
}

func contactTextHasMarkup(value string) bool {
	decoded := value
	for i := 0; i < 2; i++ {
		decoded = htmlUnescape(decoded)
	}
	return contactMarkupTag.MatchString(decoded) || contactBBCode.MatchString(decoded) || contactEntity.MatchString(value)
}

func htmlUnescape(value string) string {
	return html.UnescapeString(value)
}

func hasUnsafeContactUnicode(value string) bool {
	if !utf8.ValidString(value) {
		return true
	}
	for _, char := range value {
		if char == '\u200b' || char == '\u200c' || char == '\u200d' || char == '\u2060' || char == '\ufeff' || char >= '\u202a' && char <= '\u202e' || char >= '\u2066' && char <= '\u2069' {
			return true
		}
	}
	return false
}

func singleContactEmail(value string) bool {
	if strings.ContainsAny(value, ",;<>\r\n") {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value
}

func contactBlockedValue(cfg *config.ServerConfig, values url.Values) bool {
	options := contactAntispamOptions(cfg)
	for _, blocked := range options.BlockedWords {
		blocked = strings.TrimSpace(blocked)
		if blocked == "" {
			continue
		}
		for field, entries := range values {
			if field == "email" || field == "type" || field == "csrf_token" || field == "form_token" || field == "captcha_id" || field == "captcha_answer" || field == "captcha_response" || field == "g-recaptcha-response" || field == "h-captcha-response" || field == "review_token" || field == "confirmed" || field == "step" || field == "website" {
				continue
			}
			for _, entry := range entries {
				if strings.Contains(strings.ToLower(entry), strings.ToLower(blocked)) {
					return true
				}
			}
		}
	}
	_, email, _ := strings.Cut(strings.ToLower(strings.TrimSpace(values.Get("email"))), "@")
	for _, blocked := range options.BlockedEmailDomains {
		blocked = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(blocked), "@"))
		if blocked != "" && email == blocked {
			return true
		}
	}
	return false
}

func contactReviewTokenDurations(cfg *config.ServerConfig) (time.Duration, time.Duration) {
	options := contactAntispamOptions(cfg)
	minAge := time.Duration(options.ReviewMinSeconds) * time.Second
	maxAge := time.Duration(options.ReviewMaxSeconds) * time.Second
	return minAge, maxAge
}

func contactFormTokenDurations(cfg *config.ServerConfig) (time.Duration, time.Duration) {
	options := contactAntispamOptions(cfg)
	return time.Duration(options.MinFillSeconds) * time.Second, time.Duration(options.MaxAgeSeconds) * time.Second
}

func contactURLHostAllowed(cfg *config.ServerConfig, request *http.Request, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	if request != nil && strings.EqualFold(host, request.Host) {
		return true
	}
	if contactIsOverlayRequest(request) && request != nil && strings.EqualFold(host, request.Host) {
		return true
	}
	public, err := url.Parse(BuildURL(request, "/"))
	if err == nil && strings.EqualFold(host, strings.ToLower(public.Hostname())) {
		return true
	}
	for _, candidate := range configuredDomains() {
		if strings.EqualFold(host, strings.TrimSuffix(strings.ToLower(candidate), ".")) {
			return true
		}
	}
	return false
}

func contactLinkHosts(value string) []string {
	matches := contactURLPattern.FindAllStringIndex(value, -1)
	hosts := make([]string, 0, len(matches))
	for _, indexes := range matches {
		if indexes[0] > 0 {
			previous, _ := utf8.DecodeLastRuneInString(value[:indexes[0]])
			if previous == '@' || unicode.IsLetter(previous) || unicode.IsDigit(previous) || previous == '-' || previous == '_' {
				continue
			}
		}
		match := value[indexes[0]:indexes[1]]
		match = strings.TrimRight(match, ".,;:!?)]}")
		if strings.HasPrefix(strings.ToLower(match), "www.") {
			match = "https://" + match
		} else if !strings.Contains(match, "://") {
			match = "https://" + match
		}
		parsed, err := url.Parse(match)
		if err == nil && parsed.Hostname() != "" {
			hosts = append(hosts, parsed.Hostname())
		}
	}
	return hosts
}

func contactReportedRouteExists(request *http.Request, reported string) bool {
	parsed, err := url.Parse(reported)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil {
		return false
	}
	path := parsed.Path
	if path == "" || path == "/" || path == "/api" || strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/server/contact") {
		return false
	}
	if request == nil {
		return false
	}
	routeContext := chi.RouteContext(request.Context())
	if routeContext == nil || routeContext.Routes == nil {
		return false
	}
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		candidate := chi.NewRouteContext()
		if routeContext.Routes.Match(candidate, method, path) {
			if strings.HasPrefix(path, "/static/") {
				file, err := staticFS.Open("static/" + strings.TrimPrefix(path, "/static/"))
				if err != nil {
					return false
				}
				_ = file.Close()
			}
			return true
		}
	}
	return false
}

func newStoredContactChallenge(ctx context.Context, store *database.Store, lang string) (string, string, error) {
	if store == nil {
		return "", "", errors.New("captcha challenge storage is unavailable")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	left := int(raw[0]%20) + 1
	right := int(raw[1]%20) + 1
	operation := "+"
	answer := left + right
	phraseKey := "captcha.add"
	if raw[2]&1 == 1 {
		if right > left {
			left, right = right, left
		}
		operation = "−"
		answer = left - right
		phraseKey = "captcha.subtract"
	}
	id := base64.RawURLEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(strconv.Itoa(answer)))
	if err := store.CreateCaptchaChallenge(ctx, id, hex.EncodeToString(digest[:]), time.Now().Add(10*time.Minute)); err != nil {
		return "", "", err
	}
	question := strings.NewReplacer("{a}", strconv.Itoa(left), "{b}", strconv.Itoa(right), "{op}", operation).Replace(i18n.Translate(lang, phraseKey))
	return id, question, nil
}

func consumeStoredContactChallenge(ctx context.Context, store *database.Store, id, answer string, now time.Time) bool {
	if store == nil || strings.TrimSpace(id) == "" {
		return false
	}
	stored, err := store.ConsumeCaptchaChallenge(ctx, id, now)
	if err != nil {
		return false
	}
	provided := sha256.Sum256([]byte(strings.TrimSpace(answer)))
	storedBytes, err := hex.DecodeString(stored)
	if err != nil || len(storedBytes) != len(provided) {
		return false
	}
	return subtle.ConstantTimeCompare(provided[:], storedBytes) == 1
}
