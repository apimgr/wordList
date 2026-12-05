package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
)

type SecurityAlert struct {
	Event   string
	IP      string
	Details string
}

var securityAlertState struct {
	sync.RWMutex
	send func(SecurityAlert)
}

// SetSecurityAlertSender installs the process-owned operator alert delivery hook.
func SetSecurityAlertSender(sender func(SecurityAlert)) {
	securityAlertState.Lock()
	securityAlertState.send = sender
	securityAlertState.Unlock()
}

func sendSecurityAlert(alert SecurityAlert) {
	securityAlertState.RLock()
	sender := securityAlertState.send
	securityAlertState.RUnlock()
	if sender != nil {
		sender(alert)
	}
}

func claimAbuseAlert(mu *sync.Mutex, alerted map[string]time.Time, key string, now time.Time, cooldown time.Duration) bool {
	mu.Lock()
	defer mu.Unlock()
	if previous, exists := alerted[key]; exists && now.Sub(previous) < cooldown {
		return false
	}
	if len(alerted) >= 10000 {
		for candidate, timestamp := range alerted {
			if now.Sub(timestamp) >= cooldown {
				delete(alerted, candidate)
			}
		}
		if len(alerted) >= 10000 {
			return false
		}
	}
	alerted[key] = now
	return true
}

func detectAPIAbuse(ctx context.Context, store *database.Store, request *http.Request, identity, class string, classSettings config.RateLimitClassConfig, abuse config.AbuseDetectionConfig, now time.Time, mu *sync.Mutex, alerted map[string]time.Time) error {
	if abuse.RequestFlood.Multiplier <= 0 || classSettings.Requests <= 0 {
		return nil
	}
	tokenID := strings.TrimPrefix(identity, "token:")
	if tokenID == identity || tokenID == "" {
		return nil
	}
	count, _, err := store.IncrementRateLimit(ctx, "abuse:token:"+tokenID+":"+class, now.Unix(), 60)
	if err != nil {
		return err
	}
	threshold := int64(abuse.RequestFlood.Multiplier) * int64(classSettings.Requests)
	if count <= threshold || !claimAbuseAlert(mu, alerted, "api:"+tokenID+":"+class, now, time.Minute) {
		return nil
	}
	details := fmt.Sprintf("token-scoped %s requests=%d threshold=%d within 60s", class, count, threshold)
	recordSecurityAudit(request, "abuse.api_abuse", map[string]any{"token_id": tokenID, "endpoint": request.URL.Path, "class": class, "count": count, "limit": threshold, "window": "60s"}, "token exceeded the API-abuse threshold")
	if abuse.AutoAlert {
		sendSecurityAlert(SecurityAlert{Event: "API abuse detected", IP: requestIPForAudit(request), Details: details})
	}
	return nil
}

func detectRequestFlood(ctx context.Context, cfg *config.ServerConfig, store *database.Store, request *http.Request, class string, classSettings config.RateLimitClassConfig, settings config.RateLimitConfig, abuse config.AbuseDetectionConfig, now time.Time, mu *sync.Mutex, alerted map[string]time.Time) error {
	if abuse.RequestFlood.Multiplier <= 0 || abuse.RequestFlood.WindowDuration <= 0 {
		return nil
	}
	address, ok := requestClientIP(cfg, request)
	if !ok {
		return nil
	}
	ip := address.Unmap().String()
	window := int64((abuse.RequestFlood.WindowDuration + time.Second - 1) / time.Second)
	classCount, _, err := store.IncrementRateLimit(ctx, "abuse:flood:"+ip+":"+class, now.Unix(), window)
	if err != nil {
		return err
	}
	globalCount, _, err := store.IncrementRateLimit(ctx, "abuse:flood:"+ip+":global", now.Unix(), window)
	if err != nil {
		return err
	}
	classLimit := int64(abuse.RequestFlood.Multiplier) * int64(classSettings.Requests)
	globalLimit := int64(abuse.RequestFlood.Multiplier) * int64(settings.GlobalBurst)
	floodClass := classSettings.Requests > 0 && classCount > classLimit
	floodGlobal := settings.GlobalBurst > 0 && globalCount > globalLimit
	if !floodClass && !floodGlobal {
		return nil
	}
	alertKey := "flood:" + ip
	if !claimAbuseAlert(mu, alerted, alertKey, now, abuse.RequestFlood.WindowDuration) {
		return nil
	}
	limit, count, scope := classLimit, classCount, class
	if floodGlobal && (!floodClass || globalCount > classCount) {
		limit, count, scope = globalLimit, globalCount, "global"
	}
	details := fmt.Sprintf("IP %s exceeded %s request threshold: count=%d limit=%d window=%s", ip, scope, count, limit, abuse.RequestFlood.WindowDuration)
	recordSecurityAudit(request, "abuse.request_flood", map[string]any{"ip": ip, "class": scope, "count": count, "limit": limit, "window": abuse.RequestFlood.WindowDuration.String()}, "IP exceeded the request-flood threshold")
	if abuse.AutoBlockIP {
		block, err := store.AddTemporaryIPBlock(ctx, ip, "request flood", now, now.Add(abuse.RequestFlood.BlockDurationValue))
		if err != nil {
			return err
		}
		duration := abuse.RequestFlood.BlockDuration
		if block.ExpiresAt != nil {
			duration = block.ExpiresAt.Sub(now).Round(time.Second).String()
		}
		recordSecurityAudit(request, "security.ip_blocked", map[string]any{"ip": ip, "duration": duration, "offense_count": block.OffenseCount}, block.Reason)
	}
	if abuse.AutoAlert {
		sendSecurityAlert(SecurityAlert{Event: "Request flood detected", IP: ip, Details: strings.ReplaceAll(details, "\n", " ")})
	}
	return nil
}
