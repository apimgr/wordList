package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
)

type allowlistedContextKey struct{}

func IsAllowlisted(ctx context.Context) bool {
	allowlisted, _ := ctx.Value(allowlistedContextKey{}).(bool)
	return allowlisted
}

func allowlistMiddleware(cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if cfg != nil {
				if address, ok := requestClientIP(cfg, request); ok && ipMatchesEntries(address, cfg.Server.Security.Allowlist) {
					request = request.WithContext(context.WithValue(request.Context(), allowlistedContextKey{}, true))
				}
			}
			next.ServeHTTP(writer, request)
		})
	}
}

func blockedIPMiddleware(cfg *config.ServerConfig, stores ...*database.Store) func(http.Handler) http.Handler {
	var store *database.Store
	if len(stores) > 0 {
		store = stores[0]
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if cfg != nil && !IsAllowlisted(request.Context()) {
				if address, ok := requestClientIP(cfg, request); ok {
					if store != nil {
						block, err := store.ActiveIPBlock(request.Context(), address.String(), time.Now().UTC())
						if err == nil {
							duration := "temporary"
							if block.ExpiresAt != nil {
								duration = block.ExpiresAt.Sub(time.Now().UTC()).Round(time.Second).String()
							}
							recordSecurityAudit(request, "security.ip_blocked", map[string]any{"ip": address.String(), "duration": duration}, block.Reason)
							writePolicyDenied(writer, request)
							return
						}
						if !errors.Is(err, database.ErrIPBlockNotFound) {
							if !isHealthRequest(request.URL.Path) {
								if strings.HasPrefix(request.URL.Path, "/api") || request.URL.Path == "/mcp" {
									writeAPIErrorKey(writer, request, http.StatusServiceUnavailable, "errors.ip_blocklist_unavailable", nil)
								} else {
									writeTextErrorKey(writer, request, http.StatusServiceUnavailable, "errors.ip_blocklist_unavailable")
								}
								return
							}
						}
					}
					if entry, matched := matchingIPEntry(address, cfg.Server.Security.BlockedIPs); matched {
						reason := entry.Description
						if reason == "" {
							reason = "IP matched configured blocklist"
						}
						recordSecurityAudit(request, "security.ip_blocked", map[string]any{"ip": address.String(), "duration": "permanent"}, reason)
						writePolicyDenied(writer, request)
						return
					}
				}
			}
			next.ServeHTTP(writer, request)
		})
	}
}

func ipMatchesEntries(address netip.Addr, entries []config.IPListEntry) bool {
	_, matched := matchingIPEntry(address, entries)
	return matched
}

func matchingIPEntry(address netip.Addr, entries []config.IPListEntry) (config.IPListEntry, bool) {
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry.CIDR)
		if err != nil {
			if ip, ipErr := netip.ParseAddr(entry.CIDR); ipErr == nil {
				prefix = netip.PrefixFrom(ip, ip.BitLen())
			} else {
				continue
			}
		}
		if prefix.Contains(address) {
			return entry, true
		}
	}
	return config.IPListEntry{}, false
}

func writePolicyDenied(writer http.ResponseWriter, request *http.Request) {
	message := i18n.Translate(i18n.LanguageFromRequest(request), "errors.forbidden")
	if strings.HasPrefix(request.URL.Path, "/api") || request.URL.Path == "/mcp" {
		writeAPIError(writer, http.StatusForbidden, message)
		return
	}
	http.Error(writer, message, http.StatusForbidden)
}
