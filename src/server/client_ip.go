package server

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/apimgr/wordList/src/config"
)

var clientIPHeaderOrder = []string{
	"X-Forwarded-For", "Forwarded", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP",
}

type resolvedClientIPContextKey struct{}

func clientIPMiddleware(cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if ip, ok := resolveClientIP(cfg, r); ok {
				r = r.WithContext(context.WithValue(r.Context(), resolvedClientIPContextKey{}, ip))
			}
			next.ServeHTTP(w, r)
		})
	}
}

func requestClientIP(cfg *config.ServerConfig, r *http.Request) (netip.Addr, bool) {
	if r != nil {
		if ip, ok := r.Context().Value(resolvedClientIPContextKey{}).(netip.Addr); ok && ip.IsValid() {
			return ip, true
		}
		return resolveClientIP(cfg, r)
	}
	return netip.Addr{}, false
}

func resolveClientIP(cfg *config.ServerConfig, r *http.Request) (netip.Addr, bool) {
	peer, peerOK := remoteAddr(r.RemoteAddr)
	if !peerOK {
		return netip.Addr{}, false
	}
	if cfg == nil {
		return peer, true
	}
	unlockConfig := requestConfigReadLock(cfg, r)
	header := strings.TrimSpace(cfg.Server.TrustedProxies.ClientIPHeader)
	unlockConfig()
	auto := header == "" || strings.EqualFold(header, "auto")
	hasHeader := false
	if auto {
		for _, candidate := range clientIPHeaderOrder {
			if len(r.Header.Values(candidate)) > 0 {
				hasHeader = true
				break
			}
		}
	} else {
		hasHeader = len(r.Header.Values(header)) > 0
	}
	if !hasHeader || !isTrustedProxy(cfg, r) {
		return peer, true
	}
	if auto {
		for _, candidate := range clientIPHeaderOrder {
			values := r.Header.Values(candidate)
			if len(values) == 0 {
				continue
			}
			if candidate == "X-Forwarded-For" || candidate == "Forwarded" {
				chain := values
				if candidate == "Forwarded" {
					chain = forwardedForValues(values)
				}
				if resolved, ok := resolveProxyChain(cfg, r, peer, chain); ok {
					return resolved, true
				}
				continue
			}
			if len(values) == 1 {
				if ip, ok := parseClientIPHop(values[0]); ok {
					return ip, true
				}
			}
		}
		return peer, true
	}
	values := r.Header.Values(header)
	if len(values) == 0 {
		return peer, true
	}
	if strings.EqualFold(header, "X-Forwarded-For") || strings.EqualFold(header, "Forwarded") {
		chain := values
		if strings.EqualFold(header, "Forwarded") {
			chain = forwardedForValues(values)
		}
		if resolved, ok := resolveProxyChain(cfg, r, peer, chain); ok {
			return resolved, true
		}
		return peer, true
	}
	if len(values) == 1 {
		if ip, ok := parseClientIPHop(values[0]); ok {
			return ip, true
		}
	}
	return peer, true
}

func resolveProxyChain(cfg *config.ServerConfig, request *http.Request, peer netip.Addr, values []string) (netip.Addr, bool) {
	hops := make([]string, 0, len(values))
	for _, value := range values {
		hops = append(hops, splitHeaderValues(value)...)
	}
	if len(hops) > 32 {
		hops = hops[len(hops)-32:]
	}
	nearest := peer
	resolvedHop := false
	for index := len(hops) - 1; index >= 0; index-- {
		ip, ok := parseClientIPHop(hops[index])
		if !ok {
			return nearest, resolvedHop
		}
		resolvedHop = true
		nearest = ip
		proxyRequest := request.Clone(request.Context())
		proxyRequest.RemoteAddr = net.JoinHostPort(ip.String(), "0")
		if !isTrustedProxy(cfg, proxyRequest) {
			return ip, true
		}
	}
	return nearest, resolvedHop
}

func parseClientIPHop(value string) (netip.Addr, bool) {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		if decoded, err := strconv.Unquote(value); err == nil {
			value = decoded
		}
	}
	if value == "" || strings.EqualFold(value, "unknown") || strings.HasPrefix(value, "_") {
		return netip.Addr{}, false
	}
	if addr, ok := remoteAddr(value); ok {
		return addr, true
	}
	return netip.Addr{}, false
}

func forwardedForValues(values []string) []string {
	var hops []string
	for _, value := range values {
		for _, element := range splitHeaderValues(value) {
			found := false
			for _, part := range splitHeaderSemicolons(element) {
				key, val, ok := strings.Cut(strings.TrimSpace(part), "=")
				if ok && strings.EqualFold(strings.TrimSpace(key), "for") {
					hops = append(hops, strings.TrimSpace(val))
					found = true
					break
				}
			}
			if !found {
				hops = append(hops, "unknown")
			}
		}
	}
	return hops
}

func splitHeaderSemicolons(value string) []string {
	var parts []string
	start, quoted, escaped := 0, false, false
	for index, char := range value {
		if escaped {
			escaped = false
			continue
		}
		if quoted && char == '\\' {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
		} else if char == ';' && !quoted {
			parts = append(parts, value[start:index])
			start = index + 1
		}
	}
	return append(parts, value[start:])
}

func splitHeaderValues(value string) []string {
	var parts []string
	start, quoted, escaped := 0, false, false
	for index, char := range value {
		if escaped {
			escaped = false
			continue
		}
		if quoted && char == '\\' {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
		} else if char == ',' && !quoted {
			parts = append(parts, strings.TrimSpace(value[start:index]))
			start = index + 1
		}
	}
	return append(parts, strings.TrimSpace(value[start:]))
}
