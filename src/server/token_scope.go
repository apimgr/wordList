package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
)

func tokenScopeMiddleware(cfg *config.ServerConfig, store *database.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isAPIScopePath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			if isMCPTransportPath(r.URL.Path) && r.Context().Value(mcpDispatchContextKey{}) != true {
				next.ServeHTTP(w, r)
				return
			}
			if tokenScopeForRequest(r, cfg, store) != "read" || !isWriteMethod(r.Method) {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			writeAPIErrorCode(w, http.StatusForbidden, "FORBIDDEN", "token does not have sufficient scope")
		})
	}
}

func tokenScopeForRequest(r *http.Request, cfg *config.ServerConfig, store *database.Store) string {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	if cfg != nil && cfg.Secrets.OperatorTokenValid() {
		provided := sha256.Sum256([]byte(parts[1]))
		expected := sha256.Sum256([]byte(cfg.Secrets.Server.Token))
		if subtle.ConstantTimeCompare(provided[:], expected[:]) == 1 {
			return "global"
		}
	}
	if store == nil {
		return ""
	}
	token, err := store.AuthenticateToken(r.Context(), parts[1])
	if err != nil {
		return ""
	}
	if token.Kind == "primary" {
		return "global"
	}
	return token.Scope
}

func isAPIScopePath(path string) bool {
	return strings.HasPrefix(path, "/api/") || path == "/mcp"
}

func isMCPTransportPath(path string) bool {
	return strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/mcp") || path == "/api/mcp" || path == "/mcp"
}

func isWriteMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}
