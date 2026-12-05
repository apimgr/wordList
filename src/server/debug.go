package server

import (
	"crypto/subtle"
	"encoding/json"
	"expvar"
	"net/http"
	"net/http/pprof"
	"runtime"
	"strings"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/mode"
	"github.com/go-chi/chi/v5"
)

func debugRouter(cfg *config.ServerConfig, store *database.Store, routes chi.Routes) http.Handler {
	r := chi.NewRouter()
	r.Use(operatorDebugAuth(cfg, store))
	if cfg.Server.Debug.Pprof {
		r.Get("/pprof", pprof.Index)
		r.Get("/pprof/cmdline", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("wordList\n"))
		})
		for _, profile := range []string{"allocs", "block", "goroutine", "heap", "mutex", "threadcreate"} {
			r.Get("/pprof/"+profile, pprof.Handler(profile).ServeHTTP)
		}
		r.Get("/pprof/profile", pprof.Profile)
		r.Get("/pprof/symbol", pprof.Symbol)
		r.Post("/pprof/symbol", pprof.Symbol)
		r.Get("/pprof/trace", pprof.Trace)
	}
	if cfg.Server.Debug.RuntimeEndpoints {
		r.Get("/vars", debugVarsHandler)
		r.Get("/memory", debugMemoryHandler)
		r.Get("/goroutines", func(w http.ResponseWriter, request *http.Request) {
			debugJSON(map[string]any{"count": runtime.NumGoroutine()}).ServeHTTP(w, request)
		})
	}
	r.Get("/components", func(w http.ResponseWriter, request *http.Request) { componentGalleryHandlerWithConfig(w, request, cfg) })
	r.Get("/config", debugConfigHandler(cfg))
	r.Get("/routes", debugRoutesHandler(routes))
	r.Get("/cache", func(w http.ResponseWriter, request *http.Request) {
		http.Error(w, i18n.Translate(i18n.LanguageFromRequest(request), "errors.cache_unavailable"), http.StatusServiceUnavailable)
	})
	r.Get("/db", debugDatabaseHandler(store))
	r.Get("/scheduler", debugSchedulerHandler(store))
	r.Get("/error500", func(w http.ResponseWriter, req *http.Request) {
		pageError(w, cfg, req, http.StatusInternalServerError, "error.internal")
	})
	return r
}

func debugVarsHandler(w http.ResponseWriter, r *http.Request) {
	values := make(map[string]json.RawMessage)
	expvar.Do(func(key expvar.KeyValue) {
		if key.Key == "cmdline" {
			return
		}
		value := []byte(key.Value.String())
		if !json.Valid(value) {
			value, _ = json.Marshal(string(value))
		}
		values[key.Key] = value
	})
	writeDebugJSON(w, r, values)
}

func operatorDebugAuth(cfg *config.ServerConfig, store *database.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authorization := strings.Fields(r.Header.Get("Authorization"))
			if len(authorization) != 2 || !strings.EqualFold(authorization[0], "Bearer") {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeTokenAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", i18n.Translate(i18n.LanguageFromRequest(r), "errors.unauthorized"))
				return
			}
			provided := authorization[1]
			expected := ""
			if cfg != nil && cfg.Secrets.OperatorTokenValid() {
				expected = cfg.Secrets.Server.Token
			}
			if expected != "" && len(provided) == len(expected) && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1 {
				next.ServeHTTP(w, r)
				return
			}
			if store != nil {
				if _, err := store.AuthenticateToken(r.Context(), provided); err == nil {
					writeTokenAPIError(w, http.StatusForbidden, "FORBIDDEN", i18n.Translate(i18n.LanguageFromRequest(r), "errors.forbidden"))
					return
				}
			}
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeTokenAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", i18n.Translate(i18n.LanguageFromRequest(r), "errors.unauthorized"))
		})
	}
}

func debugConfigHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		unlockConfig := requestConfigReadLock(cfg, r)
		defer unlockConfig()
		writeDebugJSON(w, r, map[string]any{
			"mode": mode.GetAppMode(), "address": cfg.Server.Address, "port": cfg.Server.Port,
			"baseurl": cfg.Server.BaseURL,
		})
	}
}

func debugRoutesHandler(routes chi.Routes) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var registered []string
		_ = chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
			registered = append(registered, method+" "+route)
			return nil
		})
		writeDebugJSON(w, r, registered)
	}
}

func debugDatabaseHandler(store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil || store.ReadDB() == nil {
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.database_unavailable"), http.StatusServiceUnavailable)
			return
		}
		writeDebugJSON(w, r, store.ReadDB().Stats())
	}
}

func debugSchedulerHandler(store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if store == nil {
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.scheduler_unavailable"), http.StatusServiceUnavailable)
			return
		}
		tasks, err := store.SchedulerTasks()
		if err != nil {
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.scheduler_unavailable"), http.StatusServiceUnavailable)
			return
		}
		writeDebugJSON(w, r, map[string]any{"tasks": tasks})
	}
}

func debugMemoryHandler(w http.ResponseWriter, r *http.Request) {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	writeDebugJSON(w, r, map[string]any{
		"alloc_bytes": stats.Alloc, "total_alloc_bytes": stats.TotalAlloc,
		"sys_bytes": stats.Sys, "heap_alloc_bytes": stats.HeapAlloc,
		"heap_objects": stats.HeapObjects, "num_gc": stats.NumGC,
		"goroutines": runtime.NumGoroutine(), "go_version": runtime.Version(),
	})
}

func debugJSON(value any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { writeDebugJSON(w, r, value) }
}

func writeDebugJSON(w http.ResponseWriter, r *http.Request, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "errors.diagnostics_encode_failed"), http.StatusInternalServerError)
	}
}
