package server

import (
	"net/http"
	"strings"

	"github.com/apimgr/wordList/src/config"
	"github.com/go-chi/chi/v5"
)

func registerMetricsRoutes(router chi.Router, cfg *config.ServerConfig, handlers MetricsHandlers) {
	apiVersion := cfg.Server.APIVersion
	if apiVersion != "v1" && apiVersion != "v2" {
		apiVersion = "v1"
	}
	apiPrefix := "/api/" + apiVersion
	router.Get("/server/metrics", handlers.Prometheus.ServeHTTP)
	router.Get("/server/metrics/prometheus", handlers.Prometheus.ServeHTTP)
	router.Get("/server/metrics/grafana", handlers.Grafana.ServeHTTP)
	router.Get("/server/metrics/loki", handlers.Loki.ServeHTTP)
	router.Get(apiPrefix+"/server/metrics", handlers.Prometheus.ServeHTTP)
	router.Get(apiPrefix+"/server/metrics/loki", handlers.Loki.ServeHTTP)
	router.Get("/api/metrics", handlers.Prometheus.ServeHTTP)
	router.Get("/api/metrics/loki", handlers.Loki.ServeHTTP)

	root := func(service string) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			if !cfg.Server.Metrics.Root.Enabled {
				http.NotFound(writer, request)
				return
			}
			handlers.Handler(service).ServeHTTP(writer, request)
		}
	}
	router.Get("/metrics", root("prometheus"))
	router.Get("/metrics/loki", root("loki"))
	router.Get("/server/metrics/{service}", func(writer http.ResponseWriter, request *http.Request) {
		handlers.Handler(strings.TrimSpace(chi.URLParam(request, "service"))).ServeHTTP(writer, request)
	})
	router.Get(apiPrefix+"/server/metrics/{service}", func(writer http.ResponseWriter, request *http.Request) {
		handlers.Handler(strings.TrimSpace(chi.URLParam(request, "service"))).ServeHTTP(writer, request)
	})
	router.Get("/api/metrics/{service}", func(writer http.ResponseWriter, request *http.Request) {
		handlers.Handler(strings.TrimSpace(chi.URLParam(request, "service"))).ServeHTTP(writer, request)
	})
	router.Get("/metrics/{service}", func(writer http.ResponseWriter, request *http.Request) {
		if !cfg.Server.Metrics.Root.Enabled {
			http.NotFound(writer, request)
			return
		}
		handlers.Handler(strings.TrimSpace(chi.URLParam(request, "service"))).ServeHTTP(writer, request)
	})
}
