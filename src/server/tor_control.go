package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/paths"
	"github.com/apimgr/wordList/src/tor"
	"github.com/go-chi/chi/v5"
)

var vanitySearchState struct {
	sync.Once
	search *tor.VanitySearch
}

func serverVanitySearch() *tor.VanitySearch {
	vanitySearchState.Do(func() { vanitySearchState.search = tor.NewVanitySearch(paths.DataDir()) })
	return vanitySearchState.search
}

func registerTorControlRoutes(router chi.Router, cfg *config.ServerConfig) {
	router.Get("/server/tor/status", torOperator(cfg, torLoopback(torStatusHandler())))
	router.Post("/server/tor/validate", torOperator(cfg, torLoopback(torValidateHandler(cfg))))
	router.Post("/server/tor/restart", torOperator(cfg, torLoopback(torRestartHandler())))
	router.Post("/server/tor/regenerate", torOperator(cfg, torLoopback(torRegenerateHandler())))
	router.Post("/server/tor/vanity/start", torOperator(cfg, torLoopback(torVanityStartHandler())))
	router.Post("/server/tor/vanity/stop", torOperator(cfg, torLoopback(torVanityStopHandler())))
	router.Post("/server/tor/vanity/apply", torOperator(cfg, torLoopback(torVanityApplyHandler())))
	router.Post("/server/tor/import-keys", torOperator(cfg, torLoopback(torImportKeysHandler())))
}

func torOperator(cfg *config.ServerConfig, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if cfg == nil || !cfg.Secrets.OperatorTokenValid() || len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			http.NotFound(w, r)
			return
		}
		provided := []byte(parts[1])
		expected := []byte(cfg.Secrets.Server.Token)
		if len(provided) != len(expected) || subtle.ConstantTimeCompare(provided, expected) != 1 {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

func torLoopback(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		address, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
		if err != nil {
			address = strings.TrimSpace(r.RemoteAddr)
		}
		ip, err := netip.ParseAddr(strings.Trim(address, "[]"))
		if err != nil || !ip.IsLoopback() {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

func torStatusHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		var snapshot tor.Snapshot
		if manager := torManager(); manager != nil {
			snapshot = manager.Snapshot()
		} else {
			snapshot = tor.Snapshot{State: "disabled", Status: "disabled"}
		}
		vanity := serverVanitySearch().Snapshot()
		data := map[string]interface{}{
			"running": snapshot.Running, "version": snapshot.Version,
			"bootstrap_percent": snapshot.BootstrapPercent, "circuit_established": snapshot.CircuitEstablished,
			"vanity": vanity,
		}
		if snapshot.PID > 0 {
			data["pid"] = snapshot.PID
		}
		if address := torAddress(snapshot); address != "" {
			data["onion_address"] = address
		}
		jsonResponse(w, data)
	}
}

func torAddress(snapshot tor.Snapshot) string {
	if snapshot.Hostname != "" {
		return snapshot.Hostname
	}
	return ""
}

func torValidateHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings := cfg.Server.Tor
		language := i18n.LanguageFromRequest(r)
		var fields []map[string]string
		if settings.MaxCircuits < 1 || settings.MaxCircuits > 128 {
			fields = append(fields, map[string]string{"field": "max_circuits", "message": i18n.TranslateFormat(language, "error.range", map[string]string{"minimum": "1", "maximum": "128"})})
		}
		if settings.VirtualPort < 1 || settings.VirtualPort > 65535 {
			fields = append(fields, map[string]string{"field": "virtual_port", "message": i18n.TranslateFormat(language, "error.range", map[string]string{"minimum": "1", "maximum": "65535"})})
		}
		if settings.MaxStreamsPerCircuit < 10 || settings.MaxStreamsPerCircuit > 500 {
			fields = append(fields, map[string]string{"field": "max_streams_per_circuit", "message": i18n.TranslateFormat(language, "error.range", map[string]string{"minimum": "10", "maximum": "500"})})
		}
		jsonResponse(w, map[string]interface{}{"valid": len(fields) == 0, "errors": fields})
	}
}

func torRestartHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		manager := torManager()
		if manager == nil || !manager.Snapshot().Enabled {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", "Tor manager is unavailable")
			return
		}
		if err := manager.Restart(); err != nil {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", err.Error())
			return
		}
		snapshot, err := waitTorManager(w, r, manager)
		if err != nil {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", err.Error())
			return
		}
		jsonResponse(w, map[string]interface{}{"restarted": true, "onion_address": snapshot.Hostname})
	}
}

func torRegenerateHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Confirm bool `json:"confirm"`
		}
		if !decodeTorControlBody(w, r, &request) {
			return
		}
		if !request.Confirm {
			writeAPIErrorCode(w, http.StatusBadRequest, "VALIDATION_FAILED", "confirm must be true")
			return
		}
		manager := torManager()
		if manager == nil || !manager.Snapshot().Enabled {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", "Tor manager is unavailable")
			return
		}
		previous := manager.OnionAddress()
		if err := manager.RegenerateAddress(); err != nil {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", err.Error())
			return
		}
		snapshot, err := waitTorManager(w, r, manager)
		if err != nil {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", err.Error())
			return
		}
		recordTorAddressRegenerated(r, previous, snapshot.Hostname)
		jsonResponse(w, map[string]interface{}{"onion_address": snapshot.Hostname, "previous_address": previous})
	}
}

func torVanityStartHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Prefix  string `json:"prefix"`
			Workers int    `json:"workers"`
		}
		if !decodeTorControlBody(w, r, &request) {
			return
		}
		if err := serverVanitySearch().Start(request.Prefix, request.Workers); err != nil {
			status, code := http.StatusBadRequest, "VALIDATION_FAILED"
			var details map[string]interface{}
			if strings.Contains(err.Error(), "already running") {
				status, code = http.StatusConflict, "CONFLICT"
				details = map[string]interface{}{"prefix": serverVanitySearch().Snapshot().Prefix}
			}
			writeTorControlError(w, status, code, err.Error(), details)
			return
		}
		snapshot := serverVanitySearch().Snapshot()
		w.WriteHeader(http.StatusAccepted)
		jsonResponse(w, map[string]interface{}{"state": snapshot.State, "prefix": snapshot.Prefix, "workers": snapshot.Workers})
	}
}

func torVanityStopHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		stopped := serverVanitySearch().Stop()
		candidates, err := serverVanitySearch().Candidates()
		if err != nil {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", err.Error())
			return
		}
		jsonResponse(w, map[string]interface{}{"stopped": stopped, "candidates": candidates})
	}
}

func torVanityApplyHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Address string `json:"address"`
			Confirm bool   `json:"confirm"`
		}
		if !decodeTorControlBody(w, r, &request) {
			return
		}
		if !request.Confirm {
			writeAPIErrorCode(w, http.StatusBadRequest, "VALIDATION_FAILED", "confirm must be true")
			return
		}
		address, key, err := serverVanitySearch().Candidate(strings.TrimSpace(request.Address))
		if err != nil {
			status, code := http.StatusNotFound, "NOT_FOUND"
			var details map[string]interface{}
			if strings.Contains(err.Error(), "multiple vanity candidates") {
				status, code = http.StatusConflict, "CONFLICT"
				candidates, _ := serverVanitySearch().Candidates()
				details = map[string]interface{}{"candidates": candidates}
			}
			writeTorControlError(w, status, code, err.Error(), details)
			return
		}
		manager := torManager()
		if manager == nil || !manager.Snapshot().Enabled {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", "Tor manager is unavailable")
			return
		}
		if err := manager.ApplyKeys(key); err != nil {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", err.Error())
			return
		}
		snapshot, err := waitTorManager(w, r, manager)
		if err != nil || snapshot.Hostname != address {
			if err == nil {
				err = errors.New("tor published a hostname that does not match the selected candidate")
			}
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", err.Error())
			return
		}
		if err := serverVanitySearch().RemoveCandidate(address); err != nil {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", err.Error())
			return
		}
		jsonResponse(w, map[string]interface{}{"onion_address": snapshot.Hostname})
	}
}

func torImportKeysHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Path    string `json:"path"`
			Confirm bool   `json:"confirm"`
		}
		if !decodeTorControlBody(w, r, &request) {
			return
		}
		if !request.Confirm || !filepath.IsAbs(request.Path) {
			writeAPIErrorCode(w, http.StatusBadRequest, "VALIDATION_FAILED", "confirm must be true and path must be absolute")
			return
		}
		address, secret, err := tor.ReadKeyDirectory(request.Path)
		if err != nil {
			writeAPIErrorCode(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
			return
		}
		manager := torManager()
		if manager == nil || !manager.Snapshot().Enabled {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", "Tor manager is unavailable")
			return
		}
		if err := manager.ApplyKeys(secret); err != nil {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", err.Error())
			return
		}
		snapshot, err := waitTorManager(w, r, manager)
		if err != nil {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", err.Error())
			return
		}
		if snapshot.Hostname != address {
			writeAPIErrorCode(w, http.StatusInternalServerError, "SERVER_ERROR", "Tor published a hostname that does not match the imported key pair")
			return
		}
		jsonResponse(w, map[string]interface{}{"onion_address": snapshot.Hostname})
	}
}

func decodeTorControlBody(w http.ResponseWriter, r *http.Request, target any) bool {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		writeAPIErrorCode(w, http.StatusBadRequest, "BAD_REQUEST", "Content-Type must be application/json")
		return false
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeAPIErrorCode(w, http.StatusBadRequest, "BAD_REQUEST", "request body must be valid JSON with known fields")
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		writeAPIErrorCode(w, http.StatusBadRequest, "BAD_REQUEST", "request body must contain exactly one JSON value")
		return false
	}
	return true
}

func writeTorControlError(w http.ResponseWriter, status int, code, message string, details map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	body := map[string]interface{}{"ok": false, "error": code, "message": message}
	if len(details) > 0 {
		body["details"] = details
	}
	writeJSON(w, body)
}

func waitTorManager(w http.ResponseWriter, r *http.Request, manager *tor.Manager) (tor.Snapshot, error) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(3 * time.Minute))
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	return manager.WaitForReady(ctx)
}
