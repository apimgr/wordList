package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/paths"
	"github.com/go-chi/chi/v5"
)

var cliBinaryName = regexp.MustCompile(`^wordList-cli-([a-z0-9]+)-([a-z0-9_]+)(\.exe)?$`)

type cliBinary struct {
	Path    string `json:"-"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

func cliBinaryDirectory(cfg *config.ServerConfig) string {
	if cfg != nil && strings.TrimSpace(cfg.CLI.BinaryDownload.Dir) != "" {
		return cfg.CLI.BinaryDownload.Dir
	}
	return filepath.Join(paths.DataDir(), "cli")
}

func scanCLIBinaries(directory string) map[string]cliBinary {
	result := make(map[string]cliBinary)
	entries, err := os.ReadDir(directory)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("WARN: unable to scan CLI binary directory %q: %v", directory, err)
		}
		return result
	}
	versionBytes, err := os.ReadFile(filepath.Join(directory, "version.txt"))
	if err != nil || strings.TrimSpace(string(versionBytes)) == "" {
		if err != nil && !os.IsNotExist(err) {
			log.Printf("WARN: unable to read CLI version file in %q: %v", directory, err)
		}
		return result
	}
	version := strings.TrimSpace(string(versionBytes))
	checksums := make(map[string]string)
	checksumBytes, checksumErr := os.ReadFile(filepath.Join(directory, "sha256.txt"))
	if checksumErr != nil {
		if !os.IsNotExist(checksumErr) {
			log.Printf("WARN: unable to read CLI checksum file in %q: %v", directory, checksumErr)
		}
		return result
	}
	for _, line := range strings.Split(string(checksumBytes), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[len(fields)-1], "*")
		checksum := strings.ToLower(fields[0])
		if len(checksum) == sha256.Size*2 {
			if _, err := hex.DecodeString(checksum); err == nil {
				checksums[filepath.Base(name)] = checksum
			}
		}
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		matches := cliBinaryName.FindStringSubmatch(entry.Name())
		if matches == nil {
			continue
		}
		if (matches[1] == "windows") != (matches[3] == ".exe") {
			continue
		}
		platform := matches[1] + "-" + matches[2]
		file, err := os.Open(filepath.Join(directory, entry.Name()))
		if err != nil {
			log.Printf("WARN: unable to hash CLI binary %q: %v", entry.Name(), err)
			continue
		}
		hasher := sha256.New()
		_, copyErr := io.Copy(hasher, file)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil {
			log.Printf("WARN: unable to hash CLI binary %q", entry.Name())
			continue
		}
		computed := hex.EncodeToString(hasher.Sum(nil))
		if checksums[entry.Name()] != computed {
			log.Printf("WARN: CLI binary checksum mismatch; not publishing %q", entry.Name())
			continue
		}
		result[platform] = cliBinary{Path: filepath.Join(directory, entry.Name()), Version: version, SHA256: computed}
	}
	return result
}

func autodiscoverHandler(cfg *config.ServerConfig, version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		proto, host, port := resolvedURLParts(cfg, r)
		urls := make([]string, 0, len(configuredDomains())+1)
		seen := make(map[string]struct{})
		appendOrigin := func(origin string) {
			if origin == "" {
				return
			}
			if _, ok := seen[origin]; ok {
				return
			}
			seen[origin] = struct{}{}
			urls = append(urls, origin)
		}
		if !IsTorRequest(r) && !IsI2PRequest(r) {
			appendOrigin(makeOrigin(proto, host, port))
			for _, domain := range configuredDomains() {
				appendOrigin(makeOrigin(proto, domain, port))
			}
			for _, domain := range learnedDomainHosts() {
				appendOrigin(makeOrigin(proto, domain, port))
			}
		}
		minVersion := ""
		if cfg != nil {
			minVersion = cfg.Server.Update.CLIMinVersion
		}
		cliVersions := make(map[string]interface{})
		for platform, binary := range scanCLIBinaries(cliBinaryDirectory(cfg)) {
			cliVersions[platform] = map[string]string{"version": binary.Version, "sha256": binary.SHA256}
		}
		data := map[string]interface{}{
			"name":            "wordList",
			"version":         version,
			"api":             map[string]string{"current_version": configuredAPIVersion(cfg)},
			"urls":            urls,
			"cli_versions":    cliVersions,
			"cli_min_version": minVersion,
		}
		torState := activeTorSnapshot()
		i2pState := activeI2PSnapshot()
		for name, address := range discoveryOverlayFields(
			IsTorRequest(r), IsI2PRequest(r),
			cfg != nil && cfg.Server.Tor.Expose && torState.Enabled,
			cfg != nil && cfg.Server.I2P.Expose && i2pState.Enabled,
			torState.Hostname, i2pState.Address,
		) {
			data[name] = address
		}
		jsonResponse(w, data)
	}
}

func discoveryOverlayFields(torRequest, i2pRequest, torExposed, i2pExposed bool, onion, eepsite string) map[string]string {
	fields := make(map[string]string, 2)
	if torRequest {
		if torExposed && onion != "" {
			fields["onion"] = onion
		}
		return fields
	}
	if i2pRequest {
		if i2pExposed && eepsite != "" {
			fields["i2p"] = eepsite
		}
		return fields
	}
	if torExposed && onion != "" {
		fields["onion"] = onion
	}
	if i2pExposed && eepsite != "" {
		fields["i2p"] = eepsite
	}
	return fields
}

func cliBinaryHandler(cfg *config.ServerConfig, store *database.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "binary")
		if name == "" {
			_, name, _ = strings.Cut(r.URL.Path, "/cli/binaries/")
		}
		matches := cliBinaryName.FindStringSubmatch(name)
		if matches == nil || strings.Contains(name, "/") {
			writeAPIErrorCode(w, http.StatusNotFound, "NOT_FOUND", "binary not found")
			return
		}
		platform := matches[1] + "-" + matches[2]
		binary, ok := scanCLIBinaries(cliBinaryDirectory(cfg))[platform]
		if !ok || filepath.Base(binary.Path) != name {
			writeAPIErrorCode(w, http.StatusNotFound, "NOT_FOUND", "binary not found")
			return
		}
		if cfg != nil && cfg.CLI.BinaryDownload.RequireAuth && !validAuthorizationToken(r, cfg, store) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			if strings.Contains(strings.ToLower(r.UserAgent()), "wordlist-cli/") {
				parts := strings.Fields(r.Header.Get("Authorization"))
				tokenHash := ""
				if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && parts[1] != "" {
					digest := sha256.Sum256([]byte(parts[1]))
					tokenHash = hex.EncodeToString(digest[:])[:8]
				}
				recordSecurityAudit(r, "cli.token_rejected", map[string]any{"token_prefix_sha256": tokenHash}, "invalid CLI download bearer token")
			}
			writeAPIErrorCode(w, http.StatusUnauthorized, "UNAUTHORIZED", "a valid bearer token is required")
			return
		}
		ip := requestIPForAudit(r)
		RecordAudit(audit.Event{Event: "cli.update_started", Category: "server", Severity: "info", Actor: audit.Actor{Type: "client", IP: ip}, Result: "success", Source: "cli", Details: map[string]any{"platform": platform, "version": binary.Version, "ip": ip}, UserAgent: r.UserAgent()})
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, name))
		http.ServeFile(w, r, binary.Path)
	}
}

func makeOrigin(proto, host, port string) string {
	if host == "" {
		return ""
	}
	if (proto == "https" && port == "443") || (proto == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return proto + "://" + host
}
