package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/paths"
	updatepkg "github.com/apimgr/wordList/src/update"
	"golang.org/x/term"
)

type discoveryDocument struct {
	OK   bool `json:"ok"`
	Data struct {
		Version     string `json:"version"`
		CLIVersions map[string]struct {
			Version string `json:"version"`
			SHA256  string `json:"sha256"`
		} `json:"cli_versions"`
		CLIMinVersion string `json:"cli_min_version"`
	} `json:"data"`
}

type clientUpdateHTTPError struct {
	operation  string
	status     int
	statusText string
}

func (err clientUpdateHTTPError) Error() string {
	return fmt.Sprintf("%s returned %s", err.operation, err.statusText)
}

var errClientRestarted = errors.New("client updated and restarted")

var updateHTTPClient = &http.Client{
	Timeout: requestTimeout,
	CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if request.URL.Scheme != "https" {
			return errors.New("client update redirects must use HTTPS")
		}
		return nil
	},
}

var (
	clientUpdateExecutable = os.Executable
	clientUpdateReplace    = updatepkg.ReplaceBinary
	clientUpdateRestart    = restartClient
)

func runClientUpdate(serverURL, token, mode string, settings *clientConfig, originalArgs []string, outputStreams ...io.Writer) error {
	stdout, stderr := io.Writer(os.Stdout), io.Writer(os.Stderr)
	if len(outputStreams) > 0 && outputStreams[0] != nil {
		stdout = outputStreams[0]
	}
	if len(outputStreams) > 1 && outputStreams[1] != nil {
		stderr = outputStreams[1]
	}
	if serverURL == "" {
		if mode == "" {
			return nil
		}
		return withExitCode(78, errors.New("client update requires server.primary or --server"))
	}
	document, err := fetchClientDiscovery(serverURL, token)
	if err != nil {
		if mode == "" {
			return nil
		}
		return withExitCode(69, err)
	}
	platform := runtime.GOOS + "-" + runtime.GOARCH
	available, hasBinary := document.Data.CLIVersions[platform]
	if hasBinary && !validVersion(available.Version) {
		return withExitCode(65, errors.New("autodiscover published an invalid client version"))
	}
	if document.Data.CLIMinVersion != "" && !validVersion(document.Data.CLIMinVersion) {
		return withExitCode(65, errors.New("autodiscover published an invalid minimum CLI version"))
	}
	needsUpdate := hasBinary && (!validVersion(Version) || compareVersion(Version, available.Version) < 0)
	if hasBinary && Version == available.Version {
		needsUpdate = false
	}
	forced := document.Data.CLIMinVersion != "" && Version != document.Data.CLIMinVersion && (!validVersion(Version) || compareVersion(Version, document.Data.CLIMinVersion) < 0)
	if forced && (!hasBinary || compareVersion(available.Version, document.Data.CLIMinVersion) < 0) {
		writeClientAudit("cli.update_forced", fmt.Sprintf("current=%s minimum=%s", Version, document.Data.CLIMinVersion))
		message := i18n.TranslateFormat(clientLanguage, "cli.err_update_missing_binary", map[string]string{"minimum": document.Data.CLIMinVersion})
		return withExitCode(78, errors.New(message))
	}
	if forced && mode != "yes" {
		writeClientAudit("cli.update_forced", fmt.Sprintf("current=%s minimum=%s", Version, document.Data.CLIMinVersion))
		binary := filepath.Base(os.Args[0])
		message := i18n.TranslateFormat(clientLanguage, "cli.error_too_old", map[string]string{"minimum": document.Data.CLIMinVersion, "binary": binary})
		return withExitCode(78, errors.New(message))
	}
	if mode == "check" {
		if !hasBinary {
			_, err := fmt.Fprintln(stdout, clientStatusMessage("ok", i18n.Translate(clientLanguage, "cli.error_update_none")))
			return err
		}
		if !needsUpdate {
			_, err := fmt.Fprintln(stdout, clientStatusMessage("ok", i18n.TranslateFormat(clientLanguage, "cli.error_update_current", map[string]string{"version": Version})))
			return err
		}
		_, err := fmt.Fprintln(stdout, clientStatusMessage("warn", i18n.TranslateFormat(clientLanguage, "cli.error_update_available", map[string]string{"current": Version, "available": available.Version})))
		return err
	}
	if mode == "" && !forced && !termIsInteractive() && !settings.Update.Auto {
		return nil
	}
	if mode != "" && mode != "yes" {
		return withExitCode(2, errors.New("usage: wordList-cli --update {check|yes}"))
	}
	if !hasBinary {
		_, err := fmt.Fprintln(stdout, clientStatusMessage("ok", i18n.Translate(clientLanguage, "cli.error_update_none")))
		return err
	}
	if !needsUpdate {
		if forced {
			message := i18n.TranslateFormat(clientLanguage, "cli.err_update_too_old", map[string]string{"minimum": document.Data.CLIMinVersion})
			return withExitCode(78, errors.New(message))
		}
		if mode == "yes" {
			if _, err := fmt.Fprintln(stdout, clientStatusMessage("ok", i18n.TranslateFormat(clientLanguage, "cli.error_update_current", map[string]string{"version": Version}))); err != nil {
				return err
			}
		}
		return nil
	}
	if mode == "" && !forced && termIsInteractive() {
		var answer string
		if _, err := fmt.Fprint(stderr, i18n.TranslateFormat(clientLanguage, "cli.error_update_prompt", map[string]string{"current": Version, "available": available.Version})); err != nil {
			return err
		}
		_, _ = fmt.Fscan(os.Stdin, &answer)
		yesValues := map[string]string{"en": "y yes", "es": "s si sí", "fr": "o oui", "de": "j ja", "it": "s si sì", "ar": "ن نعم"}
		if !strings.Contains(" "+yesValues[clientLanguage]+" ", " "+strings.ToLower(answer)+" ") {
			return nil
		}
	}
	if err := installClientUpdate(serverURL, token, settings.Server.APIVersion, platform, available); err != nil {
		return withExitCode(clientUpdateExitCode(err), err)
	}
	restartArgs := append([]string(nil), originalArgs...)
	restartArgs = append(restartArgs, "--_update-completed", fmt.Sprintf("old=%s new=%s platform=%s", Version, available.Version, platform))
	return clientUpdateRestart(restartArgs)
}

func clientStatusMessage(kind, message string) string {
	if clientEmojiEnabled() {
		switch kind {
		case "ok":
			return "✅ " + message
		case "warn":
			return "⚠️ " + message
		}
	}
	switch kind {
	case "ok":
		return "[OK] " + message
	case "warn":
		return "[WARN] " + message
	default:
		return message
	}
}

func fetchClientDiscovery(serverURL, token string) (result *discoveryDocument, returnErr error) {
	request, err := http.NewRequest(http.MethodGet, strings.TrimRight(serverURL, "/")+"/api/autodiscover", nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "wordList-cli/"+Version)
	request.Header.Set("Accept-Language", clientLanguage)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := updateHTTPClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("autodiscover request failed: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close autodiscover response: %w", err))
		}
	}()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, clientUpdateHTTPError{operation: "autodiscover", status: response.StatusCode, statusText: response.Status}
	}
	var document discoveryDocument
	if err := json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&document); err != nil {
		return nil, fmt.Errorf("decode autodiscover response: %w", err)
	}
	if !document.OK {
		return nil, errors.New("autodiscover returned an unsuccessful response")
	}
	return &document, nil
}

func installClientUpdate(serverURL, token, apiVersion, platform string, release struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}) (returnErr error) {
	parsedServerURL, err := url.Parse(serverURL)
	if err != nil || parsedServerURL.Scheme != "https" || parsedServerURL.Host == "" {
		return errors.New("client updates require an HTTPS server URL")
	}
	if len(release.SHA256) != 64 {
		return errors.New("autodiscover published an invalid client checksum")
	}
	if _, err := hex.DecodeString(release.SHA256); err != nil {
		return errors.New("autodiscover published an invalid client checksum")
	}
	path, err := clientUpdateExecutable()
	if err != nil {
		return err
	}
	if err := validateClientUpdatePath(path); err != nil {
		return clientUpdateReplaceError(path, err)
	}
	name := "wordList-cli-" + platform
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	apiVersion = strings.Trim(strings.TrimSpace(apiVersion), "/")
	if apiVersion != "v1" && apiVersion != "v2" {
		apiVersion = "v1"
	}
	request, err := http.NewRequest(http.MethodGet, strings.TrimRight(serverURL, "/")+"/api/"+apiVersion+"/cli/binaries/"+name, nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", "wordList-cli/"+Version)
	request.Header.Set("Accept-Language", clientLanguage)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := updateHTTPClient.Do(request)
	if err != nil {
		return fmt.Errorf("download update: %w", err)
	}
	defer func() { returnErr = errors.Join(returnErr, response.Body.Close()) }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return clientUpdateHTTPError{operation: "update download", status: response.StatusCode, statusText: response.Status}
	}
	tempDir, err := paths.NewTempDir()
	if err != nil {
		return err
	}
	defer func() { returnErr = errors.Join(returnErr, os.RemoveAll(tempDir)) }()
	tempPath := filepath.Join(tempDir, "cli.update.tmp")
	file, err := os.OpenFile(tempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return err
	}
	written, err := io.Copy(file, io.LimitReader(response.Body, (256<<20)+1))
	if err != nil {
		_ = file.Close()
		return err
	}
	if written > 256<<20 {
		_ = file.Close()
		return errors.New("downloaded CLI exceeds the 256 MiB limit")
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err := updatepkg.VerifyChecksum(tempPath, release.SHA256); err != nil {
		writeClientAudit("cli.update_checksum_invalid", fmt.Sprintf("old=%s new=%s platform=%s", Version, release.Version, platform))
		return fmt.Errorf("downloaded CLI checksum does not match autodiscover: %w", err)
	}
	if err := clientUpdateReplace(path, tempPath); err != nil {
		return clientUpdateReplaceError(path, err)
	}
	return nil
}

func clientUpdateExitCode(err error) int {
	var statusError clientUpdateHTTPError
	if errors.As(err, &statusError) {
		switch statusError.status {
		case http.StatusUnauthorized, http.StatusForbidden:
			return 77
		case http.StatusNotFound:
			return 66
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			return 65
		default:
			return 69
		}
	}
	if errors.Is(err, os.ErrPermission) {
		return 77
	}
	if strings.Contains(strings.ToLower(err.Error()), "checksum") {
		return 65
	}
	return 69
}

func clientUpdateReplaceError(path string, err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("you do not have permission to update %s; ask your administrator or move the binary to a writable path: %w", path, err)
	}
	return fmt.Errorf("replace CLI binary %s: %w", path, err)
}

func compareVersion(left, right string) int {
	if left == right {
		return 0
	}
	if a, okA := parseSemVer(left); okA {
		if b, okB := parseSemVer(right); okB {
			for index := range a.core {
				if a.core[index] < b.core[index] {
					return -1
				}
				if a.core[index] > b.core[index] {
					return 1
				}
			}
			return comparePrerelease(a.prerelease, b.prerelease)
		}
	}
	if betaVersion(left) && betaVersion(right) {
		return strings.Compare(left, right)
	}
	// The server publishes one release channel, so a differing published
	// artifact is authoritative when versions use different channel formats.
	return -1
}

func validVersion(value string) bool {
	if _, ok := parseSemVer(value); ok {
		return true
	}
	if betaVersion(value) {
		return true
	}
	if len(value) == 7 {
		for _, character := range value {
			if character < '0' || character > '9' && (character < 'a' || character > 'f') {
				return false
			}
		}
		return true
	}
	return false
}

type semanticVersion struct {
	core       [3]int
	prerelease []string
}

func parseSemVer(value string) (semanticVersion, bool) {
	var result semanticVersion
	if value == "" || strings.Count(value, "+") > 1 {
		return result, false
	}
	versionAndBuild := strings.SplitN(value, "+", 2)
	value = versionAndBuild[0]
	if len(versionAndBuild) == 2 && !validVersionIdentifiers(versionAndBuild[1], false) {
		return result, false
	}
	parts := strings.SplitN(value, "-", 2)
	core := strings.Split(parts[0], ".")
	if len(core) != 3 {
		return result, false
	}
	for index, component := range core {
		if component == "" || len(component) > 1 && component[0] == '0' {
			return result, false
		}
		for _, digit := range component {
			if digit < '0' || digit > '9' {
				return result, false
			}
		}
		parsed, err := strconv.Atoi(component)
		if err != nil {
			return result, false
		}
		result.core[index] = parsed
	}
	if len(parts) == 2 {
		if !validVersionIdentifiers(parts[1], true) {
			return result, false
		}
		result.prerelease = strings.Split(parts[1], ".")
	}
	return result, true
}

func validVersionIdentifiers(value string, disallowLeadingZero bool) bool {
	if value == "" {
		return false
	}
	for _, identifier := range strings.Split(value, ".") {
		if identifier == "" || disallowLeadingZero && allDigits(identifier) && len(identifier) > 1 && identifier[0] == '0' {
			return false
		}
		for _, character := range identifier {
			isDigit := character >= '0' && character <= '9'
			isLower := character >= 'a' && character <= 'z'
			isUpper := character >= 'A' && character <= 'Z'
			if !isDigit && !isLower && !isUpper && character != '-' {
				return false
			}
		}
	}
	return true
}

func comparePrerelease(left, right []string) int {
	if len(left) == 0 && len(right) > 0 {
		return 1
	}
	if len(left) > 0 && len(right) == 0 {
		return -1
	}
	for index := 0; index < len(left) && index < len(right); index++ {
		a, b := left[index], right[index]
		if a == b {
			continue
		}
		numericA, numericB := allDigits(a), allDigits(b)
		if numericA && numericB {
			a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
			if len(a) < len(b) {
				return -1
			}
			if len(a) > len(b) {
				return 1
			}
			return strings.Compare(a, b)
		}
		if numericA != numericB {
			if numericA {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	}
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return 0
}

func betaVersion(value string) bool {
	if len(value) != 19 || !strings.HasSuffix(value, "-beta") {
		return false
	}
	for _, digit := range value[:14] {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	if _, err := time.Parse("20060102150405", value[:14]); err != nil {
		return false
	}
	return true
}

func allDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func termIsInteractive() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

func writeClientAudit(event, fields string) {
	line := fmt.Sprintf("%s %s %s", time.Now().UTC().Format(time.RFC3339), event, fields)
	appendClientLogLine(line + "\n")
	_, _ = fmt.Fprintln(os.Stderr, line)
}
