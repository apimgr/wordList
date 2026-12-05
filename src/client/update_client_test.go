package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/common/i18n"
)

func TestClientVersionFormatsAndOrdering(t *testing.T) {
	for _, value := range []string{"1.2.3", "1.2.3-rc1", "1.2.3+build.7", "20251205143022-beta", "a1b2c3d"} {
		if !validVersion(value) {
			t.Errorf("validVersion(%q) = false", value)
		}
	}
	for _, value := range []string{"v1.2.3", "1.2.03", "20251305143022-beta", "g1b2c3d"} {
		if validVersion(value) {
			t.Errorf("validVersion(%q) = true", value)
		}
	}
	for _, test := range []struct {
		left, right string
		want        int
	}{
		{left: "1.0.0-rc1", right: "1.0.0", want: -1},
		{left: "1.0.0", right: "1.0.0-rc1", want: 1},
		{left: "20251205143022-beta", right: "20251206143022-beta", want: -1},
		{left: "a1b2c3d", right: "a1b2c3d", want: 0},
		{left: "a1b2c3d", right: "b1b2c3d", want: -1},
	} {
		if got := compareVersion(test.left, test.right); got != test.want {
			t.Errorf("compareVersion(%q, %q) = %d, want %d", test.left, test.right, got, test.want)
		}
	}
}

func TestRunClientUpdateDownloadsVerifiesReplacesAndRestarts(t *testing.T) {
	payload := []byte("updated CLI binary")
	digest := sha256.Sum256(payload)
	checksum := hex.EncodeToString(digest[:])
	platform := runtime.GOOS + "-" + runtime.GOARCH
	filename := "wordList-cli-" + platform
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	var requestedBinary string
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/autodiscover":
			_, _ = fmt.Fprintf(writer, `{"ok":true,"data":{"cli_versions":{"%s":{"version":"1.0.1","sha256":"%s"}}}}`, platform, checksum)
		case "/api/v1/cli/binaries/" + filename:
			requestedBinary = request.URL.Path
			_, _ = writer.Write(payload)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	previousHTTPClient := updateHTTPClient
	previousVersion := Version
	previousExecutable := clientUpdateExecutable
	previousReplace := clientUpdateReplace
	previousRestart := clientUpdateRestart
	updateHTTPClient = server.Client()
	Version = "1.0.0"
	target := filepath.Join(t.TempDir(), "wordList-cli")
	if err := os.WriteFile(target, []byte("previous executable"), 0700); err != nil {
		t.Fatal(err)
	}
	clientUpdateExecutable = func() (string, error) { return target, nil }
	var replacement string
	clientUpdateReplace = func(currentPath, stagedPath string) error {
		replacement = currentPath
		if err := os.Rename(stagedPath, currentPath); err != nil {
			return err
		}
		return nil
	}
	var restartedArgs []string
	clientUpdateRestart = func(args []string) error {
		restartedArgs = append([]string(nil), args...)
		return errClientRestarted
	}
	t.Cleanup(func() {
		updateHTTPClient = previousHTTPClient
		Version = previousVersion
		clientUpdateExecutable = previousExecutable
		clientUpdateReplace = previousReplace
		clientUpdateRestart = previousRestart
	})

	originalArgs := []string{"search", "example"}
	err := runClientUpdate(server.URL, "", "yes", &clientConfig{}, originalArgs)
	if !errors.Is(err, errClientRestarted) {
		t.Fatalf("runClientUpdate error = %v; want restart sentinel", err)
	}
	if requestedBinary != "/api/v1/cli/binaries/"+filename {
		t.Fatalf("download path = %q; want binary path", requestedBinary)
	}
	if replacement != target {
		t.Fatalf("replacement target = %q; want %q", replacement, target)
	}
	installed, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(installed) != string(payload) {
		t.Fatalf("installed bytes = %q; want downloaded payload", installed)
	}
	if len(restartedArgs) != len(originalArgs)+2 || strings.Join(restartedArgs[:len(originalArgs)], " ") != strings.Join(originalArgs, " ") || restartedArgs[len(originalArgs)] != "--_update-completed" || restartedArgs[len(originalArgs)+1] != "old=1.0.0 new=1.0.1 platform="+platform {
		t.Fatalf("restart args = %q; want original args and hidden completion marker", restartedArgs)
	}
}

func TestRunClientUpdateRejectsChecksumBeforeReplacement(t *testing.T) {
	setClientTestDirs(t, t.TempDir())
	platform := runtime.GOOS + "-" + runtime.GOARCH
	filename := "wordList-cli-" + platform
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api/autodiscover" {
			_, _ = io.WriteString(writer, `{"ok":true,"data":{"cli_versions":{"`+platform+`":{"version":"1.0.1","sha256":"`+strings.Repeat("0", 64)+`"}}}}`)
			return
		}
		if request.URL.Path == "/api/v1/cli/binaries/"+filename {
			_, _ = io.WriteString(writer, "different payload")
			return
		}
		http.NotFound(writer, request)
	}))
	defer server.Close()

	previousHTTPClient := updateHTTPClient
	previousVersion := Version
	previousReplace := clientUpdateReplace
	updateHTTPClient = server.Client()
	Version = "1.0.0"
	replacementCalled := false
	clientUpdateReplace = func(string, string) error {
		replacementCalled = true
		return nil
	}
	t.Cleanup(func() {
		updateHTTPClient = previousHTTPClient
		Version = previousVersion
		clientUpdateReplace = previousReplace
	})

	err := runClientUpdate(server.URL, "", "yes", &clientConfig{}, nil)
	if err == nil || !strings.Contains(err.Error(), "checksum does not match") {
		t.Fatalf("runClientUpdate error = %v; want checksum mismatch", err)
	}
	if replacementCalled {
		t.Fatal("invalid checksum reached binary replacement")
	}
	audit, err := os.ReadFile(filepath.Join(clientLogDir(), "cli.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), "cli.update_checksum_invalid old=1.0.0 new=1.0.1 platform="+platform) {
		t.Fatalf("checksum failure audit record = %q", audit)
	}
}

func TestRunClientUpdateWritesCheckResultToProvidedOutput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(writer, `{"ok":true,"data":{"cli_versions":{}}}`)
	}))
	defer server.Close()
	previousHTTPClient := updateHTTPClient
	updateHTTPClient = server.Client()
	t.Cleanup(func() { updateHTTPClient = previousHTTPClient })

	var output bytes.Buffer
	if err := runClientUpdate(server.URL, "", "check", &clientConfig{}, nil, &output, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), i18n.Translate(clientLanguage, "cli.error_update_none")) {
		t.Fatalf("update check output = %q", output.String())
	}
}

func TestValidateClientUpdatePath(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "wordList-cli")
	if err := os.WriteFile(executable, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := validateClientUpdatePath(executable); err != nil {
		t.Fatalf("valid install path rejected: %v", err)
	}
	if err := validateClientUpdatePath(filepath.Join(directory, "missing")); err == nil {
		t.Fatal("missing executable path was accepted")
	}
	symlink := filepath.Join(directory, "wordList-cli-link")
	if err := os.Symlink(executable, symlink); err == nil {
		if err := validateClientUpdatePath(symlink); err == nil {
			t.Fatal("symlink executable path was accepted")
		}
	}
}

func TestRunClientUpdateRejectsServerBinaryBelowMinimumVersion(t *testing.T) {
	setClientTestDirs(t, t.TempDir())
	platform := runtime.GOOS + "-" + runtime.GOARCH
	binaryRequested := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api/autodiscover" {
			_, _ = io.WriteString(writer, `{"ok":true,"data":{"cli_min_version":"2.0.0","cli_versions":{"`+platform+`":{"version":"1.5.0","sha256":"`+strings.Repeat("a", 64)+`"}}}}`)
			return
		}
		binaryRequested = true
		http.NotFound(writer, request)
	}))
	defer server.Close()
	previousHTTPClient, previousVersion, previousLanguage := updateHTTPClient, Version, clientLanguage
	updateHTTPClient, Version = server.Client(), "1.0.0"
	clientLanguage = "en"
	t.Cleanup(func() {
		updateHTTPClient, Version, clientLanguage = previousHTTPClient, previousVersion, previousLanguage
	})
	err := runClientUpdate(server.URL, "", "yes", &clientConfig{}, nil)
	if err == nil || exitCode(err) != 78 || !strings.Contains(err.Error(), "publishes no binary for this platform that meets the minimum") {
		t.Fatalf("runClientUpdate error = %v, want minimum-version publication error", err)
	}
	if binaryRequested {
		t.Fatal("client downloaded a release below the server's minimum version")
	}
}

func TestClientUpdateExitCodes(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{name: "authentication", err: clientUpdateHTTPError{operation: "download", status: http.StatusUnauthorized, statusText: "401 Unauthorized"}, want: 77},
		{name: "permission", err: fmt.Errorf("replace binary: %w", os.ErrPermission), want: 77},
		{name: "missing binary", err: clientUpdateHTTPError{operation: "download", status: http.StatusNotFound, statusText: "404 Not Found"}, want: 66},
		{name: "invalid checksum", err: errors.New("downloaded CLI checksum does not match"), want: 65},
		{name: "transport", err: errors.New("download failed"), want: 69},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := clientUpdateExitCode(test.err); got != test.want {
				t.Fatalf("clientUpdateExitCode(%v) = %d, want %d", test.err, got, test.want)
			}
		})
	}
}
