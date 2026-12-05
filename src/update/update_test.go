package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return fn(request) }

func installTestHTTPClient(t *testing.T, handler roundTripFunc) {
	t.Helper()
	previous := httpClient
	httpClient = &http.Client{Transport: handler}
	t.Cleanup(func() { httpClient = previous })
}

func testResponse(request *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: request}
}

func TestNormalizeBranchAndReleaseComparison(t *testing.T) {
	for input, want := range map[string]string{"stable": "stable", "BETA": "beta", "daily": "devel", "development": "devel"} {
		got, err := NormalizeBranch(input)
		if err != nil || got != want {
			t.Errorf("NormalizeBranch(%q) = %q, %v", input, got, err)
		}
	}
	if _, err := NormalizeBranch("unknown"); err == nil {
		t.Fatal("unknown branch was accepted")
	}
	if !tagIsNewer("v2.0.0", "1.9.9") || !tagIsNewer("1.2.0", "1.2.0-beta") || tagIsNewer("1.2.0-beta", "1.2.0") {
		t.Fatal("release version ordering is incorrect")
	}
	if _, ok := numericPrefix("v1.2"); ok {
		t.Fatal("numericPrefix accepted a nonnumeric version")
	}
	if !belongsToChannel(Release{TagName: "v1.0.0"}, "beta") || belongsToChannel(Release{TagName: "v1.0.0-beta", Prerelease: true}, "stable") || !belongsToChannel(Release{TagName: "devel"}, "devel") {
		t.Fatal("release channel filtering is incorrect")
	}
}

func TestCheckForUpdateSelectsNewestEligibleRelease(t *testing.T) {
	installTestHTTPClient(t, func(request *http.Request) (*http.Response, error) {
		if request.URL.Path != "/repos/apimgr/wordList/releases" || request.URL.Query().Get("per_page") != "100" {
			return testResponse(request, http.StatusNotFound, ""), nil
		}
		body := `[{"tag_name":"v1.1.0","published_at":"2026-01-01T00:00:00Z"},{"tag_name":"v1.2.0","published_at":"2026-02-01T00:00:00Z"}]`
		return testResponse(request, http.StatusOK, body), nil
	})
	release, err := CheckForUpdate(context.Background(), "1.0.0", "beta", 0)
	if err != nil {
		t.Fatal(err)
	}
	if release == nil || release.TagName != "v1.2.0" {
		t.Fatalf("selected release = %#v", release)
	}
	eligible, err := NewestEligibleRelease(context.Background(), "1.0.0", "beta", 0, 30, time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC))
	if err != nil || eligible == nil || eligible.TagName != "v1.2.0" {
		t.Fatalf("eligible release = %#v, %v", eligible, err)
	}
}

func TestCheckForUpdateNotFoundAndHTTPError(t *testing.T) {
	installTestHTTPClient(t, func(request *http.Request) (*http.Response, error) {
		return testResponse(request, http.StatusNotFound, ""), nil
	})
	release, err := CheckForUpdate(context.Background(), "1.0.0", "stable", 0)
	if err != nil || release != nil {
		t.Fatalf("not-found update = %#v, %v", release, err)
	}
	installTestHTTPClient(t, func(request *http.Request) (*http.Response, error) {
		return testResponse(request, http.StatusServiceUnavailable, ""), nil
	})
	if _, err := CheckForUpdate(context.Background(), "1.0.0", "stable", 0); err == nil {
		t.Fatal("server error was ignored")
	}
}

func TestStageUpdateVerifiesAndPublishesAtomically(t *testing.T) {
	assetName := BinaryAssetName()
	binary := []byte("verified release binary")
	digest := sha256.Sum256(binary)
	checksum := hex.EncodeToString(digest[:])
	installTestHTTPClient(t, func(request *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(request.URL.Path, "/"+assetName):
			return testResponse(request, http.StatusOK, string(binary)), nil
		case strings.HasSuffix(request.URL.Path, "/sha256.txt"):
			return testResponse(request, http.StatusOK, fmt.Sprintf("%s  %s\n", checksum, assetName)), nil
		default:
			return testResponse(request, http.StatusNotFound, ""), nil
		}
	})
	dataDir := t.TempDir()
	release := &Release{TagName: "v1.2.0", PublishedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Assets: []Asset{
		{Name: assetName, BrowserDownloadURL: "https://github.com/apimgr/wordList/releases/download/v1.2.0/" + assetName},
		{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/apimgr/wordList/releases/download/v1.2.0/sha256.txt"},
	}}
	if err := StageUpdate(context.Background(), release, dataDir); err != nil {
		t.Fatal(err)
	}
	stagedVersion, err := StagedVersion(dataDir)
	if err != nil || stagedVersion != release.TagName {
		t.Fatalf("staged update version = %q, %v", stagedVersion, err)
	}
	staged, err := os.ReadFile(filepath.Join(dataDir, "update", "wordList.new"))
	if err != nil {
		t.Fatal(err)
	}
	if string(staged) != string(binary) {
		t.Fatalf("staged payload = %q", staged)
	}
	if err := VerifyChecksum(filepath.Join(dataDir, "update", "wordList.new"), checksum); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dataDir, "update", "wordList.new"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0755 {
			t.Fatalf("staged binary mode = %04o", info.Mode().Perm())
		}
	}
}

func TestUpdaterRejectsUntrustedURLsAndChecksum(t *testing.T) {
	for _, value := range []string{"http://github.com/a/b", "https://evil.example/a", "https://user@github.com/a"} {
		if trustedURL(value) {
			t.Errorf("trustedURL(%q) = true", value)
		}
	}
	if _, _, err := releaseURLs(&Release{Assets: []Asset{{Name: BinaryAssetName(), BrowserDownloadURL: "https://evil.example/binary"}, {Name: "sha256.txt", BrowserDownloadURL: "https://github.com/apimgr/wordList/releases/download/v1/sha256.txt"}}}, BinaryAssetName()); err == nil {
		t.Fatal("release with untrusted URL was accepted")
	}
	if err := VerifyChecksum(filepath.Join(t.TempDir(), "missing"), "invalid"); err == nil {
		t.Fatal("malformed checksum was accepted")
	}
	if _, err := expectedChecksum("bad line", "wordList-linux-amd64"); err == nil {
		t.Fatal("missing checksum entry was accepted")
	}
}

func TestReplaceBinaryInstallsStagedContents(t *testing.T) {
	dir := t.TempDir()
	currentPath := filepath.Join(dir, "wordList")
	stagedPath := filepath.Join(dir, "wordList.new")
	if err := os.WriteFile(currentPath, []byte("old binary"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedPath, []byte("new binary"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceBinary(currentPath, stagedPath); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "new binary" {
		t.Fatalf("replacement contents = %q; want new binary", contents)
	}
}

func TestRollbackSnapshotIsPrivateAndDigestVerified(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, "wordList")
	if err := os.WriteFile(current, []byte("old binary"), 0750); err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(t.TempDir(), "config")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := createRollbackSnapshot(current, "1.2.3", configDir); err != nil {
		t.Fatal(err)
	}
	snapshot, metadataPath := current+".previous", current+".previous.json"
	if !hasUpdatePrivileges() {
		snapshot, metadataPath = userRollbackPaths(configDir)
	}
	info, err := os.Stat(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("snapshot mode = %04o", info.Mode().Perm())
	}
	data, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	var metadata rollbackMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Version != "1.2.3" || metadata.GOOS != runtime.GOOS || metadata.GOARCH != runtime.GOARCH || metadata.Mode != 0750 {
		t.Fatalf("rollback metadata = %#v", metadata)
	}
	if err := VerifyChecksum(snapshot, metadata.SHA256); err != nil {
		t.Fatal(err)
	}
	snapshotBytes, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapshot, []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(current, "1.2.4", configDir); err == nil {
		t.Fatal("tampered rollback snapshot was accepted")
	}
	contents, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "old binary" {
		t.Fatalf("installed binary changed after rejected rollback: %q", contents)
	}
	if err := os.WriteFile(snapshot, snapshotBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte("updated binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(current, 0700); err != nil {
		t.Fatal(err)
	}
	if err := restoreRollbackBinary(current, snapshot, os.FileMode(metadata.Mode)); err != nil {
		t.Fatal(err)
	}
	contents, err = os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(current)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "old binary" || info.Mode().Perm() != 0750 {
		t.Fatalf("restored binary = %q mode %04o", contents, info.Mode().Perm())
	}
}

func TestUserRollbackDirectoryIsPrivateAndRejectsSymlinks(t *testing.T) {
	configDir := t.TempDir()
	if err := os.Chmod(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	owner, err := fileOwner(configDir)
	if err != nil {
		t.Fatal(err)
	}
	rollbackDir := filepath.Join(configDir, "update", "rollback")
	if err := ensureUserRollbackDirectory(configDir, rollbackDir, owner); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(rollbackDir)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 {
		t.Fatalf("rollback directory mode = %v", info.Mode())
	}
	link := filepath.Join(t.TempDir(), "config-link")
	if err := os.Symlink(configDir, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if err := ensureUserRollbackDirectory(link, filepath.Join(link, "update", "rollback"), owner); err == nil {
		t.Fatal("symlinked config directory was accepted")
	}
}

func TestFailedReplacementPreservesPreviousRollbackSlot(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, "wordList")
	if err := os.WriteFile(current, []byte("first installed binary"), 0700); err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(t.TempDir(), "config")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := createRollbackSnapshot(current, "0.9.0", configDir); err != nil {
		t.Fatal(err)
	}
	previousPath, previousMetadata := current+".previous", current+".previous.json"
	if !hasUpdatePrivileges() {
		previousPath, previousMetadata = userRollbackPaths(configDir)
	}
	previousBinary, err := os.ReadFile(previousPath)
	if err != nil {
		t.Fatal(err)
	}
	previousJSON, err := os.ReadFile(previousMetadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte("current installed binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := installWithRollbackSnapshot(current, filepath.Join(dir, "missing-candidate"), "1.0.0", configDir); err == nil {
		t.Fatal("replacement with a missing candidate succeeded")
	}
	gotBinary, err := os.ReadFile(previousPath)
	if err != nil {
		t.Fatal(err)
	}
	gotJSON, err := os.ReadFile(previousMetadata)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBinary) != string(previousBinary) || string(gotJSON) != string(previousJSON) {
		t.Fatal("failed update changed the prior rollback snapshot")
	}
}

func TestPreserveRollbackSlotFailureRestoresMovedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, "wordList")
	if err := os.WriteFile(current, []byte("installed"), 0700); err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(t.TempDir(), "config")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	paths, err := rollbackSlotPaths(current, configDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths[0], []byte("old snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(current, paths[1]); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if _, err := preserveRollbackSlot(current, configDir); err == nil {
		t.Fatal("symlinked metadata was accepted")
	}
	data, err := os.ReadFile(paths[0])
	if err != nil || string(data) != "old snapshot" {
		t.Fatalf("previous snapshot after failed preservation = %q, %v", data, err)
	}
	info, err := os.Lstat(paths[1])
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("original metadata symlink after failed preservation = %v, %v", info, err)
	}
}

func TestRestartArgsRemoveUpdateCommand(t *testing.T) {
	for _, input := range [][]string{{"--config", "/etc/wordList", "--update", "yes", "--debug"}, {"--maintenance", "update", "branch", "beta", "--port", "8080"}} {
		got := strings.Join(restartArgs(input), " ")
		if strings.Contains(got, "update") || strings.Contains(got, "branch") || strings.Contains(got, "beta") {
			t.Errorf("restartArgs(%q) = %q", input, got)
		}
	}
}

func TestValidateManualInstallPathRequiresOwnedRegularExecutable(t *testing.T) {
	if runtime.GOOS == "windows" && !hasUpdatePrivileges() {
		t.Skip("manual Windows server updates require an elevated process")
	}
	installDir := t.TempDir()
	if err := os.Chmod(installDir, 0700); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(installDir, "wordList")
	if err := os.WriteFile(executable, []byte("current binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := validateManualInstallPath(executable); err != nil {
		t.Fatalf("valid owned installation rejected: %v", err)
	}
	link := filepath.Join(installDir, "wordList-link")
	if err := os.Symlink(executable, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if err := validateManualInstallPath(link); err == nil {
		t.Fatal("symlinked executable was accepted")
	}
}

func TestApplyStagedUpdateRejectsInvalidStageAndCleansIt(t *testing.T) {
	if !hasUpdatePrivileges() {
		t.Skip("staged update application requires elevated privileges")
	}
	dataDir := t.TempDir()
	stageDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "wordList.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyStagedUpdate(context.Background(), dataDir, "/missing/wordList", "1.0.0", 0); err == nil {
		t.Fatal("invalid staged metadata was accepted")
	}
	if StagedUpdateExists(dataDir) {
		t.Fatal("failed staged update was not removed")
	}
}

func TestPendingUpdateReadinessFinalizesOnlyAfterReadyMarker(t *testing.T) {
	if !hasUpdatePrivileges() {
		t.Skip("system update finalization requires an elevated process")
	}
	installDir, dataDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(installDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dataDir, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(installDir, "wordList")
	if err := os.WriteFile(current, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := preparePendingUpdate(current, "1.0.0", "1.1.0", dataDir); err != nil {
		t.Fatal(err)
	}
	recovery, err := RecoverPendingUpdate(context.Background(), current, dataDir, "1.1.0", "1.1.0")
	if err != nil || recovery.State != "attempt" {
		t.Fatalf("matching attempt = %#v, %v", recovery, err)
	}
	if err := MarkReady(dataDir, "1.1.0"); err != nil {
		t.Fatal(err)
	}
	recovery, err = RecoverPendingUpdate(context.Background(), current, dataDir, "1.1.0", "")
	if err != nil || recovery.State != "finalized" {
		t.Fatalf("ready recovery = %#v, %v", recovery, err)
	}
	if _, err := os.Lstat(previousPath(current)); !os.IsNotExist(err) {
		t.Fatalf("previous binary remains after finalization: %v", err)
	}
}

func TestConsumePendingWindowsAttemptIsSingleUse(t *testing.T) {
	installDir := t.TempDir()
	current := filepath.Join(installDir, "wordList.exe")
	if err := os.WriteFile(current, []byte("candidate"), 0755); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(current)
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dataDir, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updateMarkerPath(dataDir, "1.1.0", ".attempt"), []byte("1.1.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(PendingUpdate{PreviousVersion: "1.0.0", AttemptedVersion: "1.1.0", InstallPath: resolved, Attempt: "1.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingPath(resolved), record, 0600); err != nil {
		t.Fatal(err)
	}
	version, err := ConsumePendingUpdateAttempt(resolved, "1.1.0", dataDir)
	if err != nil || version != "1.1.0" {
		t.Fatalf("first consume = %q, %v", version, err)
	}
	if _, err := os.Lstat(updateMarkerPath(dataDir, "1.1.0", ".attempt")); !os.IsNotExist(err) {
		t.Fatalf("attempt marker remains after consumption: %v", err)
	}
	if _, err := os.Lstat(updateMarkerPath(dataDir, "1.1.0", ".attempt.consumed")); err != nil {
		t.Fatalf("consumed marker missing: %v", err)
	}
	version, err = ConsumePendingUpdateAttempt(resolved, "1.1.0", dataDir)
	if err != nil || version != "" {
		t.Fatalf("replayed consume = %q, %v", version, err)
	}
}

func TestRollbackNoticeIsConsumedOnce(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dataDir, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	recovery := Recovery{State: "rolled_back", Pending: PendingUpdate{PreviousVersion: "1.0.0", AttemptedVersion: "1.1.0"}, FailureStage: "readiness", Reason: "candidate did not reach readiness"}
	if err := WriteRollbackNotice(dataDir, recovery); err != nil {
		t.Fatal(err)
	}
	consumed, err := ConsumeRollbackNotice(dataDir)
	if err != nil || consumed == nil || consumed.Pending.AttemptedVersion != "1.1.0" {
		t.Fatalf("first rollback notice consume = %#v, %v", consumed, err)
	}
	consumed, err = ConsumeRollbackNotice(dataDir)
	if err != nil || consumed != nil {
		t.Fatalf("replayed rollback notice consume = %#v, %v", consumed, err)
	}
}

func TestPendingUpdateWithoutReadyMarkerRestoresPreviousBinary(t *testing.T) {
	if !hasUpdatePrivileges() {
		t.Skip("system rollback requires an elevated process")
	}
	installDir, dataDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(installDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dataDir, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(installDir, "wordList")
	if err := os.WriteFile(current, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := preparePendingUpdate(current, "1.0.0", "1.1.0", dataDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte("candidate"), 0755); err != nil {
		t.Fatal(err)
	}
	recovery, err := RecoverPendingUpdate(context.Background(), current, dataDir, "1.1.0", "")
	if err != nil || recovery.State != "rolled_back" {
		t.Fatalf("rollback recovery = %#v, %v", recovery, err)
	}
	contents, err := os.ReadFile(current)
	if err != nil || string(contents) != "old" {
		t.Fatalf("restored executable = %q, %v", contents, err)
	}
}

func TestPerUserPendingUpdateRestoresWithoutElevation(t *testing.T) {
	if runtime.GOOS == "windows" || hasUpdatePrivileges() {
		t.Skip("per-user recovery requires a non-elevated Unix process")
	}
	installDir, dataDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(installDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dataDir, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(installDir, "wordList")
	if err := os.WriteFile(current, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := preparePendingUpdate(current, "1.0.0", "1.1.0", dataDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte("candidate"), 0700); err != nil {
		t.Fatal(err)
	}
	recovery, err := RecoverPendingUpdate(context.Background(), current, dataDir, "1.1.0", "")
	if err != nil || recovery.State != "rolled_back" {
		t.Fatalf("per-user recovery = %#v, %v", recovery, err)
	}
	contents, err := os.ReadFile(current)
	if err != nil || string(contents) != "old" {
		t.Fatalf("restored per-user executable = %q, %v", contents, err)
	}
}

func TestOpenStagedFileRejectsSymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	link := filepath.Join(directory, "link")
	if err := os.WriteFile(target, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	owner, err := fileOwner(directory)
	if err != nil {
		t.Fatal(err)
	}
	if file, err := openStagedFile(link, owner); err == nil {
		_ = file.Close()
		t.Fatal("staged symlink was accepted")
	}
}

func TestApplyStagedUpdateVerifiesPublishedChecksumAndReplacesBinary(t *testing.T) {
	if !hasUpdatePrivileges() {
		t.Skip("staged update application requires elevated privileges")
	}
	installDir := t.TempDir()
	if err := os.Chmod(installDir, 0755); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(installDir, "wordList")
	if err := os.WriteFile(currentPath, []byte("old binary"), 0755); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	stageDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	binary := []byte("new verified binary")
	digest := sha256.Sum256(binary)
	checksum := hex.EncodeToString(digest[:])
	publishedAt := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	metadata, err := json.Marshal(stagedMetadata{Version: "1.1.0", PublishedAt: publishedAt, SHA256: checksum})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "wordList.json"), metadata, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "wordList.new"), binary, 0755); err != nil {
		t.Fatal(err)
	}
	installTestHTTPClient(t, func(request *http.Request) (*http.Response, error) {
		if strings.HasSuffix(request.URL.Path, "/sha256.txt") {
			return testResponse(request, http.StatusOK, fmt.Sprintf("%s  %s\n", checksum, BinaryAssetName())), nil
		}
		release, _ := json.Marshal(Release{TagName: "1.1.0", PublishedAt: publishedAt, Assets: []Asset{
			{Name: BinaryAssetName(), BrowserDownloadURL: "https://github.com/apimgr/wordList/releases/download/1.1.0/" + BinaryAssetName()},
			{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/apimgr/wordList/releases/download/1.1.0/sha256.txt"},
		}})
		return testResponse(request, http.StatusOK, string(release)), nil
	})
	if err := ApplyStagedUpdate(context.Background(), dataDir, currentPath, "1.0.0", 0); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(binary) {
		t.Fatalf("installed binary = %q", got)
	}
	if StagedUpdateExists(dataDir) {
		t.Fatal("successful staged update payload was not removed")
	}
	if info, err := os.Stat(filepath.Join(dataDir, "update")); err != nil || !info.IsDir() {
		t.Fatalf("update readiness marker directory was not preserved: %v", err)
	}
}
