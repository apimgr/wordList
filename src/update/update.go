// Package update checks GitHub releases and stages checksum-verified binaries.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/paths"
	svcmgr "github.com/apimgr/wordList/src/svcmgr"
)

const (
	repository = "https://api.github.com/repos/apimgr/wordList"
	assetLimit = 1 << 30
)

var numericTag = regexp.MustCompile(`^[vV]?([0-9]+(?:\.[0-9]+)*(?:-[0-9A-Za-z.-]+)?)$`)

// Release is the subset of GitHub release metadata needed by the updater.
type Release struct {
	TagName     string    `json:"tag_name"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []Asset   `json:"assets"`
}

// Asset is a downloadable release artifact.
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type stagedMetadata struct {
	Version     string    `json:"version"`
	PublishedAt time.Time `json:"published_at"`
	SHA256      string    `json:"sha256"`
}

type rollbackMetadata struct {
	Version string `json:"version"`
	GOOS    string `json:"goos"`
	GOARCH  string `json:"goarch"`
	Owner   string `json:"owner"`
	Mode    uint32 `json:"mode"`
	SHA256  string `json:"sha256"`
}

var httpClient = &http.Client{
	Timeout: 2 * time.Minute,
	CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) >= 10 || request.URL.Scheme != "https" || !allowedGitHubHost(request.URL.Hostname()) {
			return errors.New("release download redirected to an untrusted URL")
		}
		return nil
	},
}

// NormalizeBranch canonicalizes the supported aliases for the devel channel.
func NormalizeBranch(branch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(branch)) {
	case "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", fmt.Errorf("unsupported update channel %q (valid: stable, beta, devel)", branch)
	}
}

// CheckForUpdate returns the newest release newer than the current build.
// Channels are cumulative: beta includes stable, and devel includes beta and stable.
// buildEpoch is used to detect a newer rolling devel release.
func CheckForUpdate(ctx context.Context, currentVersion, branch string, buildEpoch int64) (*Release, error) {
	channel, err := NormalizeBranch(branch)
	if err != nil {
		return nil, err
	}
	endpoint := repository + "/releases/latest"
	if channel != "stable" {
		endpoint = repository + "/releases?per_page=100"
	}
	var releases []Release
	if channel == "stable" {
		var one Release
		if err := getJSON(ctx, endpoint, &one); err != nil {
			if isNotFound(err) {
				return nil, nil
			}
			return nil, err
		}
		releases = []Release{one}
	} else if err := getJSON(ctx, endpoint, &releases); err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, err
	}

	var newest *Release
	for index := range releases {
		release := releases[index]
		if !belongsToChannel(release, channel) || !releaseIsNewer(release, currentVersion, buildEpoch, channel) {
			continue
		}
		if newest == nil || release.PublishedAt.After(newest.PublishedAt) {
			copy := release
			newest = &copy
		}
	}
	return newest, nil
}

// NewestEligibleRelease applies the scheduled check's defer window. Manual checks
// should use CheckForUpdate directly and therefore ignore deferDays.
func NewestEligibleRelease(ctx context.Context, currentVersion, branch string, buildEpoch int64, deferDays int, now time.Time) (*Release, error) {
	if deferDays < 0 || deferDays > 365 {
		return nil, fmt.Errorf("defer days must be between 0 and 365")
	}
	channel, err := NormalizeBranch(branch)
	if err != nil {
		return nil, err
	}
	latest, err := CheckForUpdate(ctx, currentVersion, channel, buildEpoch)
	if err != nil || latest == nil || channel == "devel" || now.Sub(latest.PublishedAt) >= time.Duration(deferDays)*24*time.Hour {
		return latest, err
	}
	// A newer release may still be too young while an older release is eligible.
	endpoint := repository + "/releases?per_page=100"
	var releases []Release
	if err := getJSON(ctx, endpoint, &releases); err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	cutoff := now.Add(-time.Duration(deferDays) * 24 * time.Hour)
	for index := range releases {
		release := releases[index]
		if belongsToChannel(release, channel) && !release.PublishedAt.After(cutoff) && releaseIsNewer(release, currentVersion, buildEpoch, channel) {
			copy := release
			return &copy, nil
		}
	}
	return nil, nil
}

// StageUpdate downloads a release binary, verifies its published SHA-256, and
// writes the staged binary and metadata under dataDir/update.
func StageUpdate(ctx context.Context, release *Release, dataDir string) error {
	if release == nil || strings.TrimSpace(release.TagName) == "" {
		return errors.New("release metadata is required")
	}
	assetName := BinaryAssetName()
	binaryURL, checksumURL, err := releaseURLs(release, assetName)
	if err != nil {
		return err
	}
	tmpDir, err := projectTempDir()
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	tmpPath := filepath.Join(tmpDir, assetName)
	hash, err := downloadAndVerify(ctx, binaryURL, checksumURL, assetName, tmpPath)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0755); err != nil {
			return fmt.Errorf("set staged binary permissions: %w", err)
		}
	}
	dataInfo, err := os.Lstat(dataDir)
	if err != nil || !dataInfo.IsDir() || dataInfo.Mode()&os.ModeSymlink != 0 {
		if err != nil {
			return fmt.Errorf("inspect data directory: %w", err)
		}
		return errors.New("update data path must be a real directory")
	}
	stageDir := filepath.Join(dataDir, "update")
	newStageDir, err := os.MkdirTemp(dataDir, ".wordList-update-")
	if err != nil {
		return fmt.Errorf("create update staging directory: %w", err)
	}
	if err := os.Chmod(newStageDir, 0700); err != nil {
		_ = os.RemoveAll(newStageDir)
		return fmt.Errorf("secure update staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(newStageDir) }()
	if err := replaceFile(tmpPath, filepath.Join(newStageDir, "wordList.new"), 0755); err != nil {
		return fmt.Errorf("write staged binary: %w", err)
	}
	metadata := stagedMetadata{Version: release.TagName, PublishedAt: release.PublishedAt.UTC(), SHA256: hash}
	data, err := json.Marshal(metadata)
	if err != nil {
		return fmt.Errorf("encode staged update metadata: %w", err)
	}
	if err := writeAtomic(filepath.Join(newStageDir, "wordList.json"), data, 0600); err != nil {
		return fmt.Errorf("write staged update metadata: %w", err)
	}
	if err := syncDirectory(newStageDir); err != nil {
		return fmt.Errorf("sync staged update: %w", err)
	}
	oldStageDir := filepath.Join(dataDir, ".wordList-update-old")
	if info, err := os.Lstat(oldStageDir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("previous update staging path is not a real directory")
		}
		if err := os.RemoveAll(oldStageDir); err != nil {
			return fmt.Errorf("remove previous staging directory: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect previous staging directory: %w", err)
	}
	if info, err := os.Lstat(stageDir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("existing update staging path is not a real directory")
		}
		if err := os.Rename(stageDir, oldStageDir); err != nil {
			return fmt.Errorf("preserve previous staging directory: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect update staging directory: %w", err)
	}
	if err := os.Rename(newStageDir, stageDir); err != nil {
		if _, statErr := os.Lstat(oldStageDir); statErr == nil {
			_ = os.Rename(oldStageDir, stageDir)
		}
		return fmt.Errorf("publish staged update: %w", err)
	}
	if err := syncDirectory(dataDir); err != nil {
		return fmt.Errorf("sync update data directory: %w", err)
	}
	if err := os.RemoveAll(oldStageDir); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove previous staged update: %w", err)
	}
	return nil
}

// ApplyStagedUpdate verifies and replaces the current executable with a staged
// release. The caller should re-exec after success and should invoke this during
// the privileged startup phase only.
func ApplyStagedUpdate(ctx context.Context, dataDir, currentPath, currentVersion string, buildEpoch int64) (returnErr error) {
	if !hasUpdatePrivileges() {
		return errors.New("applying a staged update requires an elevated startup")
	}
	dataInfo, err := os.Lstat(dataDir)
	if err != nil || !dataInfo.IsDir() || dataInfo.Mode()&os.ModeSymlink != 0 {
		if err != nil {
			return fmt.Errorf("inspect data directory: %w", err)
		}
		return errors.New("update data path must be a real directory")
	}
	stageDir := filepath.Join(dataDir, "update")
	succeeded := false
	defer func() {
		if !succeeded {
			if err := removeStagedPayload(stageDir); err != nil {
				returnErr = errors.Join(returnErr, fmt.Errorf("remove failed staged update payload: %w", err))
			}
		}
	}()
	if err := requirePrivateDirectory(stageDir); err != nil {
		return err
	}
	dataOwner, err := fileOwner(dataDir)
	if err != nil {
		return fmt.Errorf("inspect update data owner: %w", err)
	}
	stageOwner, err := fileOwner(stageDir)
	if err != nil || stageOwner != dataOwner {
		return errors.New("staged update directory owner does not match the service data owner")
	}
	metadataPath := filepath.Join(stageDir, "wordList.json")
	metadataFile, err := openStagedFile(metadataPath, dataOwner)
	if err != nil {
		return fmt.Errorf("open staged update metadata: %w", err)
	}
	data, readErr := io.ReadAll(io.LimitReader(metadataFile, 1<<20+1))
	closeErr := metadataFile.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return fmt.Errorf("read staged update metadata: %w", err)
	}
	if len(data) > 1<<20 {
		return errors.New("staged update metadata exceeds size limit")
	}
	var metadata stagedMetadata
	if err := json.Unmarshal(data, &metadata); err != nil || metadata.Version == "" || !validSHA256(metadata.SHA256) {
		return errors.New("staged update metadata is invalid")
	}
	if metadata.Version == currentVersion && metadata.Version != "devel" || metadata.Version != "devel" && !tagIsNewer(metadata.Version, currentVersion) {
		return errors.New("staged update is not newer than the running version")
	}
	if metadata.Version == "devel" && metadata.PublishedAt.Unix() <= buildEpoch {
		return errors.New("staged devel update is not newer than the running build")
	}
	newBinary := filepath.Join(stageDir, "wordList.new")
	resolvedCurrent, err := filepath.EvalSymlinks(currentPath)
	if err != nil {
		return fmt.Errorf("resolve current executable: %w", err)
	}
	currentDir := filepath.Dir(resolvedCurrent)
	dirInfo, err := os.Lstat(currentDir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		if err != nil {
			return fmt.Errorf("inspect current executable directory: %w", err)
		}
		return errors.New("current executable directory must be a real directory")
	}
	if err := validateInstallDirectory(currentDir, dirInfo); err != nil {
		return err
	}
	trustedChecksum, publishedAt, err := publishedChecksum(ctx, metadata.Version, BinaryAssetName())
	if err != nil {
		return fmt.Errorf("independently verify staged release checksum: %w", err)
	}
	if !strings.EqualFold(metadata.SHA256, trustedChecksum) {
		return errors.New("staged checksum does not match the published release checksum")
	}
	if !metadata.PublishedAt.Equal(publishedAt) {
		return errors.New("staged release publication time does not match GitHub")
	}
	verified, err := os.CreateTemp(currentDir, ".wordList-verified-*")
	if err != nil {
		return fmt.Errorf("create trusted update copy: %w", err)
	}
	verifiedPath := verified.Name()
	defer func() { _ = os.Remove(verifiedPath) }()
	if err := verified.Chmod(0600); err != nil {
		_ = verified.Close()
		return fmt.Errorf("secure trusted update copy: %w", err)
	}
	stagedFile, err := openStagedFile(newBinary, dataOwner)
	if err != nil {
		_ = verified.Close()
		return fmt.Errorf("open staged update: %w", err)
	}
	stagedInfo, statErr := stagedFile.Stat()
	if statErr != nil || stagedInfo.Size() <= 0 || stagedInfo.Size() > assetLimit {
		_ = stagedFile.Close()
		_ = verified.Close()
		return errors.New("staged update binary size is invalid")
	}
	copySize, copyErr := io.Copy(verified, io.LimitReader(stagedFile, assetLimit+1))
	closeSourceErr := stagedFile.Close()
	if copyErr == nil && copySize > assetLimit {
		copyErr = errors.New("staged update binary exceeds size limit")
	}
	if copyErr != nil {
		_ = verified.Close()
		return fmt.Errorf("copy staged update into trusted directory: %w", copyErr)
	}
	if closeSourceErr != nil {
		_ = verified.Close()
		return fmt.Errorf("close staged update: %w", closeSourceErr)
	}
	if err := verified.Sync(); err != nil {
		_ = verified.Close()
		return fmt.Errorf("sync trusted update copy: %w", err)
	}
	if err := verified.Close(); err != nil {
		return fmt.Errorf("close trusted update copy: %w", err)
	}
	if err := VerifyChecksum(verifiedPath, trustedChecksum); err != nil {
		return err
	}
	if err := preparePendingUpdate(resolvedCurrent, currentVersion, metadata.Version, dataDir); err != nil {
		return err
	}
	if err := replaceBinary(resolvedCurrent, verifiedPath); err != nil {
		_ = os.Remove(pendingPath(resolvedCurrent))
		_ = os.Remove(previousPath(resolvedCurrent))
		return err
	}
	succeeded = true
	if err := removeStagedPayload(stageDir); err != nil {
		return fmt.Errorf("remove applied update payload: %w", err)
	}
	if err := syncDirectory(stageDir); err != nil {
		return fmt.Errorf("sync update marker directory: %w", err)
	}
	return nil
}

func removeStagedPayload(stageDir string) error {
	var result error
	for _, name := range []string{"wordList.new", "wordList.json"} {
		path := filepath.Join(stageDir, name)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			result = errors.Join(result, err)
		}
	}
	return result
}

// StagedUpdateExists reports whether a staged update path exists, without following symlinks.
func StagedUpdateExists(dataDir string) bool {
	stageDir := filepath.Join(dataDir, "update")
	if requirePrivateDirectory(stageDir) != nil {
		return false
	}
	return requireRegularFile(filepath.Join(stageDir, "wordList.new")) == nil && requireRegularFile(filepath.Join(stageDir, "wordList.json")) == nil
}

// StagedVersion returns the version label from a private, validated staging directory.
func StagedVersion(dataDir string) (string, error) {
	stageDir := filepath.Join(dataDir, "update")
	if err := requirePrivateDirectory(stageDir); err != nil {
		return "", err
	}
	metadataPath := filepath.Join(stageDir, "wordList.json")
	if err := requireRegularFile(metadataPath); err != nil {
		return "", err
	}
	data, err := os.ReadFile(metadataPath)
	if err != nil {
		return "", fmt.Errorf("read staged update metadata: %w", err)
	}
	var metadata stagedMetadata
	if err := json.Unmarshal(data, &metadata); err != nil || metadata.Version == "" || !validSHA256(metadata.SHA256) {
		return "", errors.New("staged update metadata is invalid")
	}
	return metadata.Version, nil
}

func publishedChecksum(ctx context.Context, version, assetName string) (string, time.Time, error) {
	var release Release
	endpoint := repository + "/releases/tags/" + url.PathEscape(version)
	if err := getJSON(ctx, endpoint, &release); err != nil {
		return "", time.Time{}, err
	}
	if release.TagName != version {
		return "", time.Time{}, errors.New("GitHub release tag does not match staged version")
	}
	_, checksumURL, err := releaseURLs(&release, assetName)
	if err != nil {
		return "", time.Time{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return "", time.Time{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("release checksum download returned HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil {
		return "", time.Time{}, err
	}
	if len(data) > 1<<20 {
		return "", time.Time{}, errors.New("release checksum file exceeds size limit")
	}
	checksum, err := expectedChecksum(string(data), assetName)
	return checksum, release.PublishedAt.UTC(), err
}

// InstallRelease downloads and installs a release immediately. It is intended
// for an explicit operator command; scheduled service checks should use StageUpdate.
func InstallRelease(ctx context.Context, release *Release, currentVersion string) error {
	return InstallReleaseWithReplacement(ctx, release, currentVersion, replaceBinary)
}

// InstallReleaseWithReplacement performs update state and staging writes as
// the caller, using replace only for the installed binary and its sibling.
func InstallReleaseWithReplacement(ctx context.Context, release *Release, currentVersion string, replace func(string, string) error) error {
	if release == nil {
		return errors.New("release metadata is required")
	}
	if replace == nil {
		return errors.New("binary replacement function is required")
	}
	if !validUpdateVersion(release.TagName) || !tagIsNewer(release.TagName, currentVersion) {
		return errors.New("release version must be valid and newer than the installed version")
	}
	currentPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find current executable: %w", err)
	}
	if err := validateManualInstallPath(currentPath); err != nil {
		return err
	}
	assetName := BinaryAssetName()
	binaryURL, checksumURL, err := releaseURLs(release, assetName)
	if err != nil {
		return err
	}
	tmpDir, err := projectTempDir()
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	newPath := filepath.Join(tmpDir, assetName)
	if _, err := downloadAndVerify(ctx, binaryURL, checksumURL, assetName, newPath); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(newPath, 0755); err != nil {
			return fmt.Errorf("set downloaded binary permissions: %w", err)
		}
	}
	dataDir := paths.DataDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0700); err != nil {
		return fmt.Errorf("create update state directory: %w", err)
	}
	if err := os.Chmod(updateDir, 0700); err != nil {
		return fmt.Errorf("secure update state directory: %w", err)
	}
	if err := requirePrivateDirectory(updateDir); err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(currentPath)
	if err != nil {
		return fmt.Errorf("resolve installed executable: %w", err)
	}
	if err := preparePendingUpdate(resolved, currentVersion, release.TagName, dataDir); err != nil {
		return err
	}
	rollbackPending := true
	defer func() {
		if rollbackPending {
			_ = os.Remove(pendingPath(resolved))
			_ = os.Remove(previousPath(resolved))
		}
	}()
	if err := replace(resolved, newPath); err != nil {
		return err
	}
	rollbackPending = false
	windowsService := runtime.GOOS == "windows" && hasUpdatePrivileges() && svcmgr.DetectServiceManager() == svcmgr.ServiceWindows
	userService := !hasUpdatePrivileges() && svcmgr.IsUserServiceInstalled()
	if windowsService || userService {
		if err := WriteAttemptMarker(dataDir, release.TagName); err != nil {
			return err
		}
		if err := restartService(); err != nil {
			return fmt.Errorf("restart service for update readiness check: %w", err)
		}
		ready, waitErr := waitForUpdateReady(ctx, dataDir, release.TagName, 90*time.Second)
		if ready {
			if err := appendUpdateAudit("update.installed", "success", currentVersion, release.TagName, "", ""); err != nil {
				return err
			}
			if _, err := RecoverPendingUpdate(ctx, resolved, dataDir, release.TagName, ""); err != nil {
				return fmt.Errorf("finalize ready update: %w", err)
			}
			return nil
		}
		if err := svcmgr.Stop(); err != nil {
			return fmt.Errorf("stop unhealthy updated service: %w", err)
		}
		failureReason := "candidate did not become ready within 90 seconds"
		if waitErr != nil {
			failureReason = "readiness wait was interrupted"
		}
		auditErr := appendUpdateAudit("update.rollback_started", "success", currentVersion, release.TagName, "readiness", failureReason)
		recovery, err := RecoverPendingUpdate(context.Background(), resolved, dataDir, release.TagName, "")
		if err != nil {
			auditErr = errors.Join(auditErr, appendUpdateAudit("update.rollback_failed", "failure", currentVersion, release.TagName, "restore", "previous binary could not be restored"))
			return errors.Join(fmt.Errorf("roll back unhealthy update: %w", err), auditErr)
		}
		noticeErr := WriteRollbackNotice(dataDir, recovery)
		if err := svcmgr.Start(); err != nil {
			failedAuditErr := appendUpdateAudit("update.rollback_failed", "failure", currentVersion, release.TagName, "restart", "restored service could not be started")
			return errors.Join(fmt.Errorf("restart restored service: %w", err), noticeErr, failedAuditErr, auditErr)
		}
		if err := appendUpdateAudit("update.rollback_completed", "success", currentVersion, release.TagName, recovery.FailureStage, recovery.Reason); err != nil {
			auditErr = errors.Join(auditErr, err)
		}
		auditErr = errors.Join(auditErr, noticeErr)
		return errors.Join(errors.New("updated service did not become ready; previous version restored"), auditErr)
	}
	if !hasUpdatePrivileges() {
		if err := WriteAttemptMarker(dataDir, release.TagName); err != nil {
			return err
		}
	}
	if err := restartAfterUpdate(); err != nil {
		return err
	}
	return nil
}

// ReplaceInstalledBinary replaces the current executable with a staged binary.
func ReplaceInstalledBinary(currentPath, candidatePath string) error {
	return replaceBinary(currentPath, candidatePath)
}

func waitForUpdateReady(ctx context.Context, dataDir, version string, timeout time.Duration) (bool, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		ready := filepath.Join(dataDir, "update", version+".ready")
		if err := validateOwnerOnlyMarker(ready, dataDir); err == nil {
			data, readErr := os.ReadFile(ready)
			if readErr != nil {
				return false, readErr
			}
			if strings.TrimSpace(string(data)) == version {
				return true, nil
			}
		} else if !os.IsNotExist(err) {
			return false, err
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-deadline.C:
			return false, nil
		case <-ticker.C:
		}
	}
}

func appendUpdateAudit(eventName, result, previous, attempted, stage, reason string) error {
	logger, err := audit.Open(paths.LogDir())
	if err != nil {
		return fmt.Errorf("open update audit log: %w", err)
	}
	details := map[string]any{"previous_version": previous, "attempted_version": attempted}
	if stage != "" {
		details["failure_stage"] = stage
	}
	if reason != "" {
		details["reason"] = reason
	}
	_, appendErr := logger.Append(audit.Event{Event: eventName, Category: "server", Severity: "info", Actor: audit.Actor{Type: "system"}, Result: result, Details: details})
	closeErr := logger.Close()
	if err := errors.Join(appendErr, closeErr); err != nil {
		return fmt.Errorf("write update audit event: %w", err)
	}
	return nil
}

type rollbackSlotBackup struct {
	paths    [2]string
	backup   [2]string
	exists   [2]bool
	dir      string
	prepared bool
}

func installWithRollbackSnapshot(currentPath, candidatePath, currentVersion, configDir string) error {
	backup, err := preserveRollbackSlot(currentPath, configDir)
	if err != nil {
		return err
	}
	if err := createRollbackSnapshot(currentPath, currentVersion, configDir); err != nil {
		return errors.Join(fmt.Errorf("snapshot current binary for rollback: %w", err), backup.restore())
	}
	if err := replaceBinary(currentPath, candidatePath); err != nil {
		return errors.Join(err, backup.restore())
	}
	if err := backup.commit(); err != nil {
		return fmt.Errorf("remove previous rollback snapshot backup: %w", err)
	}
	return nil
}

func rollbackSlotPaths(currentPath, configDir string) ([2]string, error) {
	paths := [2]string{currentPath + ".previous", currentPath + ".previous.json"}
	if hasUpdatePrivileges() {
		return paths, nil
	}
	owner, err := fileOwner(currentPath)
	if err != nil {
		return paths, err
	}
	paths[0], paths[1] = userRollbackPaths(configDir)
	if err := ensureUserRollbackDirectory(configDir, filepath.Dir(paths[0]), owner); err != nil {
		return paths, err
	}
	return paths, nil
}

func preserveRollbackSlot(currentPath, configDir string) (slot *rollbackSlotBackup, retErr error) {
	paths, err := rollbackSlotPaths(currentPath, configDir)
	if err != nil {
		return nil, err
	}
	backup := &rollbackSlotBackup{paths: paths, dir: filepath.Dir(paths[0])}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, backup.restore())
		}
	}()
	for index, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect existing rollback file: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0600 {
			return nil, errors.New("existing rollback files must be regular owner-only files")
		}
		tmp, err := os.CreateTemp(backup.dir, ".rollback-preserved-*")
		if err != nil {
			return nil, err
		}
		backupPath := tmp.Name()
		if err := tmp.Chmod(0600); err != nil {
			_ = tmp.Close()
			_ = os.Remove(backupPath)
			return nil, err
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(backupPath)
			return nil, err
		}
		if err := os.Remove(backupPath); err != nil {
			return nil, err
		}
		if err := os.Rename(path, backupPath); err != nil {
			_ = os.Remove(backupPath)
			return nil, err
		}
		backup.backup[index], backup.exists[index] = backupPath, true
	}
	backup.prepared = true
	return backup, nil
}

func (backup *rollbackSlotBackup) restore() error {
	var result error
	for index, path := range backup.paths {
		if backup.prepared || backup.exists[index] {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				result = errors.Join(result, err)
			}
		}
		if backup.exists[index] {
			if err := os.Rename(backup.backup[index], path); err != nil {
				result = errors.Join(result, err)
			}
		}
	}
	if err := syncDirectory(backup.dir); err != nil {
		result = errors.Join(result, err)
	}
	return result
}

func (backup *rollbackSlotBackup) commit() error {
	var result error
	for index := range backup.backup {
		if backup.exists[index] {
			if err := os.Remove(backup.backup[index]); err != nil && !os.IsNotExist(err) {
				result = errors.Join(result, err)
			}
		}
	}
	if err := syncDirectory(backup.dir); err != nil {
		result = errors.Join(result, err)
	}
	return result
}

// Rollback restores the last verified pre-update executable after validating
// its owner-only metadata and digest against this installation.
func Rollback(currentPath, currentVersion, configDir string) error {
	if err := validateManualInstallPath(currentPath); err != nil {
		return err
	}
	snapshotPath := currentPath + ".previous"
	metadataPath := currentPath + ".previous.json"
	if !hasUpdatePrivileges() {
		snapshotPath, metadataPath = userRollbackPaths(configDir)
		owner, err := fileOwner(currentPath)
		if err != nil {
			return err
		}
		if err := ensureUserRollbackDirectory(configDir, filepath.Dir(snapshotPath), owner); err != nil {
			return err
		}
	}
	if err := requireRegularFile(snapshotPath); err != nil {
		return fmt.Errorf("rollback snapshot unavailable: %w", err)
	}
	if err := requireRegularFile(metadataPath); err != nil {
		return fmt.Errorf("rollback metadata unavailable: %w", err)
	}
	snapshotInfo, err := os.Lstat(snapshotPath)
	if err != nil {
		return fmt.Errorf("inspect rollback snapshot: %w", err)
	}
	metadataInfo, err := os.Lstat(metadataPath)
	if err != nil {
		return fmt.Errorf("inspect rollback metadata: %w", err)
	}
	if snapshotInfo.Mode().Perm() != 0600 || metadataInfo.Mode().Perm() != 0600 {
		return errors.New("rollback files must have owner-only permissions")
	}
	data, err := os.ReadFile(metadataPath)
	if err != nil {
		return fmt.Errorf("read rollback metadata: %w", err)
	}
	var metadata rollbackMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return errors.New("rollback metadata is invalid")
	}
	if metadata.Version == "" || metadata.GOOS != runtime.GOOS || metadata.GOARCH != runtime.GOARCH || metadata.Owner == "" || metadata.Mode == 0 || !validSHA256(metadata.SHA256) {
		return errors.New("rollback snapshot is incompatible")
	}
	owner, err := fileOwner(snapshotPath)
	if err != nil || owner != metadata.Owner {
		return errors.New("rollback snapshot ownership does not match metadata")
	}
	metadataOwner, err := fileOwner(metadataPath)
	if err != nil || metadataOwner != metadata.Owner {
		return errors.New("rollback metadata ownership does not match snapshot")
	}
	installedOwner, err := fileOwner(currentPath)
	if err != nil || installedOwner != metadata.Owner {
		return errors.New("rollback snapshot owner does not match installed executable")
	}
	if err := VerifyChecksum(snapshotPath, metadata.SHA256); err != nil {
		return fmt.Errorf("verify rollback snapshot: %w", err)
	}
	if metadata.Version == currentVersion {
		return errors.New("rollback snapshot matches the running version")
	}
	if err := restoreRollbackBinary(currentPath, snapshotPath, os.FileMode(metadata.Mode)); err != nil {
		return fmt.Errorf("restore rollback snapshot: %w", err)
	}
	return restartAfterUpdate()
}

func restoreRollbackBinary(currentPath, snapshotPath string, mode os.FileMode) error {
	if err := replaceBinary(currentPath, snapshotPath); err != nil {
		return err
	}
	if err := os.Chmod(currentPath, mode); err != nil {
		return fmt.Errorf("restore executable permissions: %w", err)
	}
	return syncDirectory(filepath.Dir(currentPath))
}

func userRollbackPaths(configDir string) (string, string) {
	dir := filepath.Join(configDir, "update", "rollback")
	return filepath.Join(dir, "wordList.previous"), filepath.Join(dir, "wordList.previous.json")
}

func createRollbackSnapshot(currentPath, version, configDir string) error {
	info, err := os.Lstat(currentPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		if err != nil {
			return fmt.Errorf("inspect installed binary: %w", err)
		}
		return errors.New("installed binary must be a regular non-symlink file")
	}
	owner, err := fileOwner(currentPath)
	if err != nil {
		return err
	}
	path, metadataPath := currentPath+".previous", currentPath+".previous.json"
	if !hasUpdatePrivileges() {
		path, metadataPath = userRollbackPaths(configDir)
		if err := ensureUserRollbackDirectory(configDir, filepath.Dir(path), owner); err != nil {
			return err
		}
	}
	dir := filepath.Dir(path)
	if hasUpdatePrivileges() {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create rollback directory: %w", err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".rollback-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	in, err := os.Open(currentPath)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	_, copyErr := io.Copy(tmp, in)
	closeErr := in.Close()
	if copyErr != nil {
		_ = tmp.Close()
		return copyErr
	}
	if closeErr != nil {
		_ = tmp.Close()
		return closeErr
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	digest, err := fileSHA256(tmpPath)
	if err != nil {
		return err
	}
	metadata := rollbackMetadata{Version: version, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Owner: owner, Mode: uint32(info.Mode().Perm()), SHA256: digest}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	metaTmp, err := os.CreateTemp(dir, ".rollback-meta-*")
	if err != nil {
		return err
	}
	metaPath := metaTmp.Name()
	defer func() { _ = os.Remove(metaPath) }()
	if err := metaTmp.Chmod(0600); err != nil {
		_ = metaTmp.Close()
		return err
	}
	if _, err := metaTmp.Write(encoded); err != nil {
		_ = metaTmp.Close()
		return err
	}
	if err := metaTmp.Sync(); err != nil {
		_ = metaTmp.Close()
		return err
	}
	if err := metaTmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	if err := os.Rename(metaPath, metadataPath); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func ensureUserRollbackDirectory(configDir, rollbackDir, expectedOwner string) error {
	configPath, err := filepath.Abs(configDir)
	if err != nil {
		return fmt.Errorf("resolve user config directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(configPath)
	if err != nil || resolved != configPath {
		return errors.New("user config directory must exist without symlinks")
	}
	configInfo, err := os.Lstat(configPath)
	if err != nil || !configInfo.IsDir() || configInfo.Mode()&os.ModeSymlink != 0 || configInfo.Mode().Perm()&0077 != 0 {
		return errors.New("user config directory must be a private real directory")
	}
	owner, err := fileOwner(configPath)
	if err != nil || owner != expectedOwner {
		return errors.New("user config directory owner does not match installed executable")
	}
	for _, path := range []string{filepath.Join(configPath, "update"), rollbackDir} {
		if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
			return fmt.Errorf("create private rollback directory: %w", err)
		}
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 {
			return errors.New("user rollback directories must be private real directories")
		}
		owner, err := fileOwner(path)
		if err != nil || owner != expectedOwner {
			return errors.New("user rollback directory owner does not match installed executable")
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RestartService asks the detected service manager to restart this application.
func RestartService() error { return restartService() }

// BinaryAssetName returns the release artifact name for this operating system and architecture.
func BinaryAssetName() string {
	name := "wordList-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

func restartArgs(args []string) []string {
	result := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if strings.HasPrefix(arg, "--update=") {
			if strings.TrimPrefix(arg, "--update=") == "branch" && index+1 < len(args) {
				index++
			}
			continue
		}
		if arg == "--update" {
			if index+1 < len(args) {
				index++
				if args[index] == "branch" && index+1 < len(args) {
					index++
				}
			}
			continue
		}
		if arg == "--maintenance" && index+1 < len(args) && args[index+1] == "update" {
			index++
			if index+1 < len(args) && args[index+1] == "branch" {
				index++
				if index+1 < len(args) {
					index++
				}
			}
			continue
		}
		result = append(result, arg)
	}
	return result
}

// VerifyChecksum verifies a file against an expected SHA-256 digest.
func VerifyChecksum(path, expected string) error {
	if !validSHA256(expected) {
		return errors.New("expected SHA-256 checksum is malformed")
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open file for checksum verification: %w", err)
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return fmt.Errorf("hash file: %w", err)
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("checksum mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}

// ReplaceBinary atomically installs a staged binary at currentPath.
func ReplaceBinary(currentPath, stagedPath string) error {
	return replaceBinary(currentPath, stagedPath)
}

func getJSON(ctx context.Context, endpoint string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request GitHub releases: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub releases returned HTTP %d", resp.StatusCode)
	}
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 10<<20))
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode GitHub release data: %w", err)
	}
	return nil
}

var errNotFound = errors.New("release not found")

func isNotFound(err error) bool { return errors.Is(err, errNotFound) }

func belongsToChannel(release Release, channel string) bool {
	stable := !release.Prerelease && numericTag.MatchString(release.TagName)
	beta := release.Prerelease && strings.HasSuffix(strings.ToLower(release.TagName), "-beta")
	devel := release.TagName == "devel"
	switch channel {
	case "stable":
		return stable
	case "beta":
		return stable || beta
	case "devel":
		return stable || beta || devel
	default:
		return false
	}
}

func releaseIsNewer(release Release, currentVersion string, buildEpoch int64, channel string) bool {
	if release.TagName == "devel" {
		return channel == "devel" && release.PublishedAt.Unix() > buildEpoch
	}
	if channel != "stable" && isBetaTag(release.TagName) != isBetaTag(currentVersion) {
		return release.PublishedAt.Unix() > buildEpoch
	}
	return tagIsNewer(release.TagName, currentVersion)
}

func isBetaTag(tag string) bool { return strings.HasSuffix(strings.ToLower(tag), "-beta") }

func tagIsNewer(candidate, current string) bool {
	candidate = strings.TrimPrefix(strings.TrimPrefix(candidate, "v"), "V")
	current = strings.TrimPrefix(strings.TrimPrefix(current, "v"), "V")
	if candidate == current {
		return false
	}
	left, okLeft := numericPrefix(candidate)
	right, okRight := numericPrefix(current)
	if !okLeft || !okRight {
		return false
	}
	for index := 0; index < len(left) || index < len(right); index++ {
		var a, b int64
		if index < len(left) {
			a = left[index]
		}
		if index < len(right) {
			b = right[index]
		}
		if a != b {
			return a > b
		}
	}
	// For equal numeric versions, a stable release is newer than its prerelease.
	return strings.Contains(current, "-") && !strings.Contains(candidate, "-")
}

func numericPrefix(value string) ([]int64, bool) {
	value = strings.SplitN(value, "-", 2)[0]
	parts := strings.Split(value, ".")
	if len(parts) == 0 {
		return nil, false
	}
	numbers := make([]int64, len(parts))
	for index, part := range parts {
		number, err := strconv.ParseInt(part, 10, 64)
		if err != nil {
			return nil, false
		}
		numbers[index] = number
	}
	return numbers, true
}

func releaseURLs(release *Release, binaryName string) (string, string, error) {
	var binaryURL, checksumURL string
	for _, asset := range release.Assets {
		if asset.Name == binaryName {
			binaryURL = asset.BrowserDownloadURL
		}
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if binaryURL == "" {
		return "", "", fmt.Errorf("release has no binary for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	if checksumURL == "" {
		return "", "", errors.New("release has no sha256.txt asset")
	}
	if !trustedAssetURL(binaryURL) || !trustedAssetURL(checksumURL) {
		return "", "", errors.New("release contains an untrusted asset URL")
	}
	return binaryURL, checksumURL, nil
}

func trustedAssetURL(raw string) bool {
	if !trustedURL(raw) {
		return false
	}
	parsed, err := url.Parse(raw)
	return err == nil && strings.EqualFold(parsed.Hostname(), "github.com") && strings.HasPrefix(parsed.EscapedPath(), "/apimgr/wordList/releases/download/")
}

func downloadAndVerify(ctx context.Context, binaryURL, checksumURL, binaryName, destination string) (string, error) {
	if err := download(ctx, binaryURL, destination, assetLimit); err != nil {
		return "", fmt.Errorf("download release binary: %w", err)
	}
	checksumPath := destination + ".sha256"
	if err := download(ctx, checksumURL, checksumPath, 1<<20); err != nil {
		return "", fmt.Errorf("download release checksums: %w", err)
	}
	defer func() { _ = os.Remove(checksumPath) }()
	data, err := os.ReadFile(checksumPath)
	if err != nil {
		return "", fmt.Errorf("read release checksums: %w", err)
	}
	expected, err := expectedChecksum(string(data), binaryName)
	if err != nil {
		return "", err
	}
	if err := VerifyChecksum(destination, expected); err != nil {
		return "", err
	}
	return strings.ToLower(expected), nil
}

func expectedChecksum(contents, asset string) (string, error) {
	for _, line := range strings.Split(contents, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == asset && validSHA256(fields[0]) {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("release checksum file has no valid entry for %s", asset)
}

func download(ctx context.Context, source, destination string, limit int64) error {
	if !trustedURL(source) {
		return errors.New("download URL is not trusted")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}
	file, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(file, io.LimitReader(resp.Body, limit+1))
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(destination)
		return copyErr
	}
	info, err := os.Stat(destination)
	if err != nil || info.Size() > limit {
		_ = os.Remove(destination)
		if err != nil {
			return err
		}
		return fmt.Errorf("download exceeds the %d-byte limit", limit)
	}
	if closeErr != nil {
		_ = os.Remove(destination)
		return closeErr
	}
	return nil
}

func projectTempDir() (string, error) {
	path, err := paths.NewTempDir()
	if err != nil {
		return "", fmt.Errorf("create updater temp directory: %w", err)
	}
	return path, nil
}

func requirePrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect staged update directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return errors.New("staged update directory is not a private real directory")
	}
	return nil
}

func requireRegularFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect staged file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("staged update path is not a regular file")
	}
	return nil
}

func replaceFile(source, destination string, mode os.FileMode) error {
	if err := os.Chmod(source, mode); err != nil {
		return err
	}
	if err := os.Rename(source, destination); err != nil {
		return err
	}
	return nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".update-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := preserveFileSecurity(tmpPath, path); err != nil {
		return fmt.Errorf("preserve update record security: %w", err)
	}
	return os.Rename(tmpPath, path)
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func trustedURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || !allowedGitHubHost(parsed.Hostname()) {
		return false
	}
	return parsed.Port() == "" || parsed.Port() == "443"
}

func allowedGitHubHost(host string) bool {
	switch strings.ToLower(host) {
	case "api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return true
	default:
		return false
	}
}
