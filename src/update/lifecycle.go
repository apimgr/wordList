package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/apimgr/wordList/src/paths"
)

const UpdateAttemptEnv = "WORDLIST_UPDATE_ATTEMPT"

type PendingUpdate struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
	Attempt          string `json:"attempt,omitempty"`
}

type Recovery struct {
	State        string
	Pending      PendingUpdate
	FailureStage string
	Reason       string
}

func pendingPath(currentPath string) string  { return currentPath + ".update-pending.json" }
func previousPath(currentPath string) string { return currentPath + ".previous" }

func UpdateAttempt() string { return os.Getenv(UpdateAttemptEnv) }

func ConsumePendingUpdateAttempt(executable, currentVersion string, dataDirs ...string) (string, error) {
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return "", fmt.Errorf("resolve installed binary: %w", err)
	}
	path := pendingPath(resolved)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect pending update record: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0600 {
		return "", errors.New("pending update record must be a mode-0600 regular file")
	}
	recordOwner, err := fileOwner(path)
	if err != nil {
		return "", fmt.Errorf("inspect pending update owner: %w", err)
	}
	currentOwner, err := fileOwner(resolved)
	if err != nil || recordOwner != currentOwner {
		return "", errors.New("pending update owner does not match the installed binary")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read pending update record: %w", err)
	}
	var pending PendingUpdate
	if err := json.Unmarshal(data, &pending); err != nil || pending.InstallPath != resolved || pending.PreviousVersion == "" {
		return "", errors.New("pending update record is invalid")
	}
	if pending.Attempt != currentVersion || pending.AttemptedVersion != currentVersion {
		return "", nil
	}
	dataDir := paths.DataDir()
	if len(dataDirs) > 0 && strings.TrimSpace(dataDirs[0]) != "" {
		dataDir = dataDirs[0]
	}
	marker := updateMarkerPath(dataDir, currentVersion, ".attempt")
	consumed := updateMarkerPath(dataDir, currentVersion, ".attempt.consumed")
	if err := validateOwnerOnlyMarker(marker, dataDir); err != nil {
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("validate pending update attempt marker: %w", err)
		}
		if _, consumedErr := os.Lstat(consumed); consumedErr == nil {
			return "", nil
		} else if !os.IsNotExist(consumedErr) {
			return "", fmt.Errorf("inspect consumed update attempt marker: %w", consumedErr)
		}
		return "", nil
	}
	markerData, err := os.ReadFile(marker)
	if err != nil {
		return "", fmt.Errorf("read pending update attempt marker: %w", err)
	}
	if strings.TrimSpace(string(markerData)) != currentVersion {
		return "", nil
	}
	if err := os.Rename(marker, consumed); err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("consume pending update attempt marker: %w", err)
	}
	if err := syncDirectory(filepath.Dir(marker)); err != nil {
		return "", fmt.Errorf("sync consumed update attempt marker: %w", err)
	}
	return currentVersion, nil
}

func UpdateAttemptVersion(executable string) string {
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(pendingPath(resolved))
	if err != nil {
		return ""
	}
	var pending PendingUpdate
	if json.Unmarshal(data, &pending) != nil || pending.InstallPath != resolved {
		return ""
	}
	return pending.AttemptedVersion
}

func updateAttemptEnvironment(version string) []string {
	result := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, UpdateAttemptEnv+"=") {
			continue
		}
		result = append(result, entry)
	}
	if version != "" {
		result = append(result, UpdateAttemptEnv+"="+version)
	}
	return result
}

func preparePendingUpdate(currentPath, currentVersion, attemptedVersion string, dataDir string) error {
	resolved, err := filepath.EvalSymlinks(currentPath)
	if err != nil {
		return fmt.Errorf("resolve installed binary: %w", err)
	}
	currentPath = resolved
	info, err := os.Lstat(currentPath)
	if err != nil {
		return fmt.Errorf("inspect installed binary: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("installed binary must be a regular non-symlink file")
	}
	if _, err := os.Lstat(pendingPath(currentPath)); err == nil {
		return errors.New("a previous update is still pending")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect pending update: %w", err)
	}
	if _, err := os.Lstat(previousPath(currentPath)); err == nil {
		return errors.New("previous binary exists without a finalized update")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect previous binary: %w", err)
	}
	if err := copyExclusive(currentPath, previousPath(currentPath), info.Mode().Perm()); err != nil {
		return fmt.Errorf("preserve previous binary: %w", err)
	}
	ready := filepath.Join(dataDir, "update", attemptedVersion+".ready")
	if err := os.Remove(ready); err != nil && !os.IsNotExist(err) {
		_ = os.Remove(previousPath(currentPath))
		return fmt.Errorf("remove stale update readiness marker: %w", err)
	}
	pending := PendingUpdate{PreviousVersion: currentVersion, AttemptedVersion: attemptedVersion, InstallPath: currentPath}
	pending.Attempt = attemptedVersion
	data, err := json.Marshal(pending)
	if err != nil {
		_ = os.Remove(previousPath(currentPath))
		return err
	}
	if err := writeAtomic(pendingPath(currentPath), data, 0600); err != nil {
		_ = os.Remove(previousPath(currentPath))
		return fmt.Errorf("write pending update record: %w", err)
	}
	return nil
}

// WriteAttemptMarker creates the private one-shot marker consumed by a restarted service.
func WriteAttemptMarker(dataDir, version string) error {
	if !validUpdateVersion(version) {
		return errors.New("invalid update attempt version")
	}
	directory := filepath.Join(dataDir, "update")
	if err := requirePrivateDirectory(directory); err != nil {
		return err
	}
	dataOwner, err := fileOwner(dataDir)
	if err != nil {
		return fmt.Errorf("inspect update data owner: %w", err)
	}
	marker := updateMarkerPath(dataDir, version, ".attempt")
	for _, suffix := range []string{".attempt", ".attempt.consumed"} {
		if _, err := os.Lstat(updateMarkerPath(dataDir, version, suffix)); err == nil {
			return errors.New("update attempt marker already exists")
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect update attempt marker: %w", err)
		}
	}
	if err := writeAtomic(marker, []byte(version+"\n"), 0600); err != nil {
		return fmt.Errorf("write update attempt marker: %w", err)
	}
	owner, err := fileOwner(marker)
	if err != nil {
		_ = os.Remove(marker)
		return fmt.Errorf("inspect update attempt marker owner: %w", err)
	}
	if owner != dataOwner {
		if err := setFileOwner(marker, dataOwner); err != nil {
			_ = os.Remove(marker)
			return fmt.Errorf("set update attempt marker owner: %w", err)
		}
	}
	return syncDirectory(directory)
}

// WriteRollbackNotice persists a single-use notification for the restored service.
func WriteRollbackNotice(dataDir string, recovery Recovery) error {
	if recovery.Pending.PreviousVersion == "" || recovery.Pending.AttemptedVersion == "" {
		return errors.New("rollback notice versions are required")
	}
	directory := filepath.Join(dataDir, "update")
	if err := requirePrivateDirectory(directory); err != nil {
		return err
	}
	path := updateMarkerPath(dataDir, recovery.Pending.AttemptedVersion, ".rolled_back")
	data, err := json.Marshal(recovery)
	if err != nil {
		return err
	}
	if err := writeAtomic(path, data, 0600); err != nil {
		return fmt.Errorf("write update rollback notice: %w", err)
	}
	dataOwner, err := fileOwner(dataDir)
	if err != nil {
		return err
	}
	owner, err := fileOwner(path)
	if err != nil {
		return err
	}
	if owner != dataOwner {
		if err := setFileOwner(path, dataOwner); err != nil {
			return fmt.Errorf("set update rollback notice owner: %w", err)
		}
	}
	return syncDirectory(directory)
}

// ConsumeRollbackNotice removes and returns a private rollback notification once.
func ConsumeRollbackNotice(dataDir string) (*Recovery, error) {
	directory := filepath.Join(dataDir, "update")
	entries, err := os.ReadDir(directory)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read update marker directory: %w", err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".rolled_back") {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		if err := validateOwnerOnlyMarker(path, dataDir); err != nil {
			return nil, fmt.Errorf("validate update rollback notice: %w", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var recovery Recovery
		if err := json.Unmarshal(data, &recovery); err != nil || recovery.State != "rolled_back" || recovery.Pending.PreviousVersion == "" || recovery.Pending.AttemptedVersion == "" {
			return nil, errors.New("update rollback notice is invalid")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
		return &recovery, nil
	}
	return nil, nil
}

func validUpdateVersion(version string) bool {
	return strings.TrimSpace(version) != "" && !strings.ContainsAny(version, `/\\`) && version != "." && version != ".."
}

func updateMarkerPath(dataDir, version, suffix string) string {
	return filepath.Join(dataDir, "update", version+suffix)
}

func validateOwnerOnlyMarker(path, dataDir string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0600 {
		return errors.New("update marker must be a mode-0600 regular file")
	}
	owner, err := fileOwner(path)
	if err != nil {
		return err
	}
	dataOwner, err := fileOwner(dataDir)
	if err != nil || owner != dataOwner {
		return errors.New("update marker owner does not match the service data owner")
	}
	return nil
}

func removeAttemptMarkers(dataDir, version string) error {
	var result error
	for _, suffix := range []string{".attempt", ".attempt.consumed"} {
		path := updateMarkerPath(dataDir, version, suffix)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			result = errors.Join(result, fmt.Errorf("remove update marker %s: %w", suffix, err))
		}
	}
	return result
}

func copyExclusive(source, destination string, mode os.FileMode) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		_ = os.Remove(destination)
		return err
	}
	return nil
}

func MarkReady(dataDir, version string) error {
	if strings.TrimSpace(version) == "" || strings.ContainsAny(version, `/\\`) || version == "." || version == ".." {
		return errors.New("invalid update readiness version")
	}
	directory := filepath.Join(dataDir, "update")
	if err := requirePrivateDirectory(directory); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(directory, version+".ready"), []byte(version+"\n"), 0600)
}

func RecoverPendingUpdate(ctx context.Context, currentPath, dataDir, currentVersion, attempt string) (Recovery, error) {
	if ctx == nil {
		return Recovery{}, errors.New("update recovery context is required")
	}
	resolved, err := filepath.EvalSymlinks(currentPath)
	if err != nil {
		return Recovery{}, fmt.Errorf("resolve installed binary: %w", err)
	}
	currentPath = resolved
	path := pendingPath(currentPath)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return Recovery{State: "none"}, nil
	}
	if err != nil {
		return Recovery{}, fmt.Errorf("inspect pending update record: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0600 {
		return Recovery{}, errors.New("pending update record must be a mode-0600 regular file")
	}
	if !hasUpdatePrivileges() && runtime.GOOS != "windows" {
		if err := validateManualInstallPath(currentPath); err != nil {
			return Recovery{}, fmt.Errorf("validate per-user update installation: %w", err)
		}
	}
	recordOwner, err := fileOwner(path)
	if err != nil {
		return Recovery{}, fmt.Errorf("inspect pending update owner: %w", err)
	}
	currentOwner, err := fileOwner(currentPath)
	if err != nil || recordOwner != currentOwner {
		return Recovery{}, errors.New("pending update owner does not match the installed binary")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Recovery{}, fmt.Errorf("read pending update record: %w", err)
	}
	var pending PendingUpdate
	if err := json.Unmarshal(data, &pending); err != nil || pending.PreviousVersion == "" || pending.AttemptedVersion == "" || filepath.Clean(pending.InstallPath) != currentPath {
		return Recovery{}, errors.New("pending update record is invalid")
	}
	previousInfo, err := os.Lstat(previousPath(currentPath))
	if err != nil || !previousInfo.Mode().IsRegular() || previousInfo.Mode()&os.ModeSymlink != 0 {
		return Recovery{}, errors.New("previous update binary is missing or invalid")
	}
	previousOwner, err := fileOwner(previousPath(currentPath))
	if err != nil || previousOwner != recordOwner {
		return Recovery{}, errors.New("previous update binary owner does not match pending metadata")
	}
	if attempt == pending.AttemptedVersion && currentVersion == pending.AttemptedVersion {
		return Recovery{State: "attempt", Pending: pending}, nil
	}
	readyPath := filepath.Join(dataDir, "update", pending.AttemptedVersion+".ready")
	readyInfo, readyErr := os.Lstat(readyPath)
	if readyErr == nil && (!readyInfo.Mode().IsRegular() || readyInfo.Mode()&os.ModeSymlink != 0 || readyInfo.Mode().Perm() != 0600) {
		readyErr = errors.New("readiness marker is not a private regular file")
	}
	if readyErr == nil {
		owner, ownerErr := fileOwner(readyPath)
		dataOwner, dataOwnerErr := fileOwner(dataDir)
		if ownerErr != nil || dataOwnerErr != nil || owner != dataOwner {
			readyErr = errors.New("readiness marker owner does not match the service data owner")
		}
	}
	var readyData []byte
	if readyErr == nil {
		readyData, readyErr = os.ReadFile(readyPath)
	}
	if readyErr == nil && strings.TrimSpace(string(readyData)) == pending.AttemptedVersion && currentVersion == pending.AttemptedVersion {
		if err := os.Remove(readyPath); err != nil {
			return Recovery{}, fmt.Errorf("remove update readiness marker: %w", err)
		}
		if err := os.Remove(path); err != nil {
			return Recovery{}, fmt.Errorf("remove pending update record: %w", err)
		}
		if err := os.Remove(previousPath(currentPath)); err != nil && !os.IsNotExist(err) {
			return Recovery{}, fmt.Errorf("remove finalized previous binary: %w", err)
		}
		if err := removeAttemptMarkers(dataDir, pending.AttemptedVersion); err != nil {
			return Recovery{}, err
		}
		return Recovery{State: "finalized", Pending: pending}, nil
	}
	if err := ctx.Err(); err != nil {
		return Recovery{}, err
	}
	previous := previousPath(currentPath)
	if err := restorePreviousBinary(previous, currentPath); err != nil {
		return Recovery{State: "failed", Pending: pending, FailureStage: "restore", Reason: "previous binary could not be restored"}, fmt.Errorf("restore previous update binary: %w", err)
	}
	if err := os.Remove(path); err != nil {
		return Recovery{}, fmt.Errorf("remove recovered pending update record: %w", err)
	}
	if err := os.Remove(readyPath); err != nil && !os.IsNotExist(err) {
		return Recovery{}, fmt.Errorf("remove failed update readiness marker: %w", err)
	}
	if err := removeAttemptMarkers(dataDir, pending.AttemptedVersion); err != nil {
		return Recovery{}, err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return Recovery{}, fmt.Errorf("sync recovered update state: %w", err)
	}
	return Recovery{State: "rolled_back", Pending: pending, FailureStage: "readiness", Reason: "candidate did not reach readiness"}, nil
}
