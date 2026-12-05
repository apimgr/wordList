package cve

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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
	"strings"
	"sync"
	"time"
)

const (
	trivyLayerMediaType = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
	trivyManifestAccept = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"
	maxTrivyDBSize      = int64(2 << 30)
	maxManifestSize     = int64(4 << 20)
)

type TrivyClient struct {
	source   string
	client   *http.Client
	now      func() time.Time
	updateMu sync.Mutex
}

type trivyMetadata struct {
	Version    int       `json:"Version"`
	NextUpdate time.Time `json:"NextUpdate"`
}

type ociManifest struct {
	MediaType string `json:"mediaType"`
	Manifests []struct {
		Digest   string `json:"digest"`
		Platform struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	} `json:"manifests"`
	Layers []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	} `json:"layers"`
}

// Update pulls a tagged OCI Trivy database unless its metadata says it is current.
func (client *TrivyClient) Update(ctx context.Context, directory string, logger func(string, ...any)) error {
	client.updateMu.Lock()
	defer client.updateMu.Unlock()
	registry, repository, reference, err := parseOCIReference(client.source)
	if err != nil {
		return err
	}
	if metadata, err := readTrivyMetadata(filepath.Join(directory, "metadata.json")); err == nil && metadata.NextUpdate.After(client.now()) {
		if info, statErr := os.Stat(filepath.Join(directory, "trivy.db")); statErr == nil && info.Mode().IsRegular() && info.Size() > 0 {
			return nil
		}
	}
	manifest, err := client.fetchManifest(ctx, registry, repository, reference)
	if err != nil {
		return err
	}
	if len(manifest.Manifests) > 0 {
		manifest, err = client.fetchManifest(ctx, registry, repository, selectOCIManifest(manifest.Manifests))
		if err != nil {
			return err
		}
	}
	var layer *struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	}
	for index := range manifest.Layers {
		if manifest.Layers[index].MediaType == trivyLayerMediaType {
			if layer != nil {
				return errors.New("trivy OCI manifest contains multiple database layers")
			}
			layer = &manifest.Layers[index]
		}
	}
	if layer == nil || !validOCIDigest(layer.Digest) || layer.Size <= 0 || layer.Size > maxTrivyDBSize {
		return errors.New("trivy OCI manifest has no valid database layer")
	}
	blob, err := client.fetchBlob(ctx, registry, repository, layer.Digest)
	if err != nil {
		return err
	}
	if int64(len(blob)) != layer.Size {
		return errors.New("trivy database layer size does not match its manifest")
	}
	actual := sha256.Sum256(blob)
	if "sha256:"+hex.EncodeToString(actual[:]) != layer.Digest {
		return errors.New("trivy database layer digest does not match its manifest")
	}
	database, metadataBytes, err := extractTrivyLayer(blob)
	if err != nil {
		return err
	}
	metadata, err := parseTrivyMetadata(metadataBytes)
	if err != nil || len(database) == 0 {
		return errors.New("trivy database layer is missing valid metadata or database data")
	}
	if metadata.NextUpdate.IsZero() {
		return errors.New("trivy metadata has no NextUpdate timestamp")
	}
	if err := replaceTrivyDirectory(directory, database, metadataBytes, client.now()); err != nil {
		return fmt.Errorf("atomically install Trivy database: %w", err)
	}
	if logger != nil {
		logger("Trivy database updated through %s", registry)
	}
	return nil
}

func parseOCIReference(source string) (registry, repository, reference string, err error) {
	value := strings.TrimSpace(source)
	if strings.Contains(value, "://") || value == "" || strings.ContainsAny(value, "@?#\\\r\n") {
		return "", "", "", errors.New("trivy source must be an OCI registry reference")
	}
	parts := strings.SplitN(value, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", errors.New("trivy OCI source requires a registry and repository")
	}
	registry, remainder := strings.ToLower(parts[0]), parts[1]
	if strings.ContainsAny(registry, ":@") || strings.Contains(remainder, "..") {
		return "", "", "", errors.New("trivy OCI source reference is invalid")
	}
	if index := strings.LastIndex(remainder, ":"); index > strings.LastIndex(remainder, "/") {
		reference, remainder = remainder[index+1:], remainder[:index]
	} else {
		reference = "latest"
	}
	if reference == "" || remainder == "" || strings.HasPrefix(remainder, "/") {
		return "", "", "", errors.New("trivy OCI source reference is invalid")
	}
	for _, segment := range strings.Split(remainder, "/") {
		if segment == "" || segment == "." || strings.ContainsAny(segment, "\\\r\n") {
			return "", "", "", errors.New("trivy OCI repository path is invalid")
		}
	}
	return registry, remainder, reference, nil
}

func (client *TrivyClient) fetchManifest(ctx context.Context, registry, repository, reference string) (result ociManifest, returnErr error) {
	path := "/v2/" + repository + "/manifests/" + url.PathEscape(reference)
	body, response, err := client.registryRequest(ctx, "GET", registry, path, trivyManifestAccept, "")
	if err != nil {
		return ociManifest{}, err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close Trivy manifest response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return ociManifest{}, fmt.Errorf("trivy registry manifest returned HTTP %d", response.StatusCode)
	}
	var manifest ociManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return ociManifest{}, errors.New("trivy registry manifest is invalid JSON")
	}
	if manifest.MediaType != "application/vnd.oci.image.index.v1+json" && manifest.MediaType != "application/vnd.oci.image.manifest.v1+json" && manifest.MediaType != "application/vnd.docker.distribution.manifest.list.v2+json" && manifest.MediaType != "application/vnd.docker.distribution.manifest.v2+json" {
		return ociManifest{}, errors.New("trivy registry manifest has an unsupported media type")
	}
	return manifest, nil
}

func selectOCIManifest(manifests []struct {
	Digest   string `json:"digest"`
	Platform struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform"`
}) string {
	for _, manifest := range manifests {
		if manifest.Platform.OS == "linux" && manifest.Platform.Architecture == "amd64" {
			return manifest.Digest
		}
	}
	if len(manifests) > 0 {
		return manifests[0].Digest
	}
	return ""
}

func (client *TrivyClient) fetchBlob(ctx context.Context, registry, repository, digest string) (result []byte, returnErr error) {
	body, response, err := client.registryRequest(ctx, "GET", registry, "/v2/"+repository+"/blobs/"+url.PathEscape(digest), "application/octet-stream", "")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close Trivy blob response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("trivy registry blob returned HTTP %d", response.StatusCode)
	}
	return body, nil
}

func (client *TrivyClient) registryRequest(ctx context.Context, method, registry, path, accept string, token string) ([]byte, *http.Response, error) {
	endpoint := "https://" + registry + path
	request, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("Accept", accept)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.client.Do(request)
	if err != nil {
		return nil, nil, fmt.Errorf("request Trivy OCI registry: %w", err)
	}
	if response.StatusCode == http.StatusUnauthorized {
		challenge := response.Header.Get("WWW-Authenticate")
		if err := response.Body.Close(); err != nil {
			return nil, nil, fmt.Errorf("close Trivy unauthorized response: %w", err)
		}
		if token != "" {
			return nil, nil, errors.New("trivy registry rejected its bearer token")
		}
		bearer, authErr := client.registryToken(ctx, registry, challenge, path)
		if authErr != nil {
			return nil, nil, authErr
		}
		return client.registryRequest(ctx, method, registry, path, accept, bearer)
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return nil, nil, errors.Join(errors.New("trivy OCI registry redirects are not followed"), response.Body.Close())
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxTrivyDBSize+maxManifestSize+1))
	if err != nil || int64(len(body)) > maxTrivyDBSize+maxManifestSize {
		return nil, nil, errors.Join(errors.New("trivy registry response was unreadable or too large"), response.Body.Close())
	}
	if response.ContentLength >= 0 && int64(len(body)) != response.ContentLength {
		return nil, nil, errors.Join(errors.New("trivy registry response is truncated"), response.Body.Close())
	}
	if strings.Contains(path, "/manifests/") && int64(len(body)) > maxManifestSize {
		return nil, nil, errors.Join(errors.New("trivy OCI manifest exceeds the size limit"), response.Body.Close())
	}
	return body, response, nil
}

func (client *TrivyClient) registryToken(ctx context.Context, registry, challenge, requestPath string) (bearerToken string, returnErr error) {
	if !strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
		return "", errors.New("trivy registry requires unsupported authentication")
	}
	parameters := parseAuthChallenge(strings.TrimSpace(challenge[len("Bearer "):]))
	realm, err := url.Parse(parameters["realm"])
	if err != nil || realm.Scheme != "https" || realm.Host == "" {
		return "", errors.New("trivy registry provided an invalid token realm")
	}
	query := realm.Query()
	if service := parameters["service"]; service != "" {
		query.Set("service", service)
	}
	parts := strings.Split(strings.TrimPrefix(requestPath, "/v2/"), "/")
	repository := strings.Join(parts[:len(parts)-2], "/")
	if repository == "" {
		return "", errors.New("trivy registry provided an invalid repository scope")
	}
	query.Set("scope", "repository:"+repository+":pull")
	realm.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", err
	}
	response, err := client.client.Do(request)
	if err != nil {
		return "", fmt.Errorf("request Trivy registry token: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close Trivy token response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("trivy registry token service returned HTTP %d", response.StatusCode)
	}
	var result struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result) != nil {
		return "", errors.New("trivy registry token response is invalid")
	}
	if result.Token == "" {
		result.Token = result.AccessToken
	}
	if result.Token == "" {
		return "", errors.New("trivy registry token response contains no token")
	}
	_ = registry
	return result.Token, nil
}

func parseAuthChallenge(value string) map[string]string {
	result := make(map[string]string)
	for _, part := range strings.Split(value, ",") {
		key, raw, found := strings.Cut(strings.TrimSpace(part), "=")
		if !found {
			continue
		}
		value := strings.Trim(strings.TrimSpace(raw), `"`)
		result[key] = value
	}
	return result
}

func validOCIDigest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func extractTrivyLayer(data []byte) (database, metadata []byte, returnErr error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, nil, errors.New("trivy database layer is not gzip data")
	}
	defer func() {
		if err := reader.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close trivy database layer: %w", err))
		}
	}()
	archive := tar.NewReader(reader)
	foundDatabase, foundMetadata := false, false
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, errors.New("trivy database archive is invalid")
		}
		name := filepath.ToSlash(filepath.Clean(header.Name))
		if strings.HasPrefix(name, "../") || filepath.IsAbs(header.Name) || header.Typeflag != tar.TypeReg && header.Typeflag != 0 {
			continue
		}
		base := filepath.Base(name)
		switch base {
		case "trivy.db":
			if foundDatabase || header.Size <= 0 || header.Size > maxTrivyDBSize {
				return nil, nil, errors.New("trivy archive has an invalid database entry")
			}
			database, err = io.ReadAll(io.LimitReader(archive, header.Size+1))
			if err == nil && int64(len(database)) != header.Size {
				return nil, nil, errors.New("trivy database archive entry is truncated")
			}
			foundDatabase = true
		case "metadata.json":
			if foundMetadata || header.Size <= 0 || header.Size > 1<<20 {
				return nil, nil, errors.New("trivy archive has an invalid metadata entry")
			}
			metadata, err = io.ReadAll(io.LimitReader(archive, header.Size+1))
			if err == nil && int64(len(metadata)) != header.Size {
				return nil, nil, errors.New("trivy metadata archive entry is truncated")
			}
			foundMetadata = true
		default:
			return nil, nil, errors.New("trivy archive contains an unexpected file")
		}
		if err != nil {
			return nil, nil, err
		}
	}
	if !foundDatabase || !foundMetadata || len(database) == 0 || len(metadata) == 0 {
		return nil, nil, errors.New("trivy archive is missing trivy.db or metadata.json")
	}
	return database, metadata, nil
}

func readTrivyMetadata(path string) (trivyMetadata, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return trivyMetadata{}, err
	}
	return parseTrivyMetadata(data)
}

func parseTrivyMetadata(data []byte) (trivyMetadata, error) {
	var metadata trivyMetadata
	if len(data) == 0 || len(data) > 1<<20 {
		return metadata, errors.New("trivy metadata is empty or too large")
	}
	err := json.Unmarshal(data, &metadata)
	if err != nil || metadata.NextUpdate.IsZero() {
		return metadata, errors.New("trivy metadata is invalid")
	}
	return metadata, nil
}

func replaceTrivyDirectory(directory string, database, metadata []byte, updated time.Time) (returnErr error) {
	parent := filepath.Dir(directory)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(parent, ".trivy-update-")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(stage); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove staged Trivy update: %w", err))
		}
	}()
	if err := os.Chmod(stage, 0755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, "trivy.db"), database, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, "metadata.json"), metadata, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, ".last_updated"), []byte(updated.UTC().Format(time.RFC3339)+"\n"), 0644); err != nil {
		return err
	}
	if err := syncDirectory(stage); err != nil {
		return err
	}
	old := directory + ".previous"
	if info, err := os.Lstat(old); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing to replace unsafe Trivy rollback directory")
		}
		if err := os.RemoveAll(old); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info, err := os.Lstat(directory); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing to replace unsafe Trivy data directory")
		}
		if err := os.Rename(directory, old); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(stage, directory); err != nil {
		_ = os.Rename(old, directory)
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return err
	}
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	return syncDirectory(parent)
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	return errors.Join(syncErr, closeErr)
}
