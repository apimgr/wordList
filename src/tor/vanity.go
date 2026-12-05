package tor

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cretz/bine/torutil"
	"github.com/cretz/bine/torutil/ed25519"
)

const torV3SecretHeader = "== ed25519v1-secret: type0 ==\x00"
const torV3PublicHeader = "== ed25519v1-public: type0 ==\x00"

type VanitySnapshot struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts,omitempty"`
	Rate           float64  `json:"rate,omitempty"`
	ElapsedSeconds float64  `json:"elapsed_seconds,omitempty"`
	Candidates     []string `json:"candidates,omitempty"`
}

type VanitySearch struct {
	mu       sync.Mutex
	root     string
	cancel   context.CancelFunc
	started  time.Time
	prefix   string
	workers  int
	attempts atomic.Uint64
	state    string
}

func NewVanitySearch(dataDir string) *VanitySearch {
	return &VanitySearch{root: filepath.Join(dataDir, "tor", "vanity"), state: "idle"}
}

func (v *VanitySearch) Start(prefix string, workers int) error {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	if len(prefix) < 1 || len(prefix) > 6 {
		return errors.New("prefix must contain between 1 and 6 base32 characters")
	}
	for _, char := range prefix {
		if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
			return errors.New("prefix may contain only lowercase base32 characters a-z and 2-7")
		}
	}
	if workers == 0 {
		workers = max(1, runtime.NumCPU()-1)
	}
	if workers < 1 || workers > runtime.NumCPU() {
		return fmt.Errorf("workers must be between 1 and %d", runtime.NumCPU())
	}
	v.mu.Lock()
	if v.state == "running" {
		activePrefix := v.prefix
		v.mu.Unlock()
		return fmt.Errorf("vanity search already running for prefix %s", activePrefix)
	}
	if err := os.MkdirAll(v.root, 0700); err != nil {
		v.mu.Unlock()
		return err
	}
	if err := os.Chmod(v.root, 0700); err != nil {
		v.mu.Unlock()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	v.cancel, v.started, v.prefix, v.workers, v.state = cancel, time.Now(), prefix, workers, "running"
	v.attempts.Store(0)
	v.mu.Unlock()
	for worker := 0; worker < workers; worker++ {
		go v.run(ctx)
	}
	return nil
}

func (v *VanitySearch) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			continue
		}
		address := torutil.OnionServiceIDFromV3PublicKey(key.PublicKey()) + ".onion"
		v.attempts.Add(1)
		v.mu.Lock()
		prefix := v.prefix
		v.mu.Unlock()
		if !strings.HasPrefix(address, prefix) {
			continue
		}
		if err := writeVanityCandidate(v.root, address, key.PrivateKey(), key.PublicKey()); err != nil {
			continue
		}
		v.mu.Lock()
		v.state = "found"
		cancel := v.cancel
		v.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return
	}
}

func writeVanityCandidate(root, address string, privateKey, publicKey []byte) (returnErr error) {
	if len(privateKey) != 64 || len(publicKey) != 32 {
		return errors.New("invalid Tor v3 key length")
	}
	temp, err := os.MkdirTemp(root, ".candidate-")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(temp); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary Tor vanity candidate: %w", err))
		}
	}()
	files := []struct {
		name string
		data []byte
	}{
		{"hs_ed25519_secret_key", append([]byte(torV3SecretHeader), privateKey...)},
		{"hs_ed25519_public_key", append([]byte(torV3PublicHeader), publicKey...)},
		{"hostname", []byte(address + "\n")},
	}
	for _, file := range files {
		if err := os.WriteFile(filepath.Join(temp, file.name), file.data, 0600); err != nil {
			return err
		}
	}
	if err := os.Chmod(temp, 0700); err != nil {
		return err
	}
	if err := os.Rename(temp, filepath.Join(root, address)); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return err
	}
	return nil
}

func (v *VanitySearch) Stop() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.state != "running" || v.cancel == nil {
		return false
	}
	v.cancel()
	v.cancel = nil
	v.state = "idle"
	return true
}

func (v *VanitySearch) Snapshot() VanitySnapshot {
	v.mu.Lock()
	state, prefix, workers, started := v.state, v.prefix, v.workers, v.started
	v.mu.Unlock()
	candidates, _ := v.Candidates()
	if state == "idle" && len(candidates) == 0 {
		candidates = nil
	}
	snapshot := VanitySnapshot{State: state, Candidates: candidates}
	if state == "running" || state == "found" {
		snapshot.Prefix = prefix
		snapshot.Workers = workers
		snapshot.Attempts = v.attempts.Load()
		snapshot.ElapsedSeconds = time.Since(started).Seconds()
		if snapshot.ElapsedSeconds > 0 {
			snapshot.Rate = float64(snapshot.Attempts) / snapshot.ElapsedSeconds
		}
	} else if len(candidates) > 0 {
		snapshot.State = "found"
	}
	return snapshot
}

func (v *VanitySearch) Candidates() ([]string, error) {
	entries, err := os.ReadDir(v.root)
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	var candidates []string
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		address := strings.TrimSpace(entry.Name())
		if !onionPattern.MatchString(address) {
			continue
		}
		candidates = append(candidates, address)
	}
	sort.Strings(candidates)
	return candidates, nil
}

func (v *VanitySearch) Candidate(addressPrefix string) (string, []byte, error) {
	candidates, err := v.Candidates()
	if err != nil {
		return "", nil, err
	}
	var matches []string
	for _, candidate := range candidates {
		if addressPrefix == "" && len(candidates) == 1 || strings.HasPrefix(candidate, addressPrefix) {
			matches = append(matches, candidate)
		}
	}
	if len(matches) == 0 {
		return "", nil, os.ErrNotExist
	}
	if len(matches) > 1 {
		return "", nil, fmt.Errorf("multiple vanity candidates match: %s", strings.Join(matches, ", "))
	}
	secret, err := os.ReadFile(filepath.Join(v.root, matches[0], "hs_ed25519_secret_key"))
	if err != nil {
		return "", nil, err
	}
	if !strings.HasPrefix(string(secret), torV3SecretHeader) || len(secret) != len(torV3SecretHeader)+64 {
		return "", nil, errors.New("candidate Tor secret key is malformed")
	}
	return matches[0], append([]byte(nil), secret[len(torV3SecretHeader):]...), nil
}

func (v *VanitySearch) RemoveCandidate(address string) error {
	return os.RemoveAll(filepath.Join(v.root, address))
}
