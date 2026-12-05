package i2p

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestI2PReadyAddressIsLoggedForOperators(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })
	logI2PAddressReady("example.b32.i2p")
	if !strings.Contains(output.String(), `i2p.address_ready hostname="example.b32.i2p"`) {
		t.Fatalf("I2P ready event log = %q", output.String())
	}
}

func TestNewManagerValidatesConfigAndAppliesDefaults(t *testing.T) {
	valid, err := NewManager(context.Background(), Config{}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	if valid.cfg.SAMAddress != "127.0.0.1:7656" || valid.cfg.VirtualPort != 80 || valid.cfg.BootstrapTimeout != 300*time.Second {
		t.Fatalf("normalized I2P config = %+v", valid.cfg)
	}
	for _, cfg := range []Config{{VirtualPort: 65536}, {InboundLength: 8}, {OutboundLength: -1}, {InboundQuantity: 17}, {OutboundQuantity: 17}, {BootstrapTimeout: time.Second}} {
		if _, err := NewManager(context.Background(), cfg, Paths{}, http.NotFoundHandler()); err == nil {
			t.Errorf("invalid config was accepted: %+v", cfg)
		}
	}
	if _, err := NewManager(context.Background(), Config{}, Paths{}, nil); err == nil {
		t.Fatal("nil backend handler was accepted")
	}
}

func TestDisabledManagerLifecycleAndExposure(t *testing.T) {
	manager, err := NewManager(context.Background(), Config{}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	if got := manager.Snapshot(); got.Status != "disabled" || got.Enabled || got.Running {
		t.Fatalf("initial snapshot = %+v", got)
	}
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Restart(); err != nil {
		t.Fatal(err)
	}
	if err := manager.UpdateConfig(Config{}); err != nil {
		t.Fatal(err)
	}
}

func TestEnabledManagerWithoutProviderReportsDisabled(t *testing.T) {
	manager, err := NewManager(context.Background(), Config{Enabled: true, Binary: filepath.Join(t.TempDir(), "missing-i2pd"), SAMAddress: "127.0.0.1:1"}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	if got := manager.Snapshot(); got.Enabled || got.Status != "disabled" {
		t.Fatalf("unresolved provider snapshot = %+v", got)
	}
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	}()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if got := manager.Snapshot(); got.Status == "no_provider" {
			if got.Enabled || got.Running {
				t.Fatalf("missing provider health state = %+v", got)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("manager did not resolve missing provider: %+v", manager.Snapshot())
}

func TestManagerRejectsInvalidUpdate(t *testing.T) {
	manager, err := NewManager(context.Background(), Config{}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.UpdateConfig(Config{VirtualPort: 70000}); err == nil {
		t.Fatal("invalid I2P update was accepted")
	}
}

func TestUpdateConfigDoesNotRestartForUnchangedSettings(t *testing.T) {
	manager, err := NewManager(context.Background(), Config{Enabled: true}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.UpdateConfig(manager.cfg); err != nil {
		t.Fatalf("UpdateConfig() error = %v", err)
	}
	if len(manager.restart) != 0 {
		t.Fatal("unchanged I2P settings queued a provider restart")
	}
}

func TestCheckHealthRestartsFailedProviderAndIgnoresDisabledManager(t *testing.T) {
	disabled, err := NewManager(context.Background(), Config{}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	if err := disabled.CheckHealth(); err != nil {
		t.Fatal(err)
	}
	if len(disabled.restart) != 0 {
		t.Fatal("disabled manager queued a restart")
	}

	enabled, err := NewManager(context.Background(), Config{Enabled: true}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	enabled.mu.Lock()
	enabled.state = Snapshot{Enabled: true, Status: "error"}
	enabled.mu.Unlock()
	if err := enabled.CheckHealth(); err != nil {
		t.Fatal(err)
	}
	if len(enabled.restart) != 1 {
		t.Fatal("failed enabled provider did not queue a restart")
	}
	noProvider, err := NewManager(context.Background(), Config{Enabled: true}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	noProvider.mu.Lock()
	noProvider.state = Snapshot{Status: "no_provider"}
	noProvider.mu.Unlock()
	if err := noProvider.CheckHealth(); err != nil {
		t.Fatal(err)
	}
	if len(noProvider.restart) != 1 {
		t.Fatal("health check did not retry an enabled I2P service without a provider")
	}
}

func TestPreparePathsAndPrivateFilePermissions(t *testing.T) {
	root := t.TempDir()
	paths := Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), Log: filepath.Join(root, "log")}
	if err := preparePaths(paths); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{paths.Config + "/i2p", paths.Data + "/i2p/site", paths.Log} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("directory %s permissions=%v err=%v", path, info, err)
		}
	}
	file := filepath.Join(root, "private")
	if err := writePrivateFile(file, []byte("sensitive")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private file permissions=%v err=%v", info, err)
	}
}

func TestPreparePathsRejectsMissingStorageRoots(t *testing.T) {
	if err := preparePaths(Paths{Data: t.TempDir()}); err == nil {
		t.Fatal("I2P paths without a configuration root were accepted")
	}
}

func TestWritePrivateFileReplacesSymlinkWithoutFollowingIt(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	link := filepath.Join(directory, "i2pd.conf")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if err := writePrivateFile(link, []byte("replacement")); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "keep" {
		t.Fatalf("symlink target = %q, %v", got, err)
	}
	info, err := os.Lstat(link)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("replacement config file = %v, %v", info, err)
	}
	if got, err := os.ReadFile(link); err != nil || string(got) != "replacement" {
		t.Fatalf("replacement file = %q, %v", got, err)
	}
}

func TestHeaderStripperAndProviderHelpers(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("X-I2P-Destination", "secret")
	request.Header.Set("X-Trace", "keep")
	response := httptest.NewRecorder()
	stripI2PHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-I2P-Destination") != "" || r.Header.Get("X-Trace") != "keep" {
			t.Errorf("unexpected forwarded headers: %#v", r.Header)
		}
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("header stripper status = %d", response.Code)
	}
	if providerName(ProviderI2PD) != "i2pd" || providerName(ProviderSAM) != "sam" || providerName(ProviderNone) != "none" {
		t.Fatal("provider name mapping is incorrect")
	}
	if got := i2pdCandidates("/opt/i2pd"); len(got) != 1 || got[0] != "/opt/i2pd" {
		t.Fatalf("configured candidates = %#v", got)
	}
	if got := i2pdCandidates(""); len(got) < 2 {
		t.Fatalf("default candidates = %#v", got)
	}
	if provider, _ := resolveProvider(Config{Binary: "/missing/i2pd", SAMAddress: "127.0.0.1:1"}); provider != ProviderNone {
		t.Fatalf("unexpected provider = %v", provider)
	}
}

func TestServiceCloseAndSafeError(t *testing.T) {
	service := &Service{}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	if safeError(nil) != "" || safeError(os.ErrNotExist) != "file does not exist" {
		t.Fatal("safeError returned unexpected output")
	}
}
