package tor

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTorReadyAddressIsLoggedForOperators(t *testing.T) {
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })
	logTorAddressReady("example123.onion")
	if !strings.Contains(output.String(), `tor.address_ready hostname="example123.onion"`) {
		t.Fatalf("Tor ready event log = %q", output.String())
	}
}

func TestRequestedTorClientFailsClosedUntilTorIsReady(t *testing.T) {
	manager, err := NewManager(context.Background(), Config{}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	response, err := manager.GetHTTPClient(true).Get("http://example.invalid/")
	if err == nil {
		if response != nil {
			_ = response.Body.Close()
		}
		t.Fatal("Tor client unexpectedly made a direct request")
	}
}

func TestMissingConfiguredTorBinaryIsDisabled(t *testing.T) {
	manager, err := NewManager(context.Background(), Config{Binary: filepath.Join(t.TempDir(), "missing-tor")}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(); err != nil {
		t.Fatalf("Start() error = %v for a missing configured binary", err)
	}
	if got := manager.Snapshot(); got.Enabled || got.Running || got.State != "disabled" || got.Status != "disabled" || got.Hostname != "" {
		t.Fatalf("missing binary health state = %+v", got)
	}
}

func TestTorLifecycleStateAndHealthStatus(t *testing.T) {
	manager, err := NewManager(context.Background(), Config{Expose: true}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		status string
		state  string
	}{
		{name: "disabled", status: "disabled", state: "disabled"},
		{name: "starting", status: "starting", state: "starting"},
		{name: "healthy", status: "healthy", state: "running"},
		{name: "unavailable", status: "unavailable", state: "error"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manager.mu.Lock()
			manager.state = Snapshot{Enabled: test.name != "disabled", Running: test.name == "healthy", State: test.state, Status: test.status}
			manager.mu.Unlock()
			got := manager.Snapshot()
			if got.State != test.state || manager.LifecycleState() != test.state {
				t.Fatalf("lifecycle state = snapshot:%q accessor:%q, want %q", got.State, manager.LifecycleState(), test.state)
			}
			if test.name == "unavailable" && got.Running {
				t.Fatal("unavailable Tor state reported as running")
			}
		})
	}
}

func TestTorLifecycleStateFallbackFromNormalizedStatus(t *testing.T) {
	for status, want := range map[string]string{
		"disabled":    "disabled",
		"starting":    "starting",
		"healthy":     "running",
		"unavailable": "error",
	} {
		if got := torLifecycleState(status); got != want {
			t.Errorf("torLifecycleState(%q) = %q, want %q", status, got, want)
		}
	}
}

func TestTorRestartPolicyRetriesOnlyRestartTriggers(t *testing.T) {
	for attempt, want := range []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second} {
		got, ok := torRestartDelay(errTorRestartTrigger, attempt)
		if !ok || got != want {
			t.Errorf("restart attempt %d = (%s, %t), want (%s, true)", attempt+1, got, ok, want)
		}
	}
	for _, test := range []struct {
		name string
		err  error
		n    int
	}{
		{name: "exhausted retries", err: errTorRestartTrigger, n: 3},
		{name: "bootstrap timeout waits for a trigger", err: errBootstrapTimeout},
	} {
		t.Run(test.name, func(t *testing.T) {
			if delay, ok := torRestartDelay(test.err, test.n); ok || delay != 0 {
				t.Fatalf("torRestartDelay() = (%s, %t), want (0, false)", delay, ok)
			}
		})
	}
	if delay, ok := torRestartDelay(errors.New("permission denied"), 0); !ok || delay != 5*time.Second {
		t.Fatalf("first restart after startup failure = (%s, %t), want (5s, true)", delay, ok)
	}
}

func TestRemoveStaleControlFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control_port")
	if err := removeStaleControlFile(path); err != nil {
		t.Fatalf("removing a missing control file: %v", err)
	}
	if err := os.WriteFile(path, []byte("PORT=127.0.0.1:9051\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeStaleControlFile(path); err != nil {
		t.Fatalf("removing a stale control file: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale control file remains: %v", err)
	}
}

func TestSnapshotHidesUnhealthyAndUnexposedOnionAddress(t *testing.T) {
	manager, err := NewManager(context.Background(), Config{Expose: false}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	manager.state = Snapshot{Enabled: true, Running: true, Status: "healthy", Hostname: "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz23.onion"}
	manager.mu.Unlock()
	if got := manager.Snapshot(); got.Hostname != "" {
		t.Fatalf("unexposed hostname = %q", got.Hostname)
	}
	if got := manager.OnionAddress(); got == "" {
		t.Fatal("internal hostname should remain available for request detection")
	}
	manager.mu.Lock()
	manager.state.Status = "unavailable"
	manager.mu.Unlock()
	if got := manager.Snapshot(); got.Running || got.Hostname != "" {
		t.Fatalf("unhealthy snapshot leaked runtime state: %+v", got)
	}
}

func TestCircuitIdentityUsesLow32Bits(t *testing.T) {
	got := CircuitIdentity("PROXY TCP6 fd00:1234:5678:9abc:ffff:eeee:1234:5678 0 80 80\r\n")
	if got != "tor:305419896" {
		t.Fatalf("CircuitIdentity() = %q", got)
	}
	if got := CircuitIdentity("PROXY TCP4 127.0.0.1 127.0.0.1 1 80\r\n"); got != "tor" {
		t.Fatalf("fallback CircuitIdentity() = %q", got)
	}
}

func TestBandwidthLimitUsesTorBinaryUnits(t *testing.T) {
	if got := bandwidthLimit("1 MB"); got != 1<<20 {
		t.Fatalf("1 MB = %d bytes", got)
	}
	if got := bandwidthLimit("100 GB"); got != 100<<30 {
		t.Fatalf("100 GB = %d bytes", got)
	}
	if got := bandwidthLimit("unlimited"); got != 0 {
		t.Fatalf("unlimited limit = %d", got)
	}
}

func TestTorConfigNormalizationDefaults(t *testing.T) {
	cfg := (Config{}).normalized()
	if cfg.MaxCircuits != 32 || cfg.StartupTimeout.Seconds() != 60 || cfg.CircuitTimeout.Seconds() != 60 || cfg.BootstrapTimeout.Seconds() != 180 {
		t.Fatalf("Tor timing defaults = %+v", cfg)
	}
	if cfg.MaxStreamsPerCircuit != 100 || cfg.NumIntroPoints != 3 || cfg.VirtualPort != 80 {
		t.Fatalf("Tor hidden service defaults = %+v", cfg)
	}
	if cfg.BandwidthRate != "1 MB" || cfg.BandwidthBurst != "2 MB" || cfg.MaxMonthlyBandwidth != "100 GB" {
		t.Fatalf("Tor bandwidth defaults = %+v", cfg)
	}
}

func TestManagerConfigValidationAndStateAccessors(t *testing.T) {
	if _, err := NewManager(context.Background(), Config{VirtualPort: 0}, Paths{}, nil); err == nil {
		t.Fatal("nil backend handler was accepted")
	}
	if _, err := NewManager(context.Background(), Config{VirtualPort: 65536}, Paths{}, http.NotFoundHandler()); err == nil {
		t.Fatal("invalid virtual port was accepted")
	}
	manager, err := NewManager(context.Background(), Config{Expose: true}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	manager.state = Snapshot{Status: "starting", Hostname: "hidden.onion"}
	manager.lastErr = errors.New("diagnostic")
	manager.mu.Unlock()
	if got := manager.Snapshot(); got.Hostname != "" || got.Running {
		t.Fatalf("starting state leaked healthy values: %+v", got)
	}
	if manager.LastError() == nil || manager.OnionAddress() != "hidden.onion" {
		t.Fatal("internal manager accessors did not retain diagnostics/address")
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTorrcAndPrivateDirectories(t *testing.T) {
	root := t.TempDir()
	paths := Paths{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), Log: filepath.Join(root, "log")}
	manager, err := NewManager(context.Background(), Config{SafeLogging: true, UseNetwork: true, ContactEmail: "tor@example.test"}, paths, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.prepare(); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{filepath.Join(paths.Data, "tor"), filepath.Join(paths.Data, "tor", "site"), filepath.Join(paths.Config, "tor"), paths.Log} {
		info, err := os.Stat(directory)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("directory %s mode=%v err=%v", directory, info, err)
		}
	}
	torrc := filepath.Join(paths.Config, "tor", "torrc")
	if err := manager.writeTorrc(torrc, filepath.Join(paths.Data, "tor", "site"), filepath.Join(paths.Data, "tor", "control_port"), 43000); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(torrc)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"ControlPort 127.0.0.1:auto", "SocksPort 127.0.0.1:auto", "HiddenServiceExportCircuitID haproxy", "VanguardsLiteEnabled 1", "SafeLogging 1", "AccountingRule sum", "ContactInfo"} {
		if !strings.Contains(string(contents), expected) {
			t.Errorf("torrc missing %q", expected)
		}
	}
	if expectedLog := `Log "notice file ` + filepath.Join(paths.Log, "tor.log") + `"`; !strings.Contains(string(contents), expectedLog) {
		t.Errorf("torrc log directive missing %q", expectedLog)
	}
	manager.cfg.SafeLogging = false
	if err := manager.writeTorrc(torrc, filepath.Join(paths.Data, "tor", "site"), filepath.Join(paths.Data, "tor", "control_port"), 43000); err != nil {
		t.Fatal(err)
	}
	contents, err = os.ReadFile(torrc)
	if err != nil || !strings.Contains(string(contents), "SafeLogging 0") {
		t.Fatalf("disabled SafeLogging encoding = %q, err=%v", contents, err)
	}
	manager.cfg.SafeLogging = true
	info, err := os.Stat(torrc)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("torrc mode=%v err=%v", info, err)
	}
	if err := manager.writeTorrc(torrc, "bad\npath", "control", 1); err == nil {
		t.Fatal("line-break path was accepted")
	}
}

func TestTorControlAndHostnameFileWaiters(t *testing.T) {
	root := t.TempDir()
	controlPath := filepath.Join(root, "control_port")
	if err := os.WriteFile(controlPath, []byte("PORT=127.0.0.1:45678\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(context.Background(), Config{}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	port, err := manager.waitControlPort(controlPath, make(chan error), &limitedBuffer{max: 100})
	if err != nil || port.control != 45678 {
		t.Fatalf("control port=%+v err=%v", port, err)
	}
	exit := make(chan error, 1)
	exit <- errors.New("exited")
	if _, err := manager.waitControlPort(filepath.Join(root, "missing"), exit, &limitedBuffer{max: 100}); err == nil {
		t.Fatal("process exit was ignored while waiting for control port")
	}
	hostname := "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"
	hostPath := filepath.Join(root, "hostname")
	if err := os.WriteFile(hostPath, []byte(hostname+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := manager.waitHostname(hostPath, make(chan error))
	if err != nil || got != hostname {
		t.Fatalf("hostname=%q err=%v", got, err)
	}
}

func TestLimitedBufferAndDirectHTTPClient(t *testing.T) {
	buffer := &limitedBuffer{max: 5}
	if n, err := buffer.Write([]byte("abcdefgh")); n != 8 || err != nil || buffer.String() != "abcde" {
		t.Fatalf("limited buffer n=%d value=%q err=%v", n, buffer.String(), err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer server.Close()
	manager, err := NewManager(context.Background(), Config{}, Paths{}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	response, err := manager.GetHTTPClient(false).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("direct client status = %d", response.StatusCode)
	}
}
