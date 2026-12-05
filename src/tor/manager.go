package tor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cretz/bine/control"
	"golang.org/x/net/proxy"
)

var onionPattern = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)
var controlPortPattern = regexp.MustCompile(`^PORT=127\.0\.0\.1:([0-9]+)\n$`)
var errBootstrapTimeout = errors.New("tor bootstrap timed out")
var errHostnameTimeout = errors.New("tor onion hostname startup timed out")
var errTorRestartTrigger = errors.New("tor process requires recovery")

func torRestartDelay(err error, attempts int) (time.Duration, bool) {
	if err == nil || errors.Is(err, errBootstrapTimeout) {
		return 0, false
	}
	delays := [...]time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}
	if attempts < 0 || attempts >= len(delays) {
		return 0, false
	}
	return delays[attempts], true
}

// Snapshot contains stable status fields suitable for health output.
type Snapshot struct {
	Enabled            bool
	Running            bool
	State              string
	Status             string
	Hostname           string
	BootstrapPercent   int
	CircuitEstablished bool
	PID                int
	Version            string
	Details            string
}

// Manager owns a dedicated Tor process, control connection, and hidden-service backend.
type Manager struct {
	cfg               Config
	paths             Paths
	handler           http.Handler
	mu                sync.RWMutex
	state             Snapshot
	lastErr           error
	ctx               context.Context
	cancel            context.CancelFunc
	cmd               *exec.Cmd
	ctrl              *control.Conn
	controlConn       net.Conn
	backend           *Backend
	socksAddress      string
	closeOnce         sync.Once
	managerDone       sync.WaitGroup
	restart           chan struct{}
	bandwidthWarnings map[int]bool
}

// NewManager creates a Tor manager without starting any processes.
func NewManager(ctx context.Context, cfg Config, paths Paths, handler http.Handler) (*Manager, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if handler == nil {
		return nil, errors.New("tor backend handler is required")
	}
	cfg = cfg.normalized()
	if cfg.MaxCircuits < 1 || cfg.MaxCircuits > 128 || cfg.NumIntroPoints < 3 || cfg.NumIntroPoints > 10 || cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 || cfg.MaxStreamsPerCircuit < 10 || cfg.MaxStreamsPerCircuit > 500 || cfg.StartupTimeout < 10*time.Second || cfg.StartupTimeout > 300*time.Second || cfg.CircuitTimeout < 10*time.Second || cfg.CircuitTimeout > 300*time.Second || cfg.BootstrapTimeout < 30*time.Second || cfg.BootstrapTimeout > 600*time.Second {
		return nil, errors.New("tor configuration is outside supported limits")
	}
	childCtx, cancel := context.WithCancel(ctx)
	return &Manager{cfg: cfg, paths: paths, handler: handler, ctx: childCtx, cancel: cancel, restart: make(chan struct{}, 1), state: Snapshot{State: "disabled", Status: "disabled"}, bandwidthWarnings: make(map[int]bool)}, nil
}

// Start starts asynchronous bootstrap and returns without waiting for the network.
func (m *Manager) Start() error {
	if m == nil {
		return errors.New("nil Tor manager")
	}
	binary := m.cfg.Binary
	if binary == "" {
		var err error
		binary, err = exec.LookPath("tor")
		if err != nil {
			log.Printf("INFO: Tor binary not found; onion service disabled")
			return nil
		}
	}
	if resolved, err := exec.LookPath(binary); err == nil {
		binary = resolved
	} else {
		log.Printf("INFO: Tor binary not found; onion service disabled")
		return nil
	}
	if _, err := os.Stat(binary); err != nil {
		log.Printf("INFO: Tor binary not found; onion service disabled")
		return nil
	}
	m.mu.Lock()
	m.state.Enabled = true
	m.state.State = "starting"
	m.state.Status = "starting"
	m.mu.Unlock()
	m.managerDone.Add(1)
	go m.run(binary)
	return nil
}

func (m *Manager) run(binary string) {
	defer m.managerDone.Done()
	consecutiveRestarts := 0
	for m.ctx.Err() == nil {
		err := m.runOnce(binary)
		if err == nil {
			consecutiveRestarts = 0
		} else if m.ctx.Err() == nil {
			m.mu.Lock()
			if m.state.Running {
				consecutiveRestarts = 0
			}
			m.lastErr = err
			m.state.Running = false
			m.state.State = "error"
			m.state.Status = "unavailable"
			m.state.Details = err.Error()
			m.mu.Unlock()
			log.Printf("WARN: Tor unavailable: %v", err)
		}
		if m.ctx.Err() != nil {
			return
		}
		if delay, shouldRestart := torRestartDelay(err, consecutiveRestarts); shouldRestart {
			timer := time.NewTimer(delay)
			consecutiveRestarts++
			select {
			case <-m.ctx.Done():
				timer.Stop()
				return
			case <-m.restart:
				timer.Stop()
				consecutiveRestarts = 0
			case <-timer.C:
			}
			m.mu.Lock()
			m.state.State = "starting"
			m.state.Status = "starting"
			m.mu.Unlock()
			continue
		}
		select {
		case <-m.ctx.Done():
			return
		case <-m.restart:
			consecutiveRestarts = 0
			continue
		}
	}
}

func (m *Manager) runOnce(binary string) error {
	if err := m.prepare(); err != nil {
		return err
	}
	b, err := startBackend(m.handler)
	if err != nil {
		return err
	}
	m.backend = b
	defer func() { _ = b.Close(); m.backend = nil }()
	torDir := filepath.Join(m.paths.Data, "tor")
	hostDir := filepath.Join(torDir, "site")
	controlFile := filepath.Join(torDir, "control_port")
	socksFile := filepath.Join(torDir, "socks_port")
	if err := removeStaleControlFile(controlFile); err != nil {
		return fmt.Errorf("remove stale Tor control port file: %w", err)
	}
	if err := removeStaleControlFile(socksFile); err != nil {
		return fmt.Errorf("remove stale Tor SOCKS port file: %w", err)
	}
	torrc := filepath.Join(m.paths.Config, "tor", "torrc")
	if err = m.writeTorrc(torrc, hostDir, controlFile, b.Port()); err != nil {
		return err
	}
	args := []string{"-f", torrc}
	cmd := exec.Command(binary, args...)
	capture := &limitedBuffer{max: 32 << 10}
	cmd.Stdout = io.Discard
	cmd.Stderr = capture
	if err = cmd.Start(); err != nil {
		return err
	}
	m.mu.Lock()
	m.cmd = cmd
	m.state.PID = cmd.Process.Pid
	m.mu.Unlock()
	exit := make(chan error, 1)
	go func() { exit <- cmd.Wait() }()
	defer func() {
		m.shutdownProcess(cmd, exit)
		m.mu.Lock()
		m.cmd = nil
		m.ctrl = nil
		m.controlConn = nil
		m.state.PID = 0
		m.mu.Unlock()
	}()
	controlPort, err := m.waitControlPort(controlFile, exit, capture)
	if err != nil {
		return err
	}
	if m.cfg.UseNetwork {
		socksPort, socksErr := m.waitControlPort(socksFile, exit, capture)
		if socksErr != nil {
			return socksErr
		}
		controlPort.socks = socksPort.control
	}
	if m.cfg.UseNetwork {
		m.socksAddress = "127.0.0.1:" + strconv.Itoa(controlPort.socks)
	} else {
		m.socksAddress = ""
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(controlPort.control)), 5*time.Second)
	if err != nil {
		return fmt.Errorf("connect Tor control port: %w: %s", err, capture.String())
	}
	ctrl := control.NewConn(textproto.NewConn(conn))
	if err = ctrl.Authenticate(""); err != nil {
		_ = conn.Close()
		return fmt.Errorf("authenticate Tor control port: %w", err)
	}
	m.mu.Lock()
	m.ctrl = ctrl
	m.controlConn = conn
	m.mu.Unlock()
	events := make(chan control.Event, 64)
	if err = ctrl.AddEventListener(events, control.EventCodeStatusClient, control.EventCodeHSDesc); err != nil {
		return err
	}
	eventCtx, eventCancel := context.WithCancel(m.ctx)
	defer eventCancel()
	go func() { _ = ctrl.HandleEvents(eventCtx) }()
	if err = ctrl.SetConf(control.NewKeyVal("DisableNetwork", "0")); err != nil {
		return err
	}
	if err = m.waitBootstrap(ctrl, events, exit, capture); err != nil {
		return err
	}
	if info, infoErr := ctrl.GetInfo("status/circuit-established"); infoErr == nil && len(info) > 0 {
		m.mu.Lock()
		m.state.CircuitEstablished = strings.EqualFold(info[0].Val, "1")
		m.mu.Unlock()
	}
	if info, infoErr := ctrl.GetInfo("version"); infoErr == nil && len(info) > 0 {
		m.mu.Lock()
		m.state.Version = info[0].Val
		m.mu.Unlock()
	}
	hostname, err := m.waitHostname(filepath.Join(hostDir, "hostname"), exit)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.state.State = "running"
	m.state.Status = "healthy"
	m.state.Running = true
	m.state.Hostname = hostname
	m.state.BootstrapPercent = 100
	m.mu.Unlock()
	logTorAddressReady(hostname)
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case ev := <-events:
			switch e := ev.(type) {
			case *control.HSDescEvent:
				if e.Action == "UPLOADED" {
					return m.monitor(ctrl, exit, capture)
				}
			case *control.StatusEvent:
				if e.Type == control.EventCodeLogWarn || e.Type == control.EventCodeLogErr {
					log.Printf("DEBUG: Tor %s event: %s", e.Severity, e.Raw)
				}
			}
		case err := <-exit:
			return fmt.Errorf("%w: tor process exited: %v: %s", errTorRestartTrigger, err, capture.String())
		case <-deadline.C:
			log.Printf("WARN: Tor hidden service descriptor upload timed out")
			return m.monitor(ctrl, exit, capture)
		case <-m.ctx.Done():
			return m.ctx.Err()
		}
	}
}

func removeStaleControlFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func logTorAddressReady(hostname string) {
	log.Printf("INFO: tor.address_ready hostname=%q", hostname)
}

type controlPorts struct{ control, socks int }

func (m *Manager) waitControlPort(path string, exit <-chan error, capture *limitedBuffer) (controlPorts, error) {
	deadline := time.NewTimer(m.cfg.StartupTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-exit:
			return controlPorts{}, fmt.Errorf("%w: tor exited before control port: %v: %s", errTorRestartTrigger, err, capture.String())
		case <-m.ctx.Done():
			return controlPorts{}, m.ctx.Err()
		case <-deadline.C:
			return controlPorts{}, fmt.Errorf("tor control port startup timed out: %s", capture.String())
		case <-ticker.C:
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			match := controlPortPattern.FindStringSubmatch(string(data))
			if len(match) != 2 {
				continue
			}
			p, err := strconv.Atoi(match[1])
			if err != nil || p < 1 || p > 65535 {
				continue
			}
			return controlPorts{control: p}, nil
		}
	}
}

func (m *Manager) waitBootstrap(ctrl *control.Conn, events <-chan control.Event, exit <-chan error, capture *limitedBuffer) error {
	if vals, err := ctrl.GetInfo("status/bootstrap-phase"); err == nil && len(vals) > 0 && strings.Contains(vals[0].Val, "PROGRESS=100") {
		return nil
	}
	deadline := time.NewTimer(m.cfg.BootstrapTimeout)
	defer deadline.Stop()
	for {
		select {
		case ev := <-events:
			if e, ok := ev.(*control.StatusEvent); ok {
				if e.Type == control.EventCodeStatusClient && e.Action == "BOOTSTRAP" {
					p, _ := strconv.Atoi(e.Arguments["PROGRESS"])
					m.mu.Lock()
					m.state.BootstrapPercent = p
					m.mu.Unlock()
					if p >= 100 {
						return nil
					}
				}
				if e.Type == control.EventCodeLogWarn || e.Type == control.EventCodeLogErr {
					log.Printf("DEBUG: Tor %s event: %s", e.Severity, e.Raw)
				}
			}
		case err := <-exit:
			return fmt.Errorf("%w: tor exited during bootstrap: %v: %s", errTorRestartTrigger, err, capture.String())
		case <-deadline.C:
			return errBootstrapTimeout
		case <-m.ctx.Done():
			return m.ctx.Err()
		}
	}
}

func (m *Manager) waitHostname(path string, exit <-chan error) (string, error) {
	deadline := time.NewTimer(m.cfg.StartupTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			data, err := os.ReadFile(path)
			if err == nil {
				h := strings.TrimSpace(string(data))
				if onionPattern.MatchString(h) {
					return h, nil
				}
			}
		case err := <-exit:
			return "", fmt.Errorf("tor exited before hostname was ready: %v", err)
		case <-deadline.C:
			return "", errHostnameTimeout
		case <-m.ctx.Done():
			return "", m.ctx.Err()
		}
	}
}

func (m *Manager) monitor(ctrl *control.Conn, exit <-chan error, capture *limitedBuffer) error {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-exit:
			return fmt.Errorf("%w: tor process exited: %v: %s", errTorRestartTrigger, err, capture.String())
		case <-ticker.C:
			if _, err := ctrl.GetInfo("status/bootstrap-phase"); err != nil {
				return fmt.Errorf("%w: tor control connection lost: %v", errTorRestartTrigger, err)
			}
		case <-m.ctx.Done():
			return m.ctx.Err()
		}
	}
}

func (m *Manager) prepare() error {
	for _, dir := range []string{filepath.Join(m.paths.Data, "tor"), filepath.Join(m.paths.Data, "tor", "site"), filepath.Join(m.paths.Config, "tor"), m.paths.Log} {
		if dir == "" {
			continue
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0700); err != nil && !privateDir(dir) {
			return fmt.Errorf("protect Tor directory: %w", err)
		}
	}
	return nil
}

func privateDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir() && info.Mode().Perm()&0077 == 0
}

func (m *Manager) writeTorrc(path, hostDir, controlFile string, backendPort int) error {
	if strings.ContainsAny(path+hostDir+controlFile, "\r\n") {
		return errors.New("tor paths cannot contain line breaks")
	}
	quote := func(s string) string { return strconv.Quote(s) }
	lines := []string{"ControlPort 127.0.0.1:auto", "ControlPortWriteToFile " + quote(controlFile), "CookieAuthentication 1", "DisableNetwork 1", "__OwningControllerProcess " + strconv.Itoa(os.Getpid())}
	if m.cfg.UseNetwork {
		lines = append(lines, "SocksPort 127.0.0.1:auto", "SocksPortWriteToFile "+quote(filepath.Join(m.paths.Data, "tor", "socks_port")))
	} else {
		lines = append(lines, "SocksPort 0")
	}
	lines = append(lines, "DataDirectory "+quote(filepath.Join(m.paths.Data, "tor")), "Log "+quote("notice file "+filepath.Join(m.paths.Log, "tor.log")), "HiddenServiceDir "+quote(hostDir), "HiddenServiceVersion 3", "HiddenServiceNumIntroductionPoints "+strconv.Itoa(m.cfg.NumIntroPoints), "HiddenServiceMaxStreams "+strconv.Itoa(m.cfg.MaxStreamsPerCircuit))
	closeCircuit := "0"
	if m.cfg.CloseCircuitOnStreamLimit {
		closeCircuit = "1"
	}
	safeLogging := "0"
	if m.cfg.SafeLogging {
		safeLogging = "1"
	}
	lines = append(lines, "HiddenServiceMaxStreamsCloseCircuit "+closeCircuit, fmt.Sprintf("HiddenServicePort %d 127.0.0.1:%d", m.cfg.VirtualPort, backendPort), "HiddenServiceExportCircuitID haproxy", "ExitRelay 0", "ExitPolicy reject *:*", "ORPort 0", "PublishServerDescriptor 0", "DirPort 0", "SocksPolicy accept 127.0.0.1", "VanguardsLiteEnabled 1", "SafeLogging "+safeLogging, "MaxCircuitDirtiness 600", "MaxClientCircuitsPending "+strconv.Itoa(m.cfg.MaxCircuits), "LearnCircuitBuildTimeout 0", "CircuitBuildTimeout "+strconv.Itoa(int(m.cfg.CircuitTimeout.Seconds())), "BandwidthRate "+m.cfg.BandwidthRate, "BandwidthBurst "+m.cfg.BandwidthBurst)
	if m.cfg.ContactEmail != "" {
		if strings.ContainsAny(m.cfg.ContactEmail, "\r\n") {
			return errors.New("tor contact email cannot contain line breaks")
		}
		lines = append(lines, "ContactInfo "+quote(m.cfg.ContactEmail))
	}
	if m.cfg.MaxMonthlyBandwidth != "unlimited" {
		lines = append(lines, "AccountingStart month 1 00:00", "AccountingRule sum", "AccountingMax "+m.cfg.MaxMonthlyBandwidth)
	}
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		info, e := os.Stat(path)
		if e != nil || info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("protect Tor configuration: %w", err)
		}
	}
	return nil
}

func (m *Manager) shutdownProcess(cmd *exec.Cmd, exit <-chan error) {
	m.mu.RLock()
	ctrl := m.ctrl
	controlConn := m.controlConn
	m.mu.RUnlock()
	if ctrl != nil {
		shutdownDone := make(chan struct{}, 1)
		go func() {
			_ = ctrl.Signal("SHUTDOWN")
			shutdownDone <- struct{}{}
		}()
		select {
		case <-shutdownDone:
		case <-time.After(time.Second):
		}
	}
	if controlConn != nil {
		_ = controlConn.Close()
	}
	select {
	case processErr := <-exit:
		if processErr != nil {
			log.Printf("DEBUG: tor process shutdown reported: %v", processErr)
		}
		return
	case <-time.After(10 * time.Second):
	}
	if cmd.Process != nil {
		_ = cmd.Process.Signal(os.Interrupt)
	}
	select {
	case processErr := <-exit:
		if processErr != nil {
			log.Printf("DEBUG: tor process shutdown reported: %v", processErr)
		}
		return
	case <-time.After(5 * time.Second):
	}
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	select {
	case processErr := <-exit:
		if processErr != nil {
			log.Printf("DEBUG: tor process shutdown reported: %v", processErr)
		}
	case <-time.After(2 * time.Second):
	}
}

type limitedBuffer struct {
	mu   sync.Mutex
	max  int
	data []byte
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if len(b.data) < b.max {
		keep := b.max - len(b.data)
		if keep > len(p) {
			keep = len(p)
		}
		b.data = append(b.data, p[:keep]...)
	}
	return n, nil
}
func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.data))
}

// Snapshot returns fixed health fields. Detailed diagnostics stay in Details.
func (m *Manager) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.state
	if s.State == "" {
		s.State = torLifecycleState(s.Status)
	}
	if s.Status != "healthy" {
		s.Running = false
		s.Hostname = ""
	}
	if !m.cfg.Expose {
		s.Hostname = ""
	}
	return s
}

// LifecycleState returns the process lifecycle state used to derive the public health status.
func (m *Manager) LifecycleState() string { return m.Snapshot().State }

func torLifecycleState(status string) string {
	switch status {
	case "starting":
		return "starting"
	case "healthy":
		return "running"
	case "unavailable":
		return "error"
	default:
		return "disabled"
	}
}

// OnionAddress returns the internal hostname even when health exposure is disabled.
func (m *Manager) OnionAddress() string { m.mu.RLock(); defer m.mu.RUnlock(); return m.state.Hostname }

// LastError returns an internal diagnostic for trusted CLI use.
func (m *Manager) LastError() error { m.mu.RLock(); defer m.mu.RUnlock(); return m.lastErr }

// CheckBandwidth reports monthly usage thresholds once per manager lifetime.
func (m *Manager) CheckBandwidth() error {
	return m.CheckBandwidthContext(context.Background())
}

func (m *Manager) CheckBandwidthContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("tor bandwidth context is required")
	}
	m.mu.RLock()
	controlConn := m.controlConn
	limit := bandwidthLimit(m.cfg.MaxMonthlyBandwidth)
	m.mu.RUnlock()
	if controlConn == nil || limit == 0 {
		return nil
	}
	deadline := time.Now().Add(5 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	dialer := net.Dialer{Timeout: time.Until(deadline)}
	conn, err := dialer.DialContext(ctx, "tcp", controlConn.RemoteAddr().String())
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	defer func() {
		if err := conn.Close(); err != nil {
			log.Printf("tor bandwidth connection close failed: %v", err)
		}
	}()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	ctrl := control.NewConn(textproto.NewConn(conn))
	if err := ctrl.Authenticate(""); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	values, err := ctrl.GetInfo("accounting/bytes")
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if len(values) == 0 {
		return err
	}
	parts := strings.Fields(values[0].Val)
	if len(parts) != 2 {
		return errors.New("tor returned malformed accounting byte counters")
	}
	read, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return err
	}
	written, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return err
	}
	usage := read + written
	if usage < read {
		return errors.New("tor accounting byte counters overflowed")
	}
	percent := int(usage * 100 / limit)
	for _, threshold := range []int{80, 90, 95} {
		m.mu.Lock()
		warn := percent >= threshold && !m.bandwidthWarnings[threshold]
		if warn {
			m.bandwidthWarnings[threshold] = true
		}
		m.mu.Unlock()
		if warn {
			log.Printf("WARN: Tor monthly bandwidth usage reached %d%%", threshold)
		}
	}
	return nil
}

func bandwidthLimit(value string) uint64 {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(value)))
	if len(fields) != 2 {
		return 0
	}
	amount, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0
	}
	unit := strings.TrimSuffix(fields[1], "s")
	multiplier := map[string]uint64{"b": 1, "byte": 1, "kb": 1 << 10, "kbyte": 1 << 10, "mb": 1 << 20, "mbyte": 1 << 20, "gb": 1 << 30, "gbyte": 1 << 30, "tb": 1 << 40, "tbyte": 1 << 40}[unit]
	if multiplier == 0 || amount > ^uint64(0)/multiplier {
		return 0
	}
	return amount * multiplier
}

// GetHTTPClient returns a client routed through Tor when requested and available.
func (m *Manager) GetHTTPClient(useTor bool) *http.Client {
	if useTor {
		m.mu.RLock()
		address, running := m.socksAddress, m.state.Running
		m.mu.RUnlock()
		if running && address != "" {
			if d, err := proxy.SOCKS5("tcp", address, nil, proxy.Direct); err == nil {
				transport := &http.Transport{DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
					return d.Dial(network, address)
				}}
				return &http.Client{Transport: transport, Timeout: 30 * time.Second}
			}
		}
		return &http.Client{Transport: failingTransport{err: errors.New("tor outbound networking is unavailable")}, Timeout: 30 * time.Second}
	}
	return &http.Client{Timeout: 30 * time.Second}
}

type failingTransport struct{ err error }

func (t failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, t.err }

// Restart gracefully stops Tor and asks the background manager to start it again.
func (m *Manager) Restart() error {
	return m.RestartContext(context.Background())
}

func (m *Manager) RestartContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("tor restart context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	ctrl := m.ctrl
	conn := m.controlConn
	m.mu.RUnlock()
	if ctrl != nil {
		if err := m.stopProcessContext(ctx, ctrl, conn); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.requestRestart()
	return nil
}

// UpdateConfig replaces validated settings for the next Tor process start.
func (m *Manager) UpdateConfig(cfg Config) error {
	cfg = cfg.normalized()
	if cfg.MaxCircuits < 1 || cfg.MaxCircuits > 128 || cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 {
		return errors.New("tor configuration is outside supported limits")
	}
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	return m.Restart()
}

// RegenerateAddress replaces the hidden service key directory and restarts Tor.
func (m *Manager) RegenerateAddress() error {
	if err := m.stopProcess(); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(m.paths.Data, "tor", "site")); err != nil {
		return fmt.Errorf("remove old onion keys: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(m.paths.Data, "tor", "site"), 0700); err != nil {
		return err
	}
	m.requestRestart()
	return nil
}

// ApplyKeys installs externally generated Tor v3 secret key bytes with private permissions.
func (m *Manager) ApplyKeys(privateKey []byte) error {
	if len(privateKey) != 64 {
		return errors.New("tor v3 secret key must contain 64 bytes")
	}
	if err := m.stopProcess(); err != nil {
		return err
	}
	dir := filepath.Join(m.paths.Data, "tor", "site")
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove old onion keys: %w", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "hs_ed25519_secret_key"), append([]byte(torV3SecretHeader), privateKey...), 0600); err != nil {
		return fmt.Errorf("write onion secret key: %w", err)
	}
	if err := os.Chmod(filepath.Join(dir, "hs_ed25519_secret_key"), 0600); err != nil {
		return err
	}
	m.requestRestart()
	return nil
}

// WaitForReady blocks until the onion service publishes a healthy address or its startup window ends.
func (m *Manager) WaitForReady(ctx context.Context) (Snapshot, error) {
	m.mu.RLock()
	timeout := m.cfg.StartupTimeout
	m.mu.RUnlock()
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		snapshot := m.Snapshot()
		if !snapshot.Enabled {
			return snapshot, errors.New("tor is not enabled")
		}
		if snapshot.Status == "healthy" && snapshot.Hostname != "" {
			return snapshot, nil
		}
		if err := m.LastError(); err != nil && snapshot.State == "error" {
			return snapshot, err
		}
		select {
		case <-ctx.Done():
			return snapshot, ctx.Err()
		case <-deadline.C:
			return snapshot, errors.New("tor did not publish a healthy onion address before the startup timeout")
		case <-ticker.C:
		}
	}
}

func (m *Manager) requestRestart() {
	select {
	case m.restart <- struct{}{}:
	default:
	}
}

func (m *Manager) stopProcess() error {
	ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
	defer cancel()
	m.mu.RLock()
	ctrl := m.ctrl
	conn := m.controlConn
	m.mu.RUnlock()
	if ctrl == nil {
		m.mu.RLock()
		pid := m.state.PID
		m.mu.RUnlock()
		if pid == 0 {
			return nil
		}
		return errors.New("tor control connection is unavailable")
	}
	return m.stopProcessContext(ctx, ctrl, conn)
}

func (m *Manager) stopProcessContext(ctx context.Context, ctrl *control.Conn, conn net.Conn) error {
	if ctrl == nil || conn == nil {
		return errors.New("tor control connection is unavailable")
	}
	deadline := time.Now().Add(5 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	dialer := net.Dialer{Timeout: time.Until(deadline)}
	shutdownConn, err := dialer.DialContext(ctx, "tcp", conn.RemoteAddr().String())
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	defer func() {
		if err := shutdownConn.Close(); err != nil {
			log.Printf("tor shutdown connection close failed: %v", err)
		}
	}()
	if err := shutdownConn.SetDeadline(deadline); err != nil {
		return err
	}
	shutdownControl := control.NewConn(textproto.NewConn(shutdownConn))
	if err := shutdownControl.Authenticate(""); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if err := shutdownControl.Signal("SHUTDOWN"); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.mu.RLock()
			pid := m.state.PID
			m.mu.RUnlock()
			if pid == 0 {
				return nil
			}
		case <-ctx.Done():
			m.mu.RLock()
			cmd := m.cmd
			m.mu.RUnlock()
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			return ctx.Err()
		case <-m.ctx.Done():
			return m.ctx.Err()
		}
	}
}

// Close stops the asynchronous manager and its dedicated Tor process.
func (m *Manager) Close() error {
	m.closeOnce.Do(func() {
		m.cancel()
	})
	m.managerDone.Wait()
	return nil
}
