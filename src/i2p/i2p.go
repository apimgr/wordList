package i2p

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var ErrDisabled = errors.New("I2P is disabled")

type Provider int

const (
	ProviderNone Provider = iota
	ProviderI2PD
	ProviderSAM
)

type Config struct {
	Enabled          bool
	Expose           bool
	Binary           string
	SAMAddress       string
	VirtualPort      int
	InboundLength    int
	OutboundLength   int
	InboundQuantity  int
	OutboundQuantity int
	SignatureType    int
	BootstrapTimeout time.Duration
}

type Paths struct {
	Config string
	Data   string
	Log    string
}

type Snapshot struct {
	Enabled     bool
	Running     bool
	Status      string
	Address     string
	Provider    string
	VirtualPort int
	Error       string
}

type Manager struct {
	ctx     context.Context
	cancel  context.CancelFunc
	cfg     Config
	paths   Paths
	handler http.Handler

	mu                    sync.RWMutex
	state                 Snapshot
	service               *Service
	done                  chan struct{}
	restart               chan struct{}
	close                 sync.Once
	start                 sync.Once
	started               bool
	noProviderWarned      bool
	providerFailureWarned bool
}

type Service struct {
	Provider    Provider
	Address     string
	BackendPort int

	listener    net.Listener
	httpServer  *http.Server
	control     net.Conn
	forward     net.Conn
	sessionLost chan error
	process     *exec.Cmd
	exited      chan struct{}
	exitErr     error
	samAddress  string
	onBuilding  func()
	close       sync.Once
	closed      chan struct{}
}

func DefaultConfig(container bool) Config {
	return Config{Enabled: container, SAMAddress: "127.0.0.1:7656", VirtualPort: 80,
		InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5,
		SignatureType: 7, BootstrapTimeout: 300 * time.Second}
}

func (c Config) normalized() Config {
	d := DefaultConfig(false)
	if c.SAMAddress == "" {
		c.SAMAddress = d.SAMAddress
	}
	if c.VirtualPort == 0 {
		c.VirtualPort = d.VirtualPort
	}
	if c.InboundQuantity == 0 {
		c.InboundQuantity = d.InboundQuantity
	}
	if c.OutboundQuantity == 0 {
		c.OutboundQuantity = d.OutboundQuantity
	}
	if c.SignatureType == 0 {
		c.SignatureType = d.SignatureType
	}
	if c.BootstrapTimeout == 0 {
		c.BootstrapTimeout = d.BootstrapTimeout
	}
	return c
}

func NewManager(ctx context.Context, cfg Config, paths Paths, handler http.Handler) (*Manager, error) {
	if handler == nil {
		return nil, errors.New("I2P backend handler is required")
	}
	cfg = cfg.normalized()
	if cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 || cfg.InboundLength < 0 || cfg.InboundLength > 7 ||
		cfg.OutboundLength < 0 || cfg.OutboundLength > 7 || cfg.InboundQuantity < 1 || cfg.InboundQuantity > 16 ||
		cfg.OutboundQuantity < 1 || cfg.OutboundQuantity > 16 || cfg.BootstrapTimeout < 30*time.Second || cfg.BootstrapTimeout > 600*time.Second {
		return nil, errors.New("I2P configuration is outside supported limits")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	managerCtx, cancel := context.WithCancel(ctx)
	state := Snapshot{Status: "disabled"}
	state.VirtualPort = cfg.VirtualPort
	return &Manager{ctx: managerCtx, cancel: cancel, cfg: cfg, paths: paths, handler: handler, state: state, done: make(chan struct{}), restart: make(chan struct{}, 1)}, nil
}

func (m *Manager) Start() error {
	if m == nil {
		return errors.New("nil I2P manager")
	}
	m.start.Do(func() {
		m.mu.Lock()
		m.started = true
		m.mu.Unlock()
		go m.run()
	})
	return nil
}

func (m *Manager) run() {
	defer close(m.done)
	backoff := 5 * time.Second
	startupTimeoutRetries := 0
	for m.ctx.Err() == nil {
		m.mu.RLock()
		cfg := m.cfg
		m.mu.RUnlock()
		if !cfg.Enabled {
			m.mu.Lock()
			m.state = Snapshot{Status: "disabled"}
			m.mu.Unlock()
			select {
			case <-m.ctx.Done():
				return
			case <-m.restart:
				continue
			}
		}
		provider, binary := resolveProvider(cfg)
		if provider != ProviderNone {
			m.mu.Lock()
			m.noProviderWarned = false
			m.state = Snapshot{Enabled: true, Status: "starting", Provider: providerName(provider), VirtualPort: cfg.VirtualPort}
			m.mu.Unlock()
		}
		onBuilding := func() {
			m.mu.Lock()
			if m.ctx.Err() == nil {
				m.state.Status = "building"
			}
			m.mu.Unlock()
		}
		svc, err := startDedicated(m.ctx, cfg, m.paths, m.handler, provider, binary, onBuilding)
		retryDelay := time.Duration(0)
		runtimeFailure := false
		if err == nil {
			startupTimeoutRetries = 0
			m.mu.Lock()
			m.service = svc
			m.providerFailureWarned = false
			m.state = Snapshot{Enabled: true, Running: true, Status: "running", Address: svc.Address, Provider: providerName(svc.Provider), VirtualPort: cfg.VirtualPort}
			m.mu.Unlock()
			logI2PAddressReady(svc.Address)
			err = svc.monitor(m.ctx)
			runtimeFailure = true
			_ = svc.Close()
			m.mu.Lock()
			m.service = nil
			m.state.Running = false
			m.state.Status = "error"
			m.state.Error = safeError(err)
			m.mu.Unlock()
		} else if errors.Is(err, errNoProvider) {
			m.mu.Lock()
			warn := !m.noProviderWarned
			m.noProviderWarned = true
			m.state = Snapshot{Status: "no_provider", VirtualPort: cfg.VirtualPort}
			m.mu.Unlock()
			if warn {
				log.Printf("WARN: no I2P provider is available; eepsite is disabled")
			}
		} else if m.ctx.Err() == nil {
			m.mu.Lock()
			warn := !m.providerFailureWarned
			m.providerFailureWarned = true
			m.state.Running = false
			m.state.Status = "error"
			m.state.Error = safeError(err)
			m.mu.Unlock()
			if warn {
				log.Printf("WARN: I2P eepsite unavailable: %v", err)
			}
			if runtimeFailure {
				retryDelay = backoff
				if backoff < 300*time.Second {
					backoff *= 2
					if backoff > 300*time.Second {
						backoff = 300 * time.Second
					}
				}
			} else if errors.Is(err, errI2PDuplicateDestination) {
				retryDelay = 60 * time.Second
			} else if errors.Is(err, errI2PSAMStartupTimeout) {
				delays := [...]time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}
				if startupTimeoutRetries < len(delays) {
					retryDelay = delays[startupTimeoutRetries]
					startupTimeoutRetries++
				}
			}
		}
		if m.ctx.Err() != nil {
			return
		}
		if retryDelay <= 0 {
			select {
			case <-m.ctx.Done():
				return
			case <-m.restart:
				backoff = 5 * time.Second
				startupTimeoutRetries = 0
			}
			continue
		}
		timer := time.NewTimer(retryDelay)
		select {
		case <-m.ctx.Done():
			timer.Stop()
			return
		case <-m.restart:
			timer.Stop()
			backoff = 5 * time.Second
			startupTimeoutRetries = 0
		case <-timer.C:
		}
	}
}

func logI2PAddressReady(address string) {
	log.Printf("INFO: i2p.address_ready hostname=%q", address)
}

func (m *Manager) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.state
	if !m.cfg.Expose {
		s.Address = ""
	}
	return s
}

func (m *Manager) EepsiteAddress() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.service == nil {
		return ""
	}
	return m.service.Address
}

func (m *Manager) Restart() error {
	return m.RestartContext(context.Background())
}

func (m *Manager) RestartContext(ctx context.Context) error {
	if m == nil {
		return errors.New("nil I2P manager")
	}
	if ctx == nil {
		return errors.New("I2P restart context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	service := m.service
	m.mu.RUnlock()
	if service != nil {
		if err := service.CloseContext(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	select {
	case m.restart <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

// CheckHealth restarts an enabled provider that stopped responding after startup.
func (m *Manager) CheckHealth() error {
	return m.CheckHealthContext(context.Background())
}

func (m *Manager) CheckHealthContext(ctx context.Context) error {
	if m == nil {
		return errors.New("nil I2P manager")
	}
	if ctx == nil {
		return errors.New("I2P health context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	state := m.state
	service := m.service
	enabled := m.cfg.Enabled
	m.mu.RUnlock()
	if !enabled || state.Status == "disabled" || state.Status == "starting" || state.Status == "building" {
		return nil
	}
	if state.Status == "error" || state.Status == "no_provider" || service == nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		return m.RestartContext(ctx)
	}
	switch service.Provider {
	case ProviderSAM:
		if !probeSAMContext(ctx, service.samAddress) {
			if err := ctx.Err(); err != nil {
				return err
			}
			return m.RestartContext(ctx)
		}
	case ProviderI2PD:
		select {
		case <-service.exited:
			return m.RestartContext(ctx)
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	return nil
}

func (m *Manager) UpdateConfig(cfg Config) error {
	cfg = cfg.normalized()
	if cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 || cfg.InboundLength < 0 || cfg.InboundLength > 7 || cfg.OutboundLength < 0 || cfg.OutboundLength > 7 || cfg.InboundQuantity < 1 || cfg.InboundQuantity > 16 || cfg.OutboundQuantity < 1 || cfg.OutboundQuantity > 16 || cfg.BootstrapTimeout < 30*time.Second || cfg.BootstrapTimeout > 600*time.Second {
		return errors.New("I2P configuration is outside supported limits")
	}
	m.mu.Lock()
	if m.cfg == cfg {
		m.mu.Unlock()
		return nil
	}
	service := m.service
	m.cfg = cfg
	if !cfg.Enabled {
		m.noProviderWarned = false
		m.providerFailureWarned = false
		m.state = Snapshot{Status: "disabled", VirtualPort: cfg.VirtualPort}
	} else if service != nil {
		m.state = Snapshot{Enabled: true, Status: "starting", Provider: providerName(service.Provider), VirtualPort: cfg.VirtualPort}
	} else {
		m.state = Snapshot{Status: "disabled", VirtualPort: cfg.VirtualPort}
	}
	m.mu.Unlock()
	if service != nil {
		_ = service.Close()
	}
	return m.Restart()
}

func (m *Manager) RegenerateAddress() (string, error) {
	m.mu.Lock()
	svc := m.service
	m.service = nil
	m.state.Running = false
	m.state.Status = "starting"
	m.mu.Unlock()
	if svc != nil {
		_ = svc.Close()
	}
	if err := os.RemoveAll(filepath.Join(m.paths.Data, "i2p", "site")); err != nil {
		return "", fmt.Errorf("remove old I2P destination: %w", err)
	}
	if err := m.Restart(); err != nil {
		return "", err
	}
	m.mu.RLock()
	wait := m.cfg.BootstrapTimeout + 90*time.Second
	m.mu.RUnlock()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			snapshot := m.Snapshot()
			if snapshot.Status == "running" {
				if address := m.EepsiteAddress(); address != "" {
					return address, nil
				}
			}
			if snapshot.Status == "no_provider" {
				return "", errNoProvider
			}
		case <-deadline.C:
			return "", errors.New("I2P address regeneration timed out")
		case <-m.ctx.Done():
			return "", m.ctx.Err()
		}
	}
}

func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.close.Do(func() {
		m.cancel()
		m.mu.RLock()
		svc := m.service
		m.mu.RUnlock()
		if svc != nil {
			_ = svc.Close()
		}
	})
	m.mu.RLock()
	started := m.started
	m.mu.RUnlock()
	if started {
		select {
		case <-m.done:
		case <-time.After(12 * time.Second):
		}
	}
	return nil
}

func safeError(err error) string {
	if err == nil {
		return ""
	}
	return strings.TrimSpace(err.Error())
}
