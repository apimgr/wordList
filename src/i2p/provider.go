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
	"strconv"
	"strings"
	"time"
)

var errI2PSAMStartupTimeout = errors.New("managed i2pd SAM port startup timed out")

func startDedicated(ctx context.Context, cfg Config, paths Paths, handler http.Handler, provider Provider, binary string, onBuilding func()) (*Service, error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	if provider == ProviderNone {
		return nil, errNoProvider
	}
	if err := preparePaths(paths); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("allocate I2P backend: %w", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	service := &Service{Provider: provider, BackendPort: port, listener: listener, samAddress: cfg.SAMAddress, onBuilding: onBuilding, closed: make(chan struct{})}
	service.httpServer = &http.Server{Handler: stripI2PHeaders(handler), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = service.httpServer.Serve(listener) }()
	if provider == ProviderI2PD {
		address, err := startI2PD(ctx, cfg, paths, binary, service)
		if err != nil {
			_ = service.Close()
			return nil, err
		}
		service.samAddress = address
	}
	keyPath := filepath.Join(paths.Data, "i2p", "site", "site-keys.dat")
	if err := createSAMSession(ctx, cfg, service.samAddress, keyPath, port, service); err != nil {
		_ = service.Close()
		return nil, err
	}
	log.Printf("INFO: I2P eepsite started (%s) on virtual port %d", providerName(provider), cfg.VirtualPort)
	return service, nil
}

func resolveProvider(cfg Config) (Provider, string) {
	for _, candidate := range i2pdCandidates(cfg.Binary) {
		resolved, err := exec.LookPath(candidate)
		if err != nil {
			continue
		}
		info, err := os.Stat(resolved)
		if err == nil && info.Mode().IsRegular() {
			return ProviderI2PD, resolved
		}
	}
	if probeSAM(cfg.SAMAddress) {
		return ProviderSAM, ""
	}
	return ProviderNone, ""
}

func i2pdCandidates(configured string) []string {
	if configured != "" {
		return []string{configured}
	}
	return []string{"/usr/bin/i2pd", "/usr/sbin/i2pd", "/usr/local/bin/i2pd", "/opt/homebrew/bin/i2pd", "i2pd"}
}

func probeSAM(address string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return probeSAMContext(ctx, address)
}

func probeSAMContext(ctx context.Context, address string) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	conn, reader, err := samDial(ctx, address)
	if err != nil {
		return false
	}
	_, _ = samCommandContext(ctx, conn, reader, 5*time.Second, "QUIT")
	_ = conn.Close()
	return true
}

func preparePaths(paths Paths) error {
	if strings.TrimSpace(paths.Config) == "" || strings.TrimSpace(paths.Data) == "" {
		return errors.New("I2P configuration and data directories are required")
	}
	for _, root := range []string{paths.Config, paths.Data, paths.Log} {
		if root == "" {
			continue
		}
		if err := os.MkdirAll(root, 0700); err != nil {
			return fmt.Errorf("create I2P storage root: %w", err)
		}
		info, err := os.Lstat(root)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			if err != nil {
				return fmt.Errorf("inspect I2P storage root: %w", err)
			}
			return errors.New("I2P storage root must be a real directory")
		}
	}
	for _, dir := range []string{filepath.Join(paths.Config, "i2p"), filepath.Join(paths.Data, "i2p"), filepath.Join(paths.Data, "i2p", "site"), paths.Log} {
		if dir == "" {
			continue
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create private I2P directory: %w", err)
		}
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			if err != nil {
				return fmt.Errorf("inspect private I2P directory: %w", err)
			}
			return errors.New("private I2P directory must be a real directory")
		}
		if err := os.Chmod(dir, 0700); err != nil {
			return fmt.Errorf("secure I2P directory: %w", err)
		}
	}
	return nil
}

func (s *Service) monitor(ctx context.Context) error {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	probeFailures := 0
	for {
		select {
		case <-s.closed:
			return errors.New("I2P service is restarting")
		case err := <-s.sessionLost:
			return fmt.Errorf("I2P SAM session was lost: %w", err)
		case <-ctx.Done():
			return ctx.Err()
		case <-s.exited:
			if s.exitErr == nil {
				return errors.New("managed i2pd exited")
			}
			return fmt.Errorf("managed i2pd exited: %w", s.exitErr)
		case <-ticker.C:
			if s.Provider == ProviderSAM {
				if probeSAM(s.samAddress) {
					probeFailures = 0
				} else {
					probeFailures++
					if probeFailures >= 3 {
						return errors.New("external I2P SAM bridge failed three liveness probes")
					}
				}
			}
		}
	}
}

func stripI2PHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key := range r.Header {
			if strings.HasPrefix(strings.ToLower(key), "x-i2p-") {
				r.Header.Del(key)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func providerName(provider Provider) string {
	switch provider {
	case ProviderI2PD:
		return "i2pd"
	case ProviderSAM:
		return "sam"
	default:
		return "none"
	}
}

func (s *Service) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return s.CloseContext(ctx)
}

func (s *Service) CloseContext(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("I2P close context is required")
	}
	var closeErr error
	s.close.Do(func() {
		if s.closed != nil {
			close(s.closed)
		}
		if s.forward != nil {
			if err := s.forward.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if s.control != nil {
			if err := s.control.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if s.httpServer != nil {
			_ = s.httpServer.Close()
		}
		if s.listener != nil {
			_ = s.listener.Close()
		}
		if s.process != nil {
			closeErr = stopProcessContext(ctx, s.process, s.exited)
		}
	})
	return closeErr
}

func startI2PD(ctx context.Context, cfg Config, paths Paths, binary string, service *Service) (string, error) {
	if strings.TrimSpace(paths.Log) == "" {
		return "", errors.New("I2P log directory is required for managed i2pd")
	}
	configDir := filepath.Join(paths.Config, "i2p")
	dataDir := filepath.Join(paths.Data, "i2p")
	confPath := filepath.Join(configDir, "i2pd.conf")
	tunConf := filepath.Join(configDir, "tunnels.conf")
	tunDir := filepath.Join(configDir, "tunnels.d")
	pidPath := filepath.Join(dataDir, "i2pd.pid")
	certificatesDir, err := reseedCertificatesDir()
	if err != nil {
		return "", err
	}
	reapStaleI2PD(pidPath, binary)
	samPort, err := freeLoopbackPort()
	if err != nil {
		return "", err
	}
	if err := writePrivateFile(confPath, []byte(i2pdConfig(samPort, filepath.Join(paths.Log, "i2pd.log"), certificatesDir))); err != nil {
		return "", err
	}
	if err := writePrivateFile(tunConf, nil); err != nil {
		return "", err
	}
	if err := os.MkdirAll(tunDir, 0700); err != nil {
		return "", err
	}
	if err := requireEmptyDirectory(tunDir); err != nil {
		return "", err
	}
	if err := os.Chmod(tunDir, 0700); err != nil {
		return "", err
	}
	cmd := exec.Command(binary, "--conf", confPath, "--tunconf", tunConf, "--tunnelsdir", tunDir, "--datadir", dataDir, "--pidfile", pidPath)
	setParentDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start dedicated i2pd: %w", err)
	}
	exited := make(chan struct{})
	service.process, service.exited = cmd, exited
	go func() { service.exitErr = cmd.Wait(); close(exited) }()
	address := net.JoinHostPort("127.0.0.1", fmt.Sprint(samPort))
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		if probeSAM(address) {
			return address, nil
		}
		select {
		case <-ctx.Done():
			_ = stopProcess(cmd, exited)
			return "", ctx.Err()
		case <-exited:
			return "", fmt.Errorf("i2pd exited before its SAM port opened: %v", cmd.ProcessState)
		case <-deadline.C:
			_ = stopProcess(cmd, exited)
			return "", fmt.Errorf("%w; inspect %s", errI2PSAMStartupTimeout, filepath.Join(paths.Log, "i2pd.log"))
		case <-ticker.C:
		}
	}
}

func freeLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

func writePrivateFile(path string, contents []byte) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".i2p-private-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	return nil
}

func requireEmptyDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		if err != nil {
			return fmt.Errorf("inspect private I2P tunnel directory: %w", err)
		}
		return errors.New("private I2P tunnel path must be a real directory")
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return fmt.Errorf("inspect private I2P tunnel directory: %w", err)
	}
	if len(entries) != 0 {
		return errors.New("private I2P tunnel directory must be empty")
	}
	return nil
}

func reseedCertificatesDir() (string, error) {
	return findReseedCertificates([]string{"/usr/share/i2pd/certificates", "/var/lib/i2pd/certificates", "/usr/local/share/i2pd/certificates"})
}

func findReseedCertificates(candidates []string) (string, error) {
	for _, directory := range candidates {
		info, err := os.Stat(directory)
		if err == nil && info.IsDir() {
			return directory, nil
		}
	}
	return "", errors.New("packaged I2P reseed trust certificates were not found")
}

func i2pdConfig(samPort int, logPath, certificatesDir string) string {
	sanitize := strings.NewReplacer("\n", "", "\r", "").Replace
	logPath = sanitize(logPath)
	certificatesDir = sanitize(certificatesDir)
	return fmt.Sprintf("daemon = false\nipv4 = true\nipv6 = false\nnotransit = true\nfloodfill = false\nlog = file\nlogfile = %s\nloglevel = warn\ncertsdir = %s\n\n[http]\nenabled = false\n[httpproxy]\nenabled = false\n[socksproxy]\nenabled = false\n[sam]\nenabled = true\naddress = 127.0.0.1\nport = %d\n[bob]\nenabled = false\n[i2cp]\nenabled = false\n[i2pcontrol]\nenabled = false\n[upnp]\nenabled = false\n", logPath, certificatesDir, samPort)
}

func stopProcess(cmd *exec.Cmd, exited <-chan struct{}) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return stopProcessContext(ctx, cmd, exited)
}

func stopProcessContext(ctx context.Context, cmd *exec.Cmd, exited <-chan struct{}) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	_ = terminateProcess(cmd.Process)
	select {
	case <-exited:
		return nil
	case <-ctx.Done():
	}
	_ = cmd.Process.Kill()
	select {
	case <-exited:
		return ctx.Err()
	case <-time.After(2 * time.Second):
		return errors.New("i2pd did not exit after kill")
	}
}

func reapStaleI2PD(pidPath, binary string) {
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid < 2 {
		return
	}
	if !isManagedProcess(pid, binary) {
		return
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	_ = terminateProcess(process)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = process.Kill()
}
