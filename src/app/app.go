package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/apimgr/wordList/src/common/terminal"
	"github.com/apimgr/wordList/src/config"
	signalhandler "github.com/apimgr/wordList/src/signal"
	"github.com/apimgr/wordList/src/svcmgr"
)

var ErrRestartRequired = errors.New("supervised restart required")

// Run starts the application runtime and waits for shutdown.
func Run(ctx context.Context, cfg config.ServerConfig) error {
	if ctx == nil {
		return errors.New("application context is required")
	}
	watchContext, stopWatching := context.WithCancel(ctx)
	defer stopWatching()
	go terminal.WatchTerminalSize(watchContext)
	Version = cfg.Version
	CommitID = cfg.CommitID
	BuildEpoch = cfg.BuildEpoch
	OfficialSite = cfg.OfficialSite
	if handled, err := svcmgr.RunWindowsService(func(serviceContext context.Context) error {
		runtimeContext, cancel := context.WithCancel(serviceContext)
		stopParent := context.AfterFunc(ctx, cancel)
		defer func() {
			stopParent()
			cancel()
		}()
		return runLegacy(runtimeContext, &cfg)
	}); handled {
		return err
	} else if err != nil {
		return err
	}
	ignoreHangup()
	signalContext, stopSignals := signalhandler.NotifyContext(ctx)
	defer stopSignals()
	return runLegacy(signalContext, &cfg)
}

// run serves the configured listeners until cancellation, a signal, or a
// listener failure, then shuts the HTTP server down gracefully.
func run(ctx context.Context, srv *http.Server, listeners []net.Listener, ready chan<- struct{}, restart <-chan struct{}) (bool, error) {
	return runWithShutdown(ctx, srv, listeners, ready, restart, nil)
}

func runWithShutdown(ctx context.Context, srv *http.Server, listeners []net.Listener, ready chan<- struct{}, restart <-chan struct{}, onShutdown func()) (bool, error) {
	if ctx == nil {
		return false, errors.New("application context is required")
	}
	if srv == nil {
		return false, errors.New("HTTP server is required")
	}
	if len(listeners) == 0 {
		return false, errors.New("at least one listener is required")
	}
	quit := make(chan os.Signal, 1)
	ignoreHangup()
	signal.Notify(quit, gracefulShutdownSignals()...)
	defer signal.Stop(quit)
	serveErrors := make(chan error, len(listeners))
	for _, listener := range listeners {
		if listener == nil {
			return false, errors.New("listener is required")
		}
		go func(listener net.Listener) {
			if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				select {
				case serveErrors <- err:
				default:
				}
			}
		}(listener)
	}
	if ready != nil {
		close(ready)
	}
	var restartRequested bool
	var serveErr error
	select {
	case <-ctx.Done():
	case <-quit:
	case <-restart:
		restartRequested = true
	case serveErr = <-serveErrors:
	}
	if onShutdown != nil {
		onShutdown()
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return restartRequested, err
	}
	if serveErr != nil {
		return restartRequested, serveErr
	}
	return restartRequested, nil
}
