package email

import (
	"context"
	"errors"
	"log"
	"sync"
)

var ErrNotConfigured = errors.New("email features require SMTP configuration")
var ErrUnavailable = errors.New("email features are unavailable because SMTP is not working")

type Manager struct {
	mu     sync.RWMutex
	config Config
	ready  bool
}

func NewManager(config Config) *Manager {
	return &Manager{config: config}
}

// Check verifies the relay using the same transport and TLS policy as delivery.
func (manager *Manager) Check(ctx context.Context) error {
	if manager == nil {
		return ErrUnavailable
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.ready = false
	if manager.config.Host == "" {
		return ErrNotConfigured
	}
	if err := TestEHLO(ctx, manager.config); err != nil {
		return err
	}
	manager.ready = true
	return nil
}

// Reconfigure replaces relay settings and verifies readiness immediately.
func (manager *Manager) Reconfigure(ctx context.Context, config Config) error {
	if manager == nil {
		return ErrUnavailable
	}
	manager.mu.Lock()
	manager.config = config
	manager.ready = false
	manager.mu.Unlock()
	return manager.Check(ctx)
}

func (manager *Manager) Ready() bool {
	if manager == nil {
		return false
	}
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	return manager.ready
}

// Send refuses delivery unless the most recent readiness check succeeded.
func (manager *Manager) Send(ctx context.Context, message Message) error {
	if manager == nil {
		return ErrUnavailable
	}
	manager.mu.RLock()
	config, ready := manager.config, manager.ready
	manager.mu.RUnlock()
	if !ready {
		return ErrUnavailable
	}
	if err := Send(ctx, config, message); err != nil {
		log.Printf("email.delivery result=failure")
		return err
	}
	log.Printf("email.delivery result=success")
	return nil
}
