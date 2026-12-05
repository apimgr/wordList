package dnsprovider

import (
	"errors"
	"os"
	"strings"
	"sync"

	"github.com/go-acme/lego/v5/providers/dns"
)

var environmentMu sync.Mutex

type environmentValue struct {
	value string
	found bool
}

// WithCredentials temporarily installs provider credentials for one operation.
func WithCredentials(credentials map[string]string, operation func() error) error {
	if operation == nil {
		return errors.New("DNS credential operation is required")
	}
	environmentMu.Lock()
	defer environmentMu.Unlock()
	previous := make(map[string]environmentValue, len(credentials))
	for name, value := range credentials {
		old, found := os.LookupEnv(name)
		previous[name] = environmentValue{value: old, found: found}
		if err := os.Setenv(name, value); err != nil {
			restoreEnvironment(previous)
			return errors.New("DNS provider credentials could not be injected")
		}
	}
	defer restoreEnvironment(previous)
	return operation()
}

// Validate checks provider construction using the supplied credentials without network access.
func Validate(provider string, credentials map[string]string) error {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		return errors.New("DNS provider is not configured")
	}
	return WithCredentials(credentials, func() error {
		if _, err := dns.NewDNSChallengeProviderByName(provider); err != nil {
			return errors.New("DNS provider validation failed")
		}
		return nil
	})
}

func restoreEnvironment(previous map[string]environmentValue) {
	for name, value := range previous {
		if value.found {
			_ = os.Setenv(name, value.value)
		} else {
			_ = os.Unsetenv(name)
		}
	}
}
