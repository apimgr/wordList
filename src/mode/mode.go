package mode

import (
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"
	"sync"

	"github.com/apimgr/wordList/src/config"
)

// AppMode represents the application mode.
type AppMode string

const (
	// Production mode - optimized for production deployment
	Production AppMode = "production"
	// Development mode - optimized for development
	Development AppMode = "development"
	// Debug mode enables debug defaults without changing the selected environment.
	Debug AppMode = "debug"
)

var (
	// currentMode defaults to production.
	currentMode     AppMode = Production
	debugEnabled    bool
	debugLogQueries bool = true
	debugLogCache   bool = true
	mu              sync.RWMutex
)

type runtimePolicy struct {
	cacheHeaders map[string]string
	logLevel     string
	cacheAssets  bool
	autoReload   bool
	profiling    bool
}

func currentRuntimePolicy() runtimePolicy {
	if IsAppModeDev() {
		return developmentPolicy()
	}
	return productionPolicy()
}

// GetAppMode returns the current application mode.
func GetAppMode() AppMode {
	mu.RLock()
	defer mu.RUnlock()
	return currentMode
}

// SetAppMode sets the application mode.
func SetAppMode(appModeValue string) error {
	parsed, err := ParseMode(appModeValue)
	if err != nil {
		return err
	}

	mu.Lock()
	currentMode = parsed
	debugEnabled = parsed == Debug
	mu.Unlock()

	return nil
}

// ParseMode parses a mode string and returns the corresponding AppMode.
// Accepts: "dev", "development", "prod", "production"
func ParseMode(modeValue string) (AppMode, error) {
	modeValue = strings.ToLower(strings.TrimSpace(modeValue))
	switch modeValue {
	case "dev", "devel", "development":
		return Development, nil
	case "prod", "production":
		return Production, nil
	case "debug":
		return Debug, nil
	default:
		return "", fmt.Errorf("invalid mode: %s (valid options: dev, devel, development, prod, production, debug)", modeValue)
	}
}

// IsAppModeDev reports whether the current mode is development or debug.
func IsAppModeDev() bool {
	return GetAppMode() == Development || GetAppMode() == Debug
}

// IsAppModeProd reports whether the current mode is production.
func IsAppModeProd() bool {
	return GetAppMode() == Production
}

// IsDebugEnabled reports whether explicit debug diagnostics are enabled.
func IsDebugEnabled() bool {
	mu.RLock()
	defer mu.RUnlock()
	return debugEnabled
}

func ConfigureDebugLogging(logQueries, logCache bool) {
	mu.Lock()
	debugLogQueries = logQueries
	debugLogCache = logCache
	mu.Unlock()
}

func DebugQueriesEnabled() bool {
	mu.RLock()
	defer mu.RUnlock()
	return debugEnabled && debugLogQueries
}

func DebugCacheEnabled() bool {
	mu.RLock()
	defer mu.RUnlock()
	return debugEnabled && debugLogCache
}

// Initialize initializes the mode from CLI flag or environment variable
// Priority: CLI flag > MODE env var > default (production)
func Initialize(cliMode string) error {
	return InitializeWithConfig(cliMode, "", false, false)
}

// InitializeWithConfig resolves mode and debug state by their independent priorities.
func InitializeWithConfig(cliMode, configuredMode string, cliDebug, debugProvided bool) error {
	modeStr := "production"
	if cliMode != "" {
		modeStr = cliMode
	} else if envMode := os.Getenv("MODE"); envMode != "" {
		if _, err := ParseMode(envMode); err == nil {
			modeStr = envMode
		} else {
			slog.Warn("invalid mode, ignoring this layer", "setting", "MODE", "value", envMode)
			modeStr = configuredModeOrDefault(configuredMode)
		}
	} else if configuredMode != "" {
		modeStr = configuredModeOrDefault(configuredMode)
	}
	parsed, err := ParseMode(modeStr)
	if err != nil {
		return err
	}
	envDebug := os.Getenv("DEBUG")
	debugEnabledValue := config.ParseBoolOrDefault("DEBUG", envDebug, parsed == Debug)
	if debugProvided {
		debugEnabledValue = cliDebug
	}
	mu.Lock()
	currentMode, debugEnabled = parsed, debugEnabledValue
	mu.Unlock()
	return nil
}

func configuredModeOrDefault(value string) string {
	if strings.TrimSpace(value) == "" {
		return "production"
	}
	if _, err := ParseMode(value); err != nil {
		slog.Warn("invalid mode, ignoring this layer", "setting", "server.mode", "value", value)
		return "production"
	}
	return value
}

// GetErrorDetail returns error details based on the current mode
// In development mode: returns full error details with stack trace
// In production mode: returns generic error message
func GetErrorDetail(err error) string {
	if err == nil {
		return ""
	}

	if IsAppModeDev() {
		// Return detailed error with stack trace
		stack := debug.Stack()
		return fmt.Sprintf("Error: %v\n\nStack trace:\n%s", err, string(stack))
	}

	// Return generic error message in production
	return "An internal error occurred. Please try again later."
}

// ShouldShowDebugEndpoints returns true if debug endpoints should be enabled
func ShouldShowDebugEndpoints() bool {
	return IsDebugEnabled()
}

// GetCacheHeaders returns appropriate cache headers based on the current mode
// Development: no-cache headers to ensure fresh content
// Production: cache headers for optimization
func GetCacheHeaders() map[string]string {
	policy := currentRuntimePolicy()
	headers := make(map[string]string, len(policy.cacheHeaders))
	for name, value := range policy.cacheHeaders {
		headers[name] = value
	}
	return headers
}

// GetLogLevel returns the appropriate log level for the current mode
func GetLogLevel() string {
	return currentRuntimePolicy().logLevel
}

// ShouldCacheTemplates returns true if templates should be cached
func ShouldCacheTemplates() bool {
	return currentRuntimePolicy().cacheAssets
}

// ShouldCacheStaticFiles returns true if static files should be cached
func ShouldCacheStaticFiles() bool {
	return currentRuntimePolicy().cacheAssets
}

// ShouldEnableAutoReload returns true if auto-reload should be enabled
func ShouldEnableAutoReload() bool {
	return currentRuntimePolicy().autoReload
}

// ShouldEnableProfiling returns true if profiling should be enabled
func ShouldEnableProfiling() bool {
	return currentRuntimePolicy().profiling
}

// GetPanicRecoveryDetail returns panic recovery details based on mode
// Development: full stack trace
// Production: generic error message
func GetPanicRecoveryDetail(recovered interface{}) string {
	if IsAppModeDev() {
		stack := debug.Stack()
		return fmt.Sprintf("Panic: %v\n\nStack trace:\n%s", recovered, string(stack))
	}

	return "Internal Server Error"
}

// String returns the string representation of the mode
func (appMode AppMode) String() string {
	return string(appMode)
}
