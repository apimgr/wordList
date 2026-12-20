package mode

import (
	"errors"
	"strings"
	"testing"
)

func setTestAppMode(t *testing.T, value string) {
	t.Helper()
	if err := SetAppMode(value); err != nil {
		t.Fatalf("SetAppMode(%q) error = %v", value, err)
	}
}

func TestParseMode(t *testing.T) {
	tests := []struct {
		in      string
		want    AppMode
		wantErr bool
	}{
		{"dev", Development, false},
		{"devel", Development, false},
		{"development", Development, false},
		{"prod", Production, false},
		{"production", Production, false},
		{"debug", Debug, false},
		{"bogus", "", true},
	}

	for _, tt := range tests {
		got, err := ParseMode(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseMode(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
		}
		if got != tt.want {
			t.Errorf("ParseMode(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestSetAndGet(t *testing.T) {
	if err := SetAppMode("development"); err != nil {
		t.Fatalf("SetAppMode() error = %v", err)
	}
	if GetAppMode() != Development {
		t.Errorf("GetAppMode() = %v, want %v", GetAppMode(), Development)
	}
	if !IsAppModeDev() {
		t.Error("IsAppModeDev() = false, want true")
	}
	if IsAppModeProd() {
		t.Error("IsAppModeProd() = true, want false")
	}

	if err := SetAppMode("production"); err != nil {
		t.Fatalf("SetAppMode() error = %v", err)
	}
	if !IsAppModeProd() {
		t.Error("IsAppModeProd() = false, want true")
	}

	if err := SetAppMode("invalid"); err == nil {
		t.Error("SetAppMode(\"invalid\") expected error, got nil")
	}
}

func TestInitialize(t *testing.T) {
	// CLI flag takes priority
	if err := Initialize("development"); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}
	if GetAppMode() != Development {
		t.Errorf("GetAppMode() = %v, want %v", GetAppMode(), Development)
	}

	// Env var used when CLI flag empty
	t.Setenv("MODE", "production")
	if err := Initialize(""); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}
	if GetAppMode() != Production {
		t.Errorf("GetAppMode() = %v, want %v", GetAppMode(), Production)
	}

	// Default when nothing set
	t.Setenv("MODE", "")
	if err := Initialize(""); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}
	if GetAppMode() != Production {
		t.Errorf("GetAppMode() = %v, want %v", GetAppMode(), Production)
	}

	// Invalid environment mode is ignored in favor of the default.
	t.Setenv("MODE", "nonsense")
	if err := Initialize(""); err != nil || GetAppMode() != Production {
		t.Errorf("Initialize() with invalid MODE = %v, %v; want production, nil", GetAppMode(), err)
	}
	if err := InitializeWithConfig("", "development", false, false); err != nil || GetAppMode() != Development {
		t.Errorf("InitializeWithConfig() with invalid MODE = %v, %v; want configured development, nil", GetAppMode(), err)
	}
	t.Setenv("MODE", "")
	if err := InitializeWithConfig("", "invalid", false, false); err != nil || GetAppMode() != Production {
		t.Errorf("InitializeWithConfig() with invalid configured mode = %v, %v; want production, nil", GetAppMode(), err)
	}
	if err := InitializeWithConfig("invalid", "development", false, false); err == nil {
		t.Error("invalid CLI mode should return an error")
	}
	if got, err := ParseMode(" DEVELOPMENT "); err != nil || got != Development {
		t.Errorf("ParseMode() with normalized input = %v, %v; want development, nil", got, err)
	}
}

func TestGetErrorDetail(t *testing.T) {
	if got := GetErrorDetail(nil); got != "" {
		t.Errorf("GetErrorDetail(nil) = %q, want empty", got)
	}

	setTestAppMode(t, "production")
	err := errors.New("boom")
	got := GetErrorDetail(err)
	if got != "An internal error occurred. Please try again later." {
		t.Errorf("GetErrorDetail() in production = %q", got)
	}

	setTestAppMode(t, "development")
	got = GetErrorDetail(err)
	if !strings.Contains(got, "boom") || !strings.Contains(got, "Stack trace") {
		t.Errorf("GetErrorDetail() in development missing detail: %q", got)
	}
}

func TestShouldShowDebugEndpoints(t *testing.T) {
	setTestAppMode(t, "development")
	if ShouldShowDebugEndpoints() {
		t.Error("debug endpoints must be disabled in development")
	}
	setTestAppMode(t, "production")
	if ShouldShowDebugEndpoints() {
		t.Error("expected false in production")
	}
	if err := InitializeWithConfig("debug", "", false, false); err != nil {
		t.Fatal(err)
	}
	if !ShouldShowDebugEndpoints() {
		t.Error("debug mode should enable debug endpoints by default")
	}
	t.Setenv("DEBUG", "false")
	if err := InitializeWithConfig("debug", "", false, false); err != nil {
		t.Fatal(err)
	}
	if ShouldShowDebugEndpoints() {
		t.Error("DEBUG=false must disable debug endpoints in debug mode")
	}
	t.Setenv("DEBUG", "affirmative")
	if err := InitializeWithConfig("production", "", false, false); err != nil {
		t.Fatal(err)
	}
	if !ShouldShowDebugEndpoints() {
		t.Error("documented truthy DEBUG values must enable debug endpoints")
	}
	t.Setenv("DEBUG", "")
	if err := InitializeWithConfig("production", "", false, true); err != nil {
		t.Fatal(err)
	}
	if ShouldShowDebugEndpoints() {
		t.Error("explicit --debug=false must take precedence")
	}
}

func TestGetCacheHeaders(t *testing.T) {
	setTestAppMode(t, "development")
	h := GetCacheHeaders()
	if h["Cache-Control"] != "no-cache, no-store, must-revalidate" {
		t.Errorf("dev Cache-Control = %q", h["Cache-Control"])
	}

	setTestAppMode(t, "production")
	h = GetCacheHeaders()
	if h["Cache-Control"] != "public, max-age=31536000, immutable" {
		t.Errorf("prod Cache-Control = %q", h["Cache-Control"])
	}
}

func TestGetLogLevel(t *testing.T) {
	setTestAppMode(t, "development")
	if GetLogLevel() != "debug" {
		t.Errorf("GetLogLevel() = %q, want debug", GetLogLevel())
	}
	setTestAppMode(t, "production")
	if GetLogLevel() != "info" {
		t.Errorf("GetLogLevel() = %q, want info", GetLogLevel())
	}
}

func TestShouldCacheTemplatesAndStaticFiles(t *testing.T) {
	setTestAppMode(t, "production")
	if !ShouldCacheTemplates() || !ShouldCacheStaticFiles() {
		t.Error("expected caching enabled in production")
	}
	setTestAppMode(t, "development")
	if ShouldCacheTemplates() || ShouldCacheStaticFiles() {
		t.Error("expected caching disabled in development")
	}
}

func TestShouldEnableAutoReloadAndProfiling(t *testing.T) {
	setTestAppMode(t, "development")
	if !ShouldEnableAutoReload() || !ShouldEnableProfiling() {
		t.Error("expected auto-reload and profiling enabled in development")
	}
	setTestAppMode(t, "production")
	if ShouldEnableAutoReload() || ShouldEnableProfiling() {
		t.Error("expected auto-reload and profiling disabled in production")
	}
}

func TestGetPanicRecoveryDetail(t *testing.T) {
	setTestAppMode(t, "production")
	if got := GetPanicRecoveryDetail("boom"); got != "Internal Server Error" {
		t.Errorf("GetPanicRecoveryDetail() production = %q", got)
	}

	setTestAppMode(t, "development")
	got := GetPanicRecoveryDetail("boom")
	if !strings.Contains(got, "boom") || !strings.Contains(got, "Stack trace") {
		t.Errorf("GetPanicRecoveryDetail() development missing detail: %q", got)
	}
}

func TestAppModeString(t *testing.T) {
	if Development.String() != "development" {
		t.Errorf("String() = %q", Development.String())
	}
}

func TestDebugLoggingSettingsRequireDebugAndHonorConfig(t *testing.T) {
	t.Cleanup(func() { ConfigureDebugLogging(true, true) })
	if err := InitializeWithConfig("production", "", true, true); err != nil {
		t.Fatal(err)
	}
	ConfigureDebugLogging(false, true)
	if DebugQueriesEnabled() || !DebugCacheEnabled() {
		t.Fatal("debug logging settings did not honor the configured query/cache switches")
	}
	if err := InitializeWithConfig("production", "", false, true); err != nil {
		t.Fatal(err)
	}
	if DebugQueriesEnabled() || DebugCacheEnabled() {
		t.Fatal("debug logging remained enabled after the debug flag was disabled")
	}
	ConfigureDebugLogging(true, true)
}
