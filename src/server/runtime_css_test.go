package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/config"
)

func TestRuntimeCSSIsGeneratedOnlyForRuntimeOverrides(t *testing.T) {
	defaultNotifications := config.NotificationsConfig{WebUI: config.WebUINotificationConfig{Position: "top-right", Duration: 3, WarningDuration: 5}}
	if _, _, ok := runtimeCSS(&config.ServerConfig{Server: config.ServerSectionConfig{Notifications: defaultNotifications}}); ok {
		t.Fatal("default settings unexpectedly generated runtime CSS")
	}
	cfg := &config.ServerConfig{Server: config.ServerSectionConfig{Notifications: defaultNotifications}, Web: config.WebConfig{UI: config.WebUIConfig{Accent: "#ff79c6"}}}
	css, stamp, ok := runtimeCSS(cfg)
	if !ok || stamp == "" || !strings.Contains(css, ":root {") || !strings.Contains(css, "html.theme-light") || !strings.Contains(css, "html.theme-auto") {
		t.Fatalf("accent runtime CSS is incomplete: ok=%t stamp=%q css=%q", ok, stamp, css)
	}
	red, green, blue, valid := parseAccent(cfg.Web.UI.Accent)
	if !valid {
		t.Fatal("test accent did not parse")
	}
	dark := accessibleAccent(red, green, blue, 40, 42, 54, true)
	light := accessibleAccent(red, green, blue, 255, 255, 255, false)
	if contrastRatio(luminance(dark.r, dark.g, dark.b), luminance(40, 42, 54)) < 4.5 || contrastRatio(luminance(light.r, light.g, light.b), 1) < 4.5 {
		t.Fatal("derived accent colors do not meet the required contrast ratio")
	}
	cfg = &config.ServerConfig{Server: config.ServerSectionConfig{Notifications: config.NotificationsConfig{WebUI: config.WebUINotificationConfig{Position: "top-right", Duration: 0, WarningDuration: 9}}}}
	css, _, ok = runtimeCSS(cfg)
	if !ok || !strings.Contains(css, "--toast-duration: 0s") || !strings.Contains(css, "--toast-duration-warning: 9s") {
		t.Fatalf("toast duration runtime CSS is incomplete: ok=%t css=%q", ok, css)
	}
}

func TestRuntimeCSSHandlerSupportsETagAndHead(t *testing.T) {
	cfg := &config.ServerConfig{
		Server: config.ServerSectionConfig{Notifications: config.NotificationsConfig{WebUI: config.WebUINotificationConfig{Position: "top-right", Duration: 3, WarningDuration: 5}}},
		Web:    config.WebConfig{UI: config.WebUIConfig{Accent: "#123456"}},
	}
	handler := runtimeCSSHandler(cfg)
	request := httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("ETag") == "" || !strings.Contains(response.Body.String(), "--color-primary") {
		t.Fatalf("runtime CSS response = %d, %#v, %q", response.Code, response.Header(), response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil)
	request.Header.Set("If-None-Match", response.Header().Get("ETag"))
	notModified := httptest.NewRecorder()
	handler.ServeHTTP(notModified, request)
	if notModified.Code != http.StatusNotModified {
		t.Fatalf("conditional response = %d, want 304", notModified.Code)
	}
	request = httptest.NewRequest(http.MethodHead, "/static/css/runtime.css", nil)
	head := httptest.NewRecorder()
	handler.ServeHTTP(head, request)
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD response = %d, body length %d", head.Code, head.Body.Len())
	}
}
