package app

import (
	"testing"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/svcmgr"
)

func TestWindowsServiceStatusTextShowsUnknownWithoutChangingHealth(t *testing.T) {
	got := windowsServiceStatusText("en", svcmgr.ServiceStatus{State: "unknown"})
	want := i18n.TranslateFormat("en", "cli.server_status_windows_service", map[string]string{
		"value": i18n.Translate("en", "cli.server_service_state_unknown"),
	})
	if got != want {
		t.Fatalf("Windows SCM status line = %q, want %q", got, want)
	}
}
