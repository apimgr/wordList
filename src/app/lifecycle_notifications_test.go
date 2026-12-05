package app

import (
	"context"
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/common/i18n"
)

func TestLifecycleTemplatesContainRequiredValuesInEveryLocale(t *testing.T) {
	required := []string{"{app_name}", "{fqdn}", "{hostname}", "{version}", "{mode}", "{timestamp}"}
	for _, language := range i18n.Codes() {
		for _, event := range []string{"startup", "shutdown"} {
			template := localizedLifecycleTemplate(language, event)
			if strings.TrimSpace(template.Subject) == "" || strings.TrimSpace(template.Body) == "" {
				t.Fatalf("%s %s template is empty", language, event)
			}
			for _, value := range required {
				if !strings.Contains(template.Subject+template.Body, value) {
					t.Errorf("%s %s template is missing %s", language, event, value)
				}
			}
			if event == "shutdown" && !strings.Contains(template.Subject+template.Body, "{reason}") {
				t.Errorf("%s shutdown template is missing {reason}", language)
			}
		}
	}
}

func TestLifecycleShutdownReasonRequiresKnownCause(t *testing.T) {
	tests := []struct {
		name          string
		updateRestart bool
		ctxErr        error
		want          string
	}{
		{name: "update restart", updateRestart: true, want: "update restart"},
		{name: "signal", ctxErr: context.Canceled, want: "signal"},
		{name: "unknown", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := lifecycleShutdownReason(test.updateRestart, test.ctxErr); got != test.want {
				t.Fatalf("lifecycleShutdownReason() = %q, want %q", got, test.want)
			}
		})
	}
}
