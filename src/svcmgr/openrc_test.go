package svcmgr

import (
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/privilege"
)

func TestRenderOpenRCUsesCanonicalServiceIdentity(t *testing.T) {
	content := renderOpenRCService("/usr/local/bin/wordList")
	for _, want := range []string{
		"command=\"/usr/local/bin/wordList\"",
		"checkpath -d -m 0755 -o " + privilege.SystemAccountName() + ":" + privilege.SystemAccountName() + " /var/run/apimgr/wordList",
		"checkpath -d -m 0755 -o " + privilege.SystemAccountName() + ":" + privilege.SystemAccountName() + " /var/log/apimgr/wordList",
		"pidfile=\"/var/run/apimgr-wordList.pid\"",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("OpenRC service template does not contain %q:\n%s", want, content)
		}
	}
	if strings.Contains(content, "-o wordList:wordList") {
		t.Fatal("OpenRC service template uses the display name as the service identity")
	}
}
