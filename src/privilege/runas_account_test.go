package privilege

import (
	"strings"
	"testing"
)

func TestValidRunAsAccount(t *testing.T) {
	for _, account := range []string{"alice", `CONTOSO\alice`, "alice@example.test", ".\\Administrator", "user-name_1"} {
		if !ValidRunAsAccount(account) {
			t.Errorf("ValidRunAsAccount(%q) = false", account)
		}
	}
	for _, account := range []string{"", " alice", "alice ", "alice\nother", "/user:alice", `alice" /savecred`, strings.Repeat("a", 257)} {
		if ValidRunAsAccount(account) {
			t.Errorf("ValidRunAsAccount(%q) = true", account)
		}
	}
}
