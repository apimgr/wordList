package server

import (
	"strings"
	"testing"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/i2p"
	"github.com/apimgr/wordList/src/tor"
)

func TestHelpOverlayCardsUseLocalizedCopyControls(t *testing.T) {
	torState := tor.Snapshot{Enabled: true, Running: true, Hostname: "example.onion"}
	i2pState := i2p.Snapshot{Enabled: true, Running: true, Address: "example.b32.i2p"}
	cards := helpOverlayCards("fr", torState, i2pState)
	if len(cards) != 2 {
		t.Fatalf("overlay card count = %d, want 2", len(cards))
	}
	copied := i18n.Translate("fr", "common.copied")
	copyLabel := i18n.Translate("fr", "common.copy")
	for _, card := range cards {
		content := string(card.Content)
		if !strings.Contains(content, `data-js-copy`) || !strings.Contains(content, `data-copied-label="`+copied+`"`) || !strings.Contains(content, `aria-label="`+copyLabel+`"`) || !strings.Contains(content, `aria-live="polite"`) {
			t.Errorf("%s card is missing functional localized copy feedback: %s", card.ID, content)
		}
	}
	if !strings.Contains(string(cards[0].Content), `data-copy="example.onion"`) {
		t.Error("Tor copy control does not contain its onion address")
	}
	if !strings.Contains(string(cards[1].Content), `data-copy="http://example.b32.i2p"`) {
		t.Error("I2P copy control does not contain its HTTP address")
	}
}

func TestHelpOverlayCardsRequirePublishedRunningAddresses(t *testing.T) {
	cases := []struct {
		name string
		tor  tor.Snapshot
		i2p  i2p.Snapshot
	}{
		{name: "disabled", tor: tor.Snapshot{Running: true, Hostname: "example.onion"}},
		{name: "not running", tor: tor.Snapshot{Enabled: true, Hostname: "example.onion"}},
		{name: "invalid onion", tor: tor.Snapshot{Enabled: true, Running: true, Hostname: "example.com"}},
		{name: "i2p not running", i2p: i2p.Snapshot{Enabled: true, Address: "example.b32.i2p"}},
		{name: "invalid i2p", i2p: i2p.Snapshot{Enabled: true, Running: true, Address: "example.i2p"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if cards := helpOverlayCards("en", test.tor, test.i2p); len(cards) != 0 {
				t.Fatalf("cards = %#v, want none", cards)
			}
		})
	}
}
