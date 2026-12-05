package banner

import (
	"strings"
	"testing"
)

func TestServerBannerBuildsRequiredLinesInSharedRendererGroups(t *testing.T) {
	info := ServerBannerInfo{
		AppName: "wordList", Version: "1.2.3", AppMode: "production [debugging]",
		OnionURL: "http://example.onion", I2PURL: "http://example.b32.i2p", SMTPAddress: "127.0.0.1:2525",
		URLs: []string{"https://example.test"}, StartupDatetime: "December 04, 2026 at 18:19:15 EST",
		AdminToken: "adm_12345678901234567890123456789012", AdminTokenGenerated: true, Lang: "en",
	}
	banner := serverBanner(info)
	got := strings.Builder{}
	for _, group := range banner.Groups {
		for _, line := range group {
			got.WriteString(line.Plain + "\n")
		}
	}
	got.WriteString(strings.Join(banner.After, "\n"))
	result := got.String()
	ordered := []string{
		"wordList · 1.2.3", "Running in mode: production [debugging]", "Tor: http://example.onion",
		"I2P: http://example.b32.i2p", "SMTP: 127.0.0.1:2525", "Listening on https://example.test",
		"Server started on December 04, 2026 at 18:19:15 EST", "Admin token (shown once): adm_12345678901234567890123456789012",
	}
	position := -1
	for _, line := range ordered {
		index := strings.Index(result, line)
		if index < 0 {
			t.Fatalf("server banner omitted %q: %q", line, result)
		}
		if index < position {
			t.Fatalf("server banner line %q appeared out of order: %q", line, result)
		}
		position = index
	}
	if len(banner.Groups) != 4 || len(banner.Groups[0]) != 1 || len(banner.Groups[1]) != 1 || len(banner.Groups[2]) != 3 || len(banner.Groups[3]) != 2 {
		t.Fatalf("unexpected shared banner group boundaries: %#v", banner.Groups)
	}
	if banner.Micro != "wordList https://example.test" {
		t.Fatalf("micro banner = %q", banner.Micro)
	}
}

func TestServerBannerMasksExistingOperatorToken(t *testing.T) {
	secret := "adm_12345678901234567890123456789012"
	banner := serverBanner(ServerBannerInfo{AppName: "wordList", Version: "1.2.3", AppMode: "development", AdminToken: secret, Lang: "en"})
	if len(banner.After) != 1 || banner.After[0] != "Admin token (masked): adm_9012" {
		t.Fatalf("masked operator token line = %#v", banner.After)
	}
	if strings.Contains(banner.After[0], secret) {
		t.Fatalf("banner exposed operator token: %#v", banner.After)
	}
	if got := maskOperatorToken("invalid-token"); got != "" {
		t.Fatalf("invalid token mask = %q, want empty", got)
	}
	if banner := serverBanner(ServerBannerInfo{AppName: "wordList", Version: "1.2.3", AppMode: "development"}); len(banner.After) != 0 {
		t.Fatalf("empty operator token produced banner lines: %#v", banner.After)
	}
}
