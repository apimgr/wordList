package banner

import (
	"strings"

	common "github.com/apimgr/wordList/src/common/banner"
	"github.com/apimgr/wordList/src/common/i18n"
)

// ServerBannerInfo contains the resolved values shown during server startup.
type ServerBannerInfo struct {
	AppName             string
	Version             string
	AppMode             string
	StartupDatetime     string
	URLs                []string
	OnionURL            string
	I2PURL              string
	SMTPAddress         string
	AdminToken          string
	AdminTokenGenerated bool
	ForceColor          *bool
	Lang                string
}

func serverBanner(info ServerBannerInfo) common.Banner {
	name := info.AppName
	if name == "" {
		name = "wordList"
	}
	version := info.Version
	if version == "" {
		version = "dev"
	}
	translate := func(key string) string { return i18n.Translate(info.Lang, key) }
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "development") {
		modeIcon = "🔧"
	}
	banner := common.Banner{
		Micro:      name,
		ForceColor: info.ForceColor,
		Groups: [][]common.Line{
			{{Plain: name + " · " + version, Fancy: "🚀 " + name + " · 📦 " + version}},
			{{Icon: modeIcon, Plain: translate("cli.running_in_mode_label") + ": " + info.AppMode}},
		},
	}
	var overlays []common.Line
	for _, overlay := range []struct{ icon, key, value string }{
		{"🧅", "cli.banner_onion_label", info.OnionURL},
		{"🔗", "cli.banner_i2p_label", info.I2PURL},
		{"📧", "cli.banner_smtp_label", info.SMTPAddress},
	} {
		if overlay.value != "" {
			overlays = append(overlays, common.Line{Icon: overlay.icon, Plain: translate(overlay.key) + ": " + overlay.value})
		}
	}
	if len(overlays) > 0 {
		banner.Groups = append(banner.Groups, overlays)
	}
	var tail []common.Line
	for _, address := range info.URLs {
		tail = append(tail, common.Line{Icon: "📡", Plain: translate("cli.banner_listening_label") + " " + address})
	}
	tail = append(tail, common.Line{Icon: "✅", Plain: translate("cli.banner_started_label") + " " + info.StartupDatetime})
	banner.Groups = append(banner.Groups, tail)
	if len(info.URLs) > 0 {
		banner.Micro += " " + info.URLs[0]
	}
	if info.AdminToken != "" {
		token := strings.TrimSpace(info.AdminToken)
		labelKey := "cli.banner_admin_token_label"
		if !info.AdminTokenGenerated {
			token = maskOperatorToken(token)
			labelKey = "cli.banner_admin_token_masked_label"
		}
		label := translate(labelKey)
		if label == "cli.banner_admin_token_label" {
			label = "Admin token (shown once)"
		}
		if label == "cli.banner_admin_token_masked_label" {
			label = "Admin token (masked)"
		}
		if token != "" {
			banner.After = append(banner.After, label+": "+token)
		}
	}
	return banner
}

func maskOperatorToken(token string) string {
	if !strings.HasPrefix(token, "adm_") || len(token) <= len("adm_") {
		return ""
	}
	return "adm_" + token[len(token)-4:]
}

// RenderServerStartupBanner returns the complete shared banner and first-start token line.
func RenderServerStartupBanner(info ServerBannerInfo) string {
	return common.Render(serverBanner(info))
}

// PrintServerStartupBanner prints the server banner through the shared renderer.
func PrintServerStartupBanner(info ServerBannerInfo) { common.Print(serverBanner(info)) }
