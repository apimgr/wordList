package server

import (
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strings"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/i2p"
	"github.com/apimgr/wordList/src/tor"
)

type helpCopy struct {
	faqTitle, faq                          string
	troubleTitle, trouble                  string
	torTitle, torBody, torConnect, torNote string
	i2pTitle, i2pBody, i2pConnect, i2pNote string
}

func localizedHelpFor(lang string) helpCopy {
	return helpCopy{
		faqTitle:     i18n.Translate(lang, "help.faq_title"),
		faq:          i18n.Translate(lang, "help.faq"),
		troubleTitle: i18n.Translate(lang, "help.troubleshooting_title"),
		trouble:      i18n.Translate(lang, "help.troubleshooting"),
		torTitle:     i18n.Translate(lang, "help.tor_title"),
		torBody:      i18n.Translate(lang, "help.tor_body"),
		torConnect:   i18n.Translate(lang, "help.tor_connect"),
		torNote:      i18n.Translate(lang, "help.tor_note"),
		i2pTitle:     i18n.Translate(lang, "help.i2p_title"),
		i2pBody:      i18n.Translate(lang, "help.i2p_body"),
		i2pConnect:   i18n.Translate(lang, "help.i2p_connect"),
		i2pNote:      i18n.Translate(lang, "help.i2p_note"),
	}
}

func helpContent(lang string, torState tor.Snapshot, i2pState i2p.Snapshot) string {
	copy := localizedHelpFor(lang)
	var sections []string
	sections = append(sections, "## "+copy.faqTitle+"\n\n"+copy.faq, "## "+copy.troubleTitle+"\n\n"+copy.trouble)
	return strings.Join(sections, "\n\n") + helpOverlayMarkdown(lang, torState, i2pState)
}

func helpPageContent(cfg *config.ServerConfig, request *http.Request, lang string) string {
	copy := localizedHelpFor(lang)
	if content := configuredHelpContent(cfg, request, lang); strings.TrimSpace(content) != "" {
		return content
	}
	return "## " + copy.faqTitle + "\n\n" + copy.faq + "\n\n## " + copy.troubleTitle + "\n\n" + copy.trouble
}

func helpAPIContent(cfg *config.ServerConfig, request *http.Request, lang string, torState tor.Snapshot, i2pState i2p.Snapshot) string {
	if configured := strings.TrimSpace(configuredHelpContent(cfg, request, lang)); configured != "" {
		return configured
	}
	return helpContent(lang, torState, i2pState)
}

func configuredHelpContent(cfg *config.ServerConfig, request *http.Request, lang string) string {
	if cfg == nil {
		return ""
	}
	if request != nil && request.Context().Value(configReadLockContextKey{}) == true {
		return cfg.HelpContentLocked(lang)
	}
	return cfg.HelpContent(lang)
}

func helpFAQCards(lang string) []pageCard {
	copy := localizedHelpFor(lang)
	return []pageCard{
		{ID: "help-faq", Title: copy.faqTitle, Content: helpMarkdownToHTML(copy.faq, "")},
		{ID: "help-troubleshooting", Title: copy.troubleTitle, Content: helpMarkdownToHTML(copy.trouble, "")},
	}
}

func helpOverlayMarkdown(lang string, torState tor.Snapshot, i2pState i2p.Snapshot) string {
	copy := localizedHelpFor(lang)
	var sections []string
	if torState.Enabled && torState.Running && strings.HasSuffix(torState.Hostname, ".onion") {
		sections = append(sections, fmt.Sprintf("\n\n## %s\n\n%s\n\n### %s\n\n`%s`\n\n### %s\n\n%s\n\n%s", copy.torTitle, copy.torBody, i18n.Translate(lang, "help.onion_address"), torState.Hostname, i18n.Translate(lang, "help.how_to_connect"), copy.torConnect, copy.torNote))
	}
	if i2pState.Enabled && i2pState.Running && strings.HasSuffix(i2pState.Address, ".b32.i2p") {
		sections = append(sections, fmt.Sprintf("\n\n## %s\n\n%s\n\n### %s\n\n`http://%s`\n\n### %s\n\n%s\n\n%s", copy.i2pTitle, copy.i2pBody, i18n.Translate(lang, "help.i2p_address_heading"), i2pState.Address, i18n.Translate(lang, "help.how_to_connect"), copy.i2pConnect, copy.i2pNote))
	}
	return strings.Join(sections, "")
}

func helpOverlayCards(lang string, torState tor.Snapshot, i2pState i2p.Snapshot) []pageCard {
	copy := localizedHelpFor(lang)
	label := [3]string{i18n.Translate(lang, "help.onion_address"), i18n.Translate(lang, "help.how_to_connect"), i18n.Translate(lang, "help.i2p_address_heading")}
	copyLabel := html.EscapeString(i18n.Translate(lang, "common.copy"))
	copiedLabel := html.EscapeString(i18n.Translate(lang, "common.copied"))
	cards := make([]pageCard, 0, 2)
	if torState.Enabled && torState.Running && strings.HasSuffix(torState.Hostname, ".onion") {
		address := html.EscapeString(torState.Hostname)
		content := fmt.Sprintf(`<p>%s</p><h3>%s</h3><div class="code-block"><code class="code-content onion-address">%s</code><button class="copy-btn" type="button" data-js-copy data-copy="%s" data-copied-label="%s" aria-label="%s"><span class="copy-icon" aria-hidden="true">📋</span><span class="copy-text" aria-live="polite">%s</span></button></div><h3>%s</h3>%s<p class="note">%s</p>`, html.EscapeString(copy.torBody), html.EscapeString(label[0]), address, address, copiedLabel, copyLabel, copyLabel, html.EscapeString(label[1]), helpMarkdownToHTML(copy.torConnect, ""), html.EscapeString(copy.torNote))
		cards = append(cards, pageCard{ID: "tor-access", Title: copy.torTitle, Content: template.HTML(content)})
	}
	if i2pState.Enabled && i2pState.Running && strings.HasSuffix(i2pState.Address, ".b32.i2p") {
		address := "http://" + html.EscapeString(i2pState.Address)
		content := fmt.Sprintf(`<p>%s</p><h3>%s</h3><div class="code-block"><code class="code-content i2p-address">%s</code><button class="copy-btn" type="button" data-js-copy data-copy="%s" data-copied-label="%s" aria-label="%s"><span class="copy-icon" aria-hidden="true">📋</span><span class="copy-text" aria-live="polite">%s</span></button></div><h3>%s</h3>%s<p class="note">%s</p>`, html.EscapeString(copy.i2pBody), html.EscapeString(label[2]), address, address, copiedLabel, copyLabel, copyLabel, html.EscapeString(label[1]), helpMarkdownToHTML(copy.i2pConnect, ""), html.EscapeString(copy.i2pNote))
		cards = append(cards, pageCard{ID: "i2p-access", Title: copy.i2pTitle, Content: template.HTML(content)})
	}
	return cards
}
