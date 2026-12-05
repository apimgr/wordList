package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/common/terminal"
	"github.com/apimgr/wordList/src/words"
)

func TestTUICompactLayoutAndNavigation(t *testing.T) {
	model := newTUIModel("", "", "dark")
	model.width, model.height = 40, 8
	model.size = terminal.TerminalSize{Cols: 40, Rows: 8, Mode: terminal.SizeModeMicro}
	model.layout = GetLayoutConfig(model.size.Mode)
	updated, _ := model.Update(tuiKey('j'))
	model = updated.(tuiModel)
	if model.selected != 1 {
		t.Fatalf("selected menu item = %d, want 1", model.selected)
	}
	view := model.render()
	for _, want := range []string{"> Random words", "Quit", "q quit"} {
		if !strings.Contains(view, want) {
			t.Errorf("compact TUI output lacks %q: %q", want, view)
		}
	}
	if model.layout.ShowBorders {
		t.Fatal("micro layout unexpectedly enables borders")
	}
}

func TestTUICommandScreensMatchCLIInventoryAndServerStats(t *testing.T) {
	wantCommands := []string{"passphrase", "random", "words", "list", "count", "stats", "letter", "length", "search", "dice"}
	if !reflect.DeepEqual(clientCommandNames, wantCommands) {
		t.Fatalf("CLI command inventory = %v, want %v", clientCommandNames, wantCommands)
	}
	if !reflect.DeepEqual(tuiMenu, append(append([]string{}, wantCommands...), "quit")) {
		t.Fatalf("TUI menu = %v, want CLI command order plus quit", tuiMenu)
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v1/stats" {
			t.Errorf("stats request path = %q", request.URL.Path)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"ok":true,"data":{"count":7776}}`)
	}))
	defer server.Close()
	model := newTUIModel(server.URL, "", "dark")
	output, err := model.executeCommand("stats", "")
	if err != nil {
		t.Fatalf("execute stats screen: %v", err)
	}
	joined := strings.Join(strings.Fields(strings.Join(output, " ")), " ")
	if !strings.Contains(joined, "count 7776") {
		t.Fatalf("stats screen output = %q", output)
	}
}

func TestTUIHelpAndSearchFlow(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	model := newTUIModel("", "", "dark")
	updated, _ := model.Update(tuiKey('?'))
	model = updated.(tuiModel)
	if model.page != "help" {
		t.Fatalf("help key page = %q, want help", model.page)
	}
	updated, command := model.Update(tuiKey('/'))
	model = updated.(tuiModel)
	if command == nil || !model.inputModeActive {
		t.Fatal("search key did not focus the Bubbles text input")
	}
	model.input.SetValue("entail")
	updated, _ = model.Update(tuiKeyNamed("enter"))
	model = updated.(tuiModel)
	if model.page != "results" || !strings.Contains(model.render(), "entail") {
		t.Fatalf("search result page=%q output=%q", model.page, model.render())
	}
}

func TestTUIMouseSettingControlsViewMouseMode(t *testing.T) {
	model := newTUIModel("", "", "dark")
	if model.View().MouseMode != tea.MouseModeNone {
		t.Fatal("TUI enabled mouse input when it was not requested")
	}
	model.mouseEnabled = true
	if model.View().MouseMode != tea.MouseModeCellMotion {
		t.Fatal("TUI did not enable cell-motion mouse input when requested")
	}
}

func TestTUIResponsiveLayoutsCoverAllSizeModes(t *testing.T) {
	for mode := terminal.SizeModeMicro; mode <= terminal.SizeModeMassive; mode++ {
		layout := GetLayoutConfig(mode)
		if layout.MaxColumns == 0 {
			t.Errorf("layout for size mode %d has no table columns", mode)
		}
	}
	if layout := GetLayoutConfig(terminal.SizeModeWide); !layout.ShowSidebar || layout.SidebarWidth == 0 {
		t.Fatal("wide layout does not configure its sidebar")
	}
	if layout := GetLayoutConfig(terminal.SizeModeMassive); !layout.TileLayout {
		t.Fatal("massive layout does not enable tile layout")
	}
}

func TestTUITruncateTextByRuneWidth(t *testing.T) {
	if got := truncateTUI("passphrase 🔐", 10); got != "passphr..." {
		t.Fatalf("truncateTUI() = %q", got)
	}
	if got := truncateTUI("short", 8); got != "short" {
		t.Fatalf("truncateTUI() short = %q", got)
	}
}

func TestTUIStringsUseConfiguredLanguage(t *testing.T) {
	model := newTUIModel("", "", "dark")
	model.lang = "fr"
	if got := localizedTUIMenu(model.lang); got[0] == "Generate passphrase" || strings.Contains(got[0], "cli.menu_generate") {
		t.Fatalf("French TUI menu was not translated: %q", got[0])
	}
	if got := model.translate("menu_search"); got == "cli.menu_search" || got == "Search words" {
		t.Fatalf("French TUI search label was not translated: %q", got)
	}
}

func TestTUIResponsiveCopyUsesConfiguredLanguage(t *testing.T) {
	model := newTUIModel("", "", "dark")
	model.lang = "es"
	model.width, model.height = 120, 30
	model.size = terminal.TerminalSize{Cols: 120, Rows: 30, Mode: terminal.SizeModeStandard}
	model.layout = GetLayoutConfig(model.size.Mode)
	model.page = "input"
	model.activeCommand = "passphrase"
	passphraseView := model.render()
	if !strings.Contains(passphraseView, "Separador:") || strings.Contains(passphraseView, "Capitalize:") {
		t.Fatalf("passphrase controls were not localized: %q", passphraseView)
	}
	model.activeCommand = "search"
	searchView := model.render()
	if !strings.Contains(searchView, "Opciones de búsqueda:") || strings.Contains(searchView, "Search options:") {
		t.Fatalf("search options were not localized: %q", searchView)
	}
	model.size.Mode = terminal.SizeModeMassive
	model.layout = GetLayoutConfig(model.size.Mode)
	model.page = "menu"
	model.activeCommand = ""
	model.capitalize = true
	modelView := model.render()
	for _, want := range []string{"Diccionario", "Navegación", "Seguridad"} {
		if !strings.Contains(modelView, want) {
			t.Errorf("Spanish responsive TUI copy lacks %q: %q", want, modelView)
		}
	}
	for _, forbidden := range []string{"Dictionary", "Navigation", "Security", "Passphrases use"} {
		if strings.Contains(modelView, forbidden) {
			t.Errorf("Spanish responsive TUI contains untranslated %q", forbidden)
		}
	}
	model.size.Mode = terminal.SizeModeWide
	model.layout = GetLayoutConfig(model.size.Mode)
	modelView = model.render()
	for _, want := range []string{"7.776", "crypto/rand"} {
		if !strings.Contains(modelView, want) {
			t.Errorf("Spanish wide TUI sidebar lacks %q: %q", want, modelView)
		}
	}
}

func TestTUISearchOptionsAndSeparatorControls(t *testing.T) {
	query, options := parseTUISearchInput("green tea --limit 12 --mode contains")
	if query != "green tea" || strings.Join(options, " ") != "--limit 12 --mode contains" {
		t.Fatalf("parseTUISearchInput() = (%q, %v)", query, options)
	}
	if query, options = parseTUISearchInput("green tea"); query != "green tea" || len(options) != 0 {
		t.Fatalf("parseTUISearchInput() without options = (%q, %v)", query, options)
	}
	for current, want := range map[string]string{"-": "_", "_": ".", ".": " ", " ": "-"} {
		if got := cycleSeparator(current); got != want {
			t.Errorf("cycleSeparator(%q) = %q, want %q", current, got, want)
		}
	}
	if !containsFlag([]string{"--mode=contains"}, "--mode") || containsFlag([]string{"--model"}, "--mode") {
		t.Fatal("containsFlag did not distinguish an exact flag from a longer flag")
	}
}

func TestTUILocalSearchOptions(t *testing.T) {
	if err := words.Load(); err != nil {
		t.Fatal(err)
	}
	model := newTUIModel("", "", "dark")
	got, err := model.search("entail --mode contains --limit 1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.Contains(got[0], "entail") {
		t.Fatalf("contains search result = %v, want one result containing entail", got)
	}
	if _, err := model.search("entail --mode unknown"); err == nil {
		t.Fatal("search accepted an unknown mode")
	}
	if _, err := model.search("entail --limit 0"); err == nil {
		t.Fatal("search accepted a zero limit")
	}
}

func TestSetupTUIProfileControlsAndResponsiveInputs(t *testing.T) {
	model := setupTUIModel{configPath: configPathDefault(), width: 80, height: 24, lang: "en"}
	model.server = textinput.New()
	model.token = textinput.New()
	if got := model.focusCount(); got != 4 {
		t.Fatalf("default setup focus count = %d, want 4", got)
	}
	model.configPath = "/tmp/wordlist-profile.yml"
	if got := model.focusCount(); got != 5 {
		t.Fatalf("profile setup focus count = %d, want 5", got)
	}
	model.resizeInputs()
	if model.server.Width() != 68 || model.token.Width() != 68 {
		t.Fatalf("setup input widths = (%d, %d), want (68, 68)", model.server.Width(), model.token.Width())
	}
	model.focus = 3
	view := model.View()
	if !view.AltScreen {
		t.Fatal("setup wizard did not request the alternate screen")
	}
	if !strings.Contains(view.Content, "Set as default") {
		t.Fatalf("profile setup screen lacks its default-server option: %q", view.Content)
	}
	model.lang = "es"
	if view := model.View(); !strings.Contains(view.Content, i18n.Translate("es", "cli.setup_keyboard_help")) {
		t.Fatalf("setup keyboard help was not localized: %q", view.Content)
	}
}

func tuiKey(value rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: value, Text: string(value)}
}

func tuiKeyNamed(name string) tea.KeyPressMsg {
	if name == "enter" {
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	}
	return tuiKey([]rune(name)[0])
}
