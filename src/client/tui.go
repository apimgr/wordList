package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	commonbanner "github.com/apimgr/wordList/src/common/banner"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/common/output"
	"github.com/apimgr/wordList/src/common/terminal"
	"github.com/apimgr/wordList/src/words"
)

type tuiModel struct {
	width           int
	height          int
	selected        int
	page            string
	activeCommand   string
	separator       string
	capitalize      bool
	passphraseWords int
	randomCount     int
	searchLimit     int
	searchMode      string
	unicodeSymbols  bool
	mouseEnabled    bool
	inputModeActive bool
	lookupMode      bool
	message         string
	statsCount      string
	serverURL       string
	bannerLines     []string
	token           string
	lang            string
	size            terminal.TerminalSize
	layout          LayoutConfig
	styles          TUIStyles
	input           textinput.Model
	viewport        viewport.Model
}

var tuiMenu = append(append([]string{}, clientCommandNames...), "quit")

// LayoutConfig controls the visible TUI chrome at each terminal size.
type LayoutConfig struct {
	ShowBorders    bool
	ShowHeader     bool
	ShowFooter     bool
	ShowSidebar    bool
	SidebarWidth   int
	MaxColumns     int
	TruncateAt     int
	UseAbbrev      bool
	VerticalScroll bool
	MultiPane      bool
	TileLayout     bool
}

// GetLayoutConfig returns the responsive layout settings for a terminal mode.
func GetLayoutConfig(mode terminal.SizeMode) LayoutConfig {
	configs := map[terminal.SizeMode]LayoutConfig{
		terminal.SizeModeMicro:     {ShowFooter: true, MaxColumns: 2, TruncateAt: 30, UseAbbrev: true, VerticalScroll: true},
		terminal.SizeModeMinimal:   {ShowHeader: true, ShowFooter: true, MaxColumns: 3, TruncateAt: 40, UseAbbrev: true, VerticalScroll: true},
		terminal.SizeModeCompact:   {ShowBorders: true, ShowHeader: true, ShowFooter: true, MaxColumns: 4, TruncateAt: 60, VerticalScroll: true},
		terminal.SizeModeStandard:  {ShowBorders: true, ShowHeader: true, ShowFooter: true, MaxColumns: 6, TruncateAt: 80, VerticalScroll: true},
		terminal.SizeModeWide:      {ShowBorders: true, ShowHeader: true, ShowFooter: true, ShowSidebar: true, SidebarWidth: 30, MaxColumns: 8, TruncateAt: 120, VerticalScroll: true},
		terminal.SizeModeUltrawide: {ShowBorders: true, ShowHeader: true, ShowFooter: true, ShowSidebar: true, SidebarWidth: 40, MaxColumns: 12, TruncateAt: 200, MultiPane: true},
		terminal.SizeModeMassive:   {ShowBorders: true, ShowHeader: true, ShowFooter: true, ShowSidebar: true, SidebarWidth: 50, MaxColumns: 20, TileLayout: true},
	}
	return configs[mode]
}

func runTUIWithSettings(serverURL, token, themeMode, language string, settings *clientConfig) error {
	if err := words.Load(); err != nil {
		return errors.New("word list unavailable")
	}
	binaryName := filepath.Base(os.Args[0])
	commonbanner.PrintClient(binaryName, Version, serverURL, clientForceColor)
	model := newTUIModel(serverURL, token, themeMode)
	for _, line := range commonbanner.ClientLines(binaryName, Version, serverURL) {
		value := line.Plain
		if output.EmojiEnabled() {
			value = line.Fancy
			if value == "" {
				value = line.Icon + " " + line.Plain
			}
		}
		model.bannerLines = append(model.bannerLines, value)
	}
	if i18n.IsSupported(language) {
		model.lang = language
	}
	defaults, err := resolveClientInteractiveDefaults(defaultsFromSettings(settings))
	if err != nil {
		return withExitCode(78, err)
	}
	model.passphraseWords, model.separator, model.capitalize = defaults.words, defaults.separator, defaults.capitalize
	model.randomCount, model.searchLimit, model.searchMode = defaults.count, defaults.limit, defaults.mode
	unicodeEnabled := settings == nil || settings.TUI.Unicode
	model.unicodeSymbols = clientUnicodeSupported(unicodeEnabled)
	model.mouseEnabled = settings == nil || settings.TUI.Mouse
	if _, err := tea.NewProgram(model).Run(); err != nil {
		return fmt.Errorf("run interactive TUI: %w", err)
	}
	return nil
}

func newTUIModel(serverURL, token, themeMode string) tuiModel {
	size := terminal.GetTerminalSize()
	styles := CurrentTUIStyles(themeMode)
	input := textinput.New()
	input.CharLimit = 80
	input.Prompt = ""
	input.SetWidth(maxInt(8, size.Cols-4))
	inputStyles := input.Styles()
	inputStyles.Focused.Text = styles.Base
	inputStyles.Focused.Placeholder = styles.Muted
	inputStyles.Focused.Prompt = styles.Title
	inputStyles.Blurred = inputStyles.Focused
	inputStyles.Cursor.Color = lipgloss.Color(styles.palette.Primary)
	input.SetStyles(inputStyles)
	viewportHeight := maxInt(1, size.Rows-7)
	contentWidth := maxInt(8, size.Cols-4)
	return tuiModel{
		page:            "menu",
		lang:            "en",
		separator:       "-",
		capitalize:      true,
		passphraseWords: 6,
		randomCount:     6,
		searchMode:      "prefix",
		unicodeSymbols:  clientUnicodeSupported(true),
		serverURL:       serverURL,
		token:           token,
		size:            size,
		width:           size.Cols,
		height:          size.Rows,
		layout:          GetLayoutConfig(size.Mode),
		styles:          styles,
		input:           input,
		viewport:        viewport.New(viewport.WithWidth(contentWidth), viewport.WithHeight(viewportHeight)),
		statsCount:      fmt.Sprintf("%d", words.Count()),
	}
}

func (model tuiModel) Init() tea.Cmd {
	return nil
}

func (model tuiModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch message := message.(type) {
	case tea.WindowSizeMsg:
		model.width, model.height = message.Width, message.Height
		model.size = terminal.GetTerminalSize()
		model.size.Cols, model.size.Rows = message.Width, message.Height
		model.layout = GetLayoutConfig(model.size.Mode)
		model.resizeComponents()
		return model, nil
	case tea.KeyPressMsg:
		return model.updateKey(message)
	default:
		var inputCommand tea.Cmd
		if model.inputModeActive || model.lookupMode {
			model.input, inputCommand = model.input.Update(message)
		}
		var viewportCommand tea.Cmd
		model.viewport, viewportCommand = model.viewport.Update(message)
		return model, tea.Batch(inputCommand, viewportCommand)
	}
}

func (model *tuiModel) resizeComponents() {
	chromeRows := 3
	if model.layout.ShowHeader {
		chromeRows++
	}
	if model.layout.ShowFooter {
		chromeRows++
	}
	if model.layout.ShowBorders && !model.layout.TileLayout && !model.layout.MultiPane {
		chromeRows += 2
	}
	contentWidth := model.width - 4
	if model.layout.ShowSidebar {
		contentWidth -= model.layout.SidebarWidth
	}
	if model.layout.MultiPane {
		contentWidth = model.width/3 - 2
	}
	if model.layout.TileLayout {
		contentWidth = model.width/2 - 2
	}
	model.viewport.SetWidth(maxInt(8, contentWidth))
	model.viewport.SetHeight(maxInt(1, model.height-chromeRows))
	model.input.SetWidth(maxInt(8, contentWidth))
}

func (model tuiModel) updateKey(key tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	keyName := key.String()
	if model.inputModeActive || model.lookupMode {
		switch keyName {
		case "ctrl+c":
			return model, tea.Quit
		case "esc":
			model.inputModeActive, model.lookupMode = false, false
			model.page = "menu"
			model.input.Reset()
			model.input.Blur()
			model.message = ""
			return model, nil
		case "enter":
			model.submitInput()
			return model, nil
		case "ctrl+s":
			if model.activeCommand == "passphrase" {
				model.separator = cycleSeparator(model.separator)
				return model, nil
			}
		case "ctrl+shift+c":
			if model.activeCommand == "passphrase" {
				model.capitalize = !model.capitalize
				return model, nil
			}
		default:
			var command tea.Cmd
			model.input, command = model.input.Update(key)
			return model, command
		}
	}
	switch keyName {
	case "ctrl+c", "q":
		return model, tea.Quit
	case "?":
		if model.page == "help" {
			model.page = "menu"
		} else {
			model.page = "help"
			model.setViewportContent([]string{model.translate("help_navigation"), model.translate("help_select"), model.translate("help_search"), model.translate("help_lookup"), model.translate("help_top_bottom"), model.translate("help_help"), model.translate("help_quit")})
		}
		return model, nil
	case "up", "k":
		if model.page == "menu" {
			model.selected = clampInt(model.selected-1, 0, len(tuiMenu)-1)
			return model, nil
		}
		model.viewport, _ = model.viewport.Update(key)
		return model, nil
	case "down", "j":
		if model.page == "menu" {
			model.selected = clampInt(model.selected+1, 0, len(tuiMenu)-1)
			return model, nil
		}
		model.viewport, _ = model.viewport.Update(key)
		return model, nil
	case "g":
		if model.page == "menu" {
			model.selected = 0
		} else {
			model.viewport.GotoTop()
		}
		return model, nil
	case "G":
		if model.page == "menu" {
			model.selected = len(tuiMenu) - 1
		} else {
			model.viewport.GotoBottom()
		}
		return model, nil
	case "/":
		model.activeCommand = "search"
		return model.beginInput(false)
	case "l":
		model.activeCommand = "dice"
		return model.beginInput(true)
	case "enter":
		return model.activate()
	case "esc":
		model.page = "menu"
		model.message = ""
		return model, nil
	default:
		if len(key.Text) == 1 && key.Text[0] >= '1' && key.Text[0] <= '9' {
			model.selected = int(key.Text[0] - '1')
			return model.activate()
		}
	}
	return model, nil
}

func (model tuiModel) beginInput(lookup bool) (tea.Model, tea.Cmd) {
	model.lookupMode, model.inputModeActive = lookup, !lookup
	model.page = "input"
	model.message = ""
	model.input.Reset()
	model.input.Placeholder = tuiInputPlaceholder(model.activeCommand, model.lang)
	return model, model.input.Focus()
}

func (model *tuiModel) submitInput() {
	query := strings.TrimSpace(model.input.Value())
	items, err := model.executeCommand(model.activeCommand, query)
	if err != nil {
		model.message = localizeClientError(model.lang, err)
		return
	}
	model.inputModeActive, model.lookupMode = false, false
	model.input.Blur()
	model.page = "results"
	model.message = ""
	if len(items) == 0 {
		items = []string{model.translate("no_match")}
	}
	model.setViewportContent(items)
}

func (model tuiModel) activate() (tea.Model, tea.Cmd) {
	model.message = ""
	if model.selected < 0 || model.selected >= len(tuiMenu) {
		return model, nil
	}
	model.activeCommand = tuiMenu[model.selected]
	switch model.activeCommand {
	case "quit":
		return model, tea.Quit
	case "words", "list", "count", "stats":
		model.runSelectedCommand("")
	case "passphrase", "random", "letter", "length", "search", "dice":
		model.lookupMode = model.activeCommand == "dice"
		model.inputModeActive = true
		model.page = "input"
		model.input.Reset()
		model.input.Placeholder = tuiInputPlaceholder(model.activeCommand, model.lang)
		return model, model.input.Focus()
	}
	return model, nil
}

func (model *tuiModel) runSelectedCommand(value string) {
	items, err := model.executeCommand(model.activeCommand, value)
	if err != nil {
		model.message = localizeClientError(model.lang, err)
		return
	}
	model.page = "results"
	model.message = ""
	if len(items) == 0 {
		items = []string{model.translate("no_match")}
	}
	model.setViewportContent(items)
}

func tuiInputPlaceholder(command, language string) string {
	switch command {
	case "dice":
		return i18n.Translate(language, "cli.lookup_placeholder")
	case "search", "letter":
		return i18n.Translate(language, "cli.search_placeholder")
	case "length":
		return i18n.Translate(language, "cli.length_placeholder")
	default:
		return i18n.Translate(language, "cli.count_placeholder")
	}
}

func (model tuiModel) executeCommand(command, value string) ([]string, error) {
	var output bytes.Buffer
	switch command {
	case "passphrase":
		passphraseArgs := strings.Fields(strings.TrimSpace(value))
		if len(passphraseArgs) == 0 {
			passphraseArgs = []string{"--words", strconv.Itoa(model.passphraseWords)}
		} else if !strings.HasPrefix(passphraseArgs[0], "-") {
			if _, err := strconv.Atoi(passphraseArgs[0]); err != nil {
				return nil, errors.New("passphrase length must be a number from 1 to 20")
			}
			passphraseArgs = append([]string{"--words", passphraseArgs[0]}, passphraseArgs[1:]...)
		}
		if !containsFlag(passphraseArgs, "--separator") {
			passphraseArgs = append(passphraseArgs, "--separator", model.separator)
		}
		if !containsFlag(passphraseArgs, "--capitalize") {
			passphraseArgs = append(passphraseArgs, "--capitalize="+strconv.FormatBool(model.capitalize))
		}
		if err := runPassphrase(passphraseArgs, &output, model.serverURL, model.token); err != nil {
			return nil, err
		}
	case "random":
		count := strings.TrimSpace(value)
		if count == "" {
			count = strconv.Itoa(model.randomCount)
		}
		parsedCount, parseErr := strconv.Atoi(count)
		if parseErr != nil || parsedCount < 1 || parsedCount > 100 {
			return nil, errors.New("count must be between 1 and 100")
		}
		if model.serverURL == "" {
			return nil, errors.New("random requires a configured server")
		}
		if err := requestText(&output, model.serverURL, model.token, "/api/v1/random/"+url.PathEscape(count)+".txt"); err != nil {
			return nil, err
		}
	case "words", "list":
		if model.serverURL == "" {
			return nil, errors.New(command + " requires a configured server")
		}
		if err := requestText(&output, model.serverURL, model.token, "/api/v1/words.txt"); err != nil {
			return nil, err
		}
	case "count":
		if model.serverURL == "" {
			return nil, errors.New("count requires a configured server")
		}
		if err := requestText(&output, model.serverURL, model.token, "/api/v1/count.txt"); err != nil {
			return nil, err
		}
	case "stats":
		if model.serverURL == "" {
			return nil, errors.New("stats requires a configured server")
		}
		if err := requestText(&output, model.serverURL, model.token, "/api/v1/stats"); err != nil {
			return nil, err
		}
	case "letter":
		if model.serverURL == "" {
			return nil, errors.New("letter requires a configured server")
		}
		if err := requestText(&output, model.serverURL, model.token, "/api/v1/letters/"+url.PathEscape(value)+".txt"); err != nil {
			return nil, err
		}
	case "length":
		if model.serverURL == "" {
			return nil, errors.New("length requires a configured server")
		}
		if err := requestText(&output, model.serverURL, model.token, "/api/v1/lengths/"+url.PathEscape(value)+".txt"); err != nil {
			return nil, err
		}
	case "search":
		if value == "" {
			return nil, errors.New("search query is required")
		}
		return model.search(value)
	case "dice":
		return model.lookup(value)
	default:
		return nil, errors.New("unsupported CLI command")
	}
	lines := strings.Split(strings.TrimRight(output.String(), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil, nil
	}
	return lines, nil
}

func (model tuiModel) lookup(code string) ([]string, error) {
	if model.serverURL == "" {
		word, found := words.ByDiceCode(code)
		if !found {
			return nil, errors.New(model.translate("no_dice_match"))
		}
		return []string{code + "  " + word}, nil
	}
	var result bytes.Buffer
	if err := requestText(&result, model.serverURL, model.token, "/api/v1/dice/"+url.PathEscape(code)+".txt"); err != nil {
		return nil, err
	}
	return []string{code + "  " + strings.TrimSpace(result.String())}, nil
}

func (model tuiModel) search(query string) ([]string, error) {
	term, options := parseTUISearchInput(query)
	if term == "" {
		return nil, errors.New("search query is required")
	}
	if model.serverURL == "" {
		var matches []string
		mode, limit := model.searchMode, model.searchLimit
		for index := 0; index < len(options); index++ {
			if index+1 >= len(options) {
				return nil, errors.New("search option requires a value")
			}
			switch options[index] {
			case "--mode":
				mode = options[index+1]
			case "--limit":
				parsed, err := strconv.Atoi(options[index+1])
				if err != nil || parsed < 1 || parsed > 1000 {
					return nil, errors.New("limit must be between 1 and 1000")
				}
				limit = parsed
			default:
				return nil, fmt.Errorf("unknown search option %q", options[index])
			}
			index++
		}
		switch mode {
		case "prefix":
			matches = words.Search(term)
		case "contains":
			matches = words.SearchContains(term)
		default:
			return nil, errors.New("mode must be prefix or contains")
		}
		if limit > 0 && len(matches) > limit {
			matches = matches[:limit]
		}
		return matches, nil
	}
	var result bytes.Buffer
	if !containsFlag(options, "--mode") && model.searchMode != "prefix" {
		options = append(options, "--mode", model.searchMode)
	}
	if !containsFlag(options, "--limit") && model.searchLimit > 0 {
		options = append(options, "--limit", strconv.Itoa(model.searchLimit))
	}
	args := append([]string{term}, options...)
	if err := runSearch(args, &result, model.serverURL, model.token); err != nil {
		return nil, err
	}
	items := strings.Split(strings.TrimSpace(result.String()), "\n")
	if len(items) == 1 && items[0] == "" {
		return nil, nil
	}
	return items, nil
}

func (model *tuiModel) setViewportContent(items []string) {
	model.viewport.SetContent(strings.Join(items, "\n"))
	model.viewport.GotoTop()
}

func (model tuiModel) View() tea.View {
	view := tea.NewView(model.render())
	view.AltScreen = true
	if model.mouseEnabled {
		view.MouseMode = tea.MouseModeCellMotion
	}
	return view
}

func (model tuiModel) render() string {
	lines := make([]string, 0, model.height)
	for _, line := range model.bannerLines {
		for _, wrapped := range commonbanner.WrapLine(line, model.width) {
			lines = append(lines, model.styles.Title.Render(wrapped))
		}
	}
	content := ""
	switch model.page {
	case "menu":
		menu := make([]string, 0, len(tuiMenu))
		items := localizedTUIMenu(model.lang)
		for index, item := range items {
			if model.size.Mode == terminal.SizeModeMicro && index != model.selected && index != len(items)-1 {
				continue
			}
			line := "  " + item
			if index == model.selected {
				line = model.styles.Selected.Render("> " + item)
			}
			menu = append(menu, truncateTUI(line, model.width-4))
		}
		content = strings.Join(menu, "\n")
	case "input":
		label := model.translate("search_label")
		if model.lookupMode {
			label = model.translate("lookup_label")
		}
		content = label + "\n" + model.input.View()
		if model.activeCommand == "passphrase" {
			capitalize := model.translate("scheduler_no")
			if model.capitalize {
				capitalize = model.translate("scheduler_yes")
			}
			content += "\n" + model.translate("tui_passphrase_controls", "separator", model.separator, "capitalize", capitalize)
		}
		if model.activeCommand == "search" {
			content += "\n" + model.translate("tui_search_options")
		}
	case "results", "result":
		content = model.viewport.View()
	case "stats":
		content = model.translate("dictionary_count", "count", model.statsCount) + "\n" + model.translate("entropy", "bits", fmt.Sprintf("%.1f", words.EntropyBits(6)))
	case "help":
		content = model.viewport.View()
	default:
		content = "WordList"
	}
	lines = append(lines, content)
	if model.message != "" {
		lines = append(lines, model.styles.Error.Render(model.message))
	}
	if model.layout.ShowFooter {
		footer := model.translate("footer_full")
		if model.size.Mode <= terminal.SizeModeMinimal {
			footer = model.translate("footer_small")
		}
		lines = append(lines, model.styles.Muted.Render(truncateTUI(footer, model.width)))
	}
	body := strings.Join(lines, "\n")
	if model.layout.TileLayout {
		width := maxInt(20, model.width/2-2)
		height := maxInt(8, model.height/2-2)
		border := clientTUIBorder(model.unicodeSymbols)
		mainTile := lipgloss.NewStyle().Width(width).Height(height).Border(border).BorderForeground(lipgloss.Color(model.styles.palette.Border)).Render(body)
		statsTile := lipgloss.NewStyle().Width(width).Height(height).Border(border).BorderForeground(lipgloss.Color(model.styles.palette.Border)).Render(model.translate("tui_dictionary_title") + "\n" + model.translate("dictionary_count", "count", fmt.Sprintf("%d", words.Count())) + "\n\n" + model.translate("entropy", "bits", fmt.Sprintf("%.1f", words.EntropyBits(6))))
		helpTile := lipgloss.NewStyle().Width(width).Height(height).Border(border).BorderForeground(lipgloss.Color(model.styles.palette.Border)).Render(model.translate("tui_navigation_title") + "\n" + model.translate("help_navigation") + "\n" + model.translate("help_select") + "\n" + model.translate("help_search") + "\n" + model.translate("help_lookup"))
		infoTile := lipgloss.NewStyle().Width(width).Height(height).Border(border).BorderForeground(lipgloss.Color(model.styles.palette.Border)).Render(model.translate("tui_security_copy"))
		body = lipgloss.JoinVertical(lipgloss.Left, lipgloss.JoinHorizontal(lipgloss.Top, mainTile, statsTile), lipgloss.JoinHorizontal(lipgloss.Top, helpTile, infoTile))
	} else if model.layout.MultiPane {
		width := maxInt(24, model.width/3-2)
		border := clientTUIBorder(model.unicodeSymbols)
		left := lipgloss.NewStyle().Width(width).Height(maxInt(1, model.height-4)).Border(border).BorderForeground(lipgloss.Color(model.styles.palette.Border)).Render(body)
		center := lipgloss.NewStyle().Width(width).Height(maxInt(1, model.height-4)).Border(border).BorderForeground(lipgloss.Color(model.styles.palette.Border)).Render(model.translate("tui_dictionary_title") + "\n" + model.translate("dictionary_count", "count", fmt.Sprintf("%d", words.Count())) + "\n\n" + model.translate("entropy", "bits", fmt.Sprintf("%.1f", words.EntropyBits(6))))
		right := lipgloss.NewStyle().Width(width).Height(maxInt(1, model.height-4)).Border(border).BorderForeground(lipgloss.Color(model.styles.palette.Border)).Render(model.translate("tui_navigation_title") + "\n" + model.translate("help_navigation") + "\n" + model.translate("help_select") + "\n" + model.translate("help_search") + "\n" + model.translate("help_lookup") + "\n" + model.translate("help_quit"))
		body = lipgloss.JoinHorizontal(lipgloss.Top, left, center, right)
	} else if model.layout.ShowSidebar {
		sidebar := model.styles.Muted.Render(model.translate("tui_sidebar_copy"))
		body = lipgloss.JoinHorizontal(lipgloss.Top, lipgloss.NewStyle().Width(maxInt(20, model.width-model.layout.SidebarWidth-2)).Render(body), lipgloss.NewStyle().Width(model.layout.SidebarWidth).Render(sidebar))
	}
	if model.layout.ShowBorders {
		body = lipgloss.NewStyle().Border(clientTUIBorder(model.unicodeSymbols)).BorderForeground(lipgloss.Color(model.styles.palette.Border)).Width(maxInt(1, model.width-2)).Height(maxInt(1, model.height-2)).Render(body)
	}
	return model.styles.Base.Render(body)
}

func containsFlag(args []string, flagName string) bool {
	for _, arg := range args {
		if arg == flagName || strings.HasPrefix(arg, flagName+"=") {
			return true
		}
	}
	return false
}

func cycleSeparator(current string) string {
	switch current {
	case "-":
		return "_"
	case "_":
		return "."
	case ".":
		return " "
	default:
		return "-"
	}
}

func parseTUISearchInput(value string) (string, []string) {
	start := len(value)
	for _, option := range []string{"--limit", "--mode"} {
		if index := strings.Index(value, " "+option); index >= 0 && index < start {
			start = index
		}
	}
	query := strings.TrimSpace(value[:start])
	if start == len(value) {
		return query, nil
	}
	return query, strings.Fields(strings.TrimSpace(value[start:]))
}

func (model tuiModel) translate(key string, values ...string) string {
	arguments := make(map[string]string, len(values)/2)
	for index := 0; index+1 < len(values); index += 2 {
		arguments[values[index]] = values[index+1]
	}
	return i18n.TranslateFormat(model.lang, "cli."+key, arguments)
}

func localizedTUIMenu(lang string) []string {
	return []string{
		i18n.Translate(lang, "cli.menu_generate"),
		i18n.Translate(lang, "cli.menu_random"),
		i18n.Translate(lang, "cli.menu_words"),
		i18n.Translate(lang, "cli.menu_list"),
		i18n.Translate(lang, "cli.menu_count"),
		i18n.Translate(lang, "cli.menu_statistics"),
		i18n.Translate(lang, "cli.menu_letter"),
		i18n.Translate(lang, "cli.menu_length"),
		i18n.Translate(lang, "cli.menu_search"),
		i18n.Translate(lang, "cli.menu_lookup"),
		i18n.Translate(lang, "cli.menu_quit"),
	}
}

func truncateTUI(value string, width int) string {
	if width < 1 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= width {
		return value
	}
	if width <= 3 {
		return string(runes[:width])
	}
	return string(runes[:width-3]) + "..."
}

func clientTUIBorder(unicodeEnabled bool) lipgloss.Border {
	if unicodeEnabled {
		return lipgloss.NormalBorder()
	}
	return lipgloss.ASCIIBorder()
}

func clampInt(value, minimum, maximum int) int {
	return minInt(maximum, maxInt(minimum, value))
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func maxInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}
