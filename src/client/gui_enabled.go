//go:build gui && (linux || darwin || windows)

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

	commonbanner "github.com/apimgr/wordList/src/common/banner"
	"github.com/apimgr/wordList/src/common/display"
	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/common/theme"
	"github.com/apimgr/wordList/src/words"
	_ "github.com/gogpu/gg/gpu"
	"github.com/gogpu/gogpu"
	"github.com/gogpu/ui/app"
	"github.com/gogpu/ui/core/button"
	"github.com/gogpu/ui/core/checkbox"
	"github.com/gogpu/ui/core/dialog"
	"github.com/gogpu/ui/core/gridview"
	"github.com/gogpu/ui/core/scrollview"
	"github.com/gogpu/ui/core/textfield"
	"github.com/gogpu/ui/desktop"
	"github.com/gogpu/ui/primitives"
	"github.com/gogpu/ui/state"
	"github.com/gogpu/ui/theme/material3"
	"github.com/gogpu/ui/widget"
)

const clientGUISupported = true

var guiCommands = []struct {
	name     string
	labelKey string
}{
	{name: "passphrase", labelKey: "menu_generate"},
	{name: "random", labelKey: "menu_random"},
	{name: "words", labelKey: "menu_words"},
	{name: "list", labelKey: "menu_list"},
	{name: "count", labelKey: "menu_count"},
	{name: "stats", labelKey: "menu_statistics"},
	{name: "letter", labelKey: "menu_letter"},
	{name: "length", labelKey: "menu_length"},
	{name: "search", labelKey: "menu_search"},
	{name: "dice", labelKey: "menu_lookup"},
}

func localDisplayAvailable() bool {
	return display.DetectDisplayEnv().HasDisplay
}

func launchClientGUI(serverURL, token, themeMode, language string, setup ...any) error {
	if remoteClientSession() {
		return errors.New("gui_unavailable: remote sessions must use the TUI")
	}
	if err := words.Load(); err != nil {
		return errors.New("word list unavailable")
	}
	commonbanner.PrintClient(filepath.Base(os.Args[0]), Version, serverURL, clientForceColor)
	window := gogpu.NewApp(clientGUIWindowConfig())
	responsive := &clientGUIResponsiveLayout{
		columns:   state.NewSignal(guiLayoutForWidth(1024 * window.ScaleFactor()).columns),
		fontScale: window.FontScale(),
	}
	window.EventSource().OnResize(func(width, _ int) {
		responsive.columns.Set(guiLayoutForWidth(float64(width) * window.ScaleFactor()).columns)
	})
	paletteMode := themeMode
	if paletteMode == "auto" || paletteMode == "system" {
		if window.DarkMode() {
			paletteMode = "dark"
		} else {
			paletteMode = "light"
		}
	}
	palette := theme.GetThemePalette(paletteMode)
	primary, _ := strconv.ParseUint(strings.TrimPrefix(palette.Primary, "#"), 16, 32)
	m3 := clientGUITheme(themeMode, window.DarkMode(), uint32(primary))
	application := app.New(app.WithWindowProvider(window), app.WithPlatformProvider(window), app.WithEventSource(window.EventSource()), app.WithTheme(m3.AsTheme()))
	window.OnDraw(func(_ *gogpu.Context) {
		if themeMode != "auto" && themeMode != "system" {
			return
		}
		if m3.IsDark() != window.DarkMode() {
			updated := clientGUITheme(themeMode, window.DarkMode(), uint32(primary))
			*m3 = *updated
			application.SetTheme(m3.AsTheme())
		}
	})
	if serverURL == "" && len(setup) == 2 {
		configPath, _ := setup[0].(string)
		settings, _ := setup[1].(*clientConfig)
		application.SetRoot(buildGUISetup(application, m3, configPath, settings, language, responsive))
	} else {
		var settings *clientConfig
		if len(setup) > 0 {
			settings, _ = setup[len(setup)-1].(*clientConfig)
		}
		application.SetRoot(buildClientGUI(application, m3, serverURL, token, language, "", settings, responsive))
	}
	return desktop.Run(window, application)
}

type clientGUIResponsiveLayout struct {
	columns   state.Signal[int]
	fontScale float32
}

type clientGUILayout struct {
	mode    string
	columns int
}

func guiLayoutForWidth(physicalWidth float64) clientGUILayout {
	switch {
	case physicalWidth >= 3840:
		return clientGUILayout{mode: "dashboard", columns: 4}
	case physicalWidth >= 2560:
		return clientGUILayout{mode: "wide", columns: 3}
	case physicalWidth >= 1920:
		return clientGUILayout{mode: "standard", columns: 2}
	case physicalWidth >= 1280:
		return clientGUILayout{mode: "compact", columns: 1}
	default:
		return clientGUILayout{mode: "mobile", columns: 1}
	}
}

func clientGUIWindowConfig() gogpu.Config {
	// gogpu sizes windows in logical DIP and applies native monitor scaling.
	return gogpu.DefaultConfig().WithTitle("WordList CLI").WithSize(1024, 720).WithMinSize(800, 600).WithResizable(true)
}

func clientGUIFontSize(size, scale float32) float32 {
	if scale <= 0 {
		scale = 1
	}
	return size * scale
}

func clientGUITheme(mode string, systemDark bool, seed uint32) *material3.Theme {
	dark := systemDark
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "dark":
		dark = true
	case "light":
		dark = false
	}
	if dark {
		return material3.NewDark(widget.Hex(seed))
	}
	return material3.New(widget.Hex(seed))
}

func buildGUISetup(application *app.App, m3 *material3.Theme, configPath string, settings *clientConfig, language string, responsive *clientGUIResponsiveLayout) widget.Widget {
	serverValue, tokenValue := settings.Server.Primary, settings.Auth.Token
	if !validClientToken(tokenValue) {
		tokenValue = ""
	}
	status := state.NewSignal("")
	saveConfig, setDefault, startOnLogin := true, false, autoStartEnabled()
	serverInput := textfield.New(textfield.InitialValue(serverValue), textfield.Placeholder(i18n.Translate(language, "cli.setup_server_url")), textfield.A11yLabel(i18n.Translate(language, "cli.setup_server_url")), textfield.OnChange(func(value string) { serverValue = value }))
	tokenInput := textfield.New(textfield.InitialValue(tokenValue), textfield.Placeholder(i18n.Translate(language, "cli.setup_token")), textfield.A11yLabel(i18n.Translate(language, "cli.setup_token")), textfield.InputTypeOpt(textfield.TypePassword), textfield.OnChange(func(value string) { tokenValue = value }))
	saveOption := checkbox.New(checkbox.LabelOpt(i18n.Translate(language, "cli.setup_save")), checkbox.Checked(true), checkbox.OnToggle(func(value bool) { saveConfig = value }))
	defaultOption := checkbox.New(checkbox.LabelOpt(i18n.Translate(language, "cli.setup_default")), checkbox.OnToggle(func(value bool) { setDefault = value }))
	startOption := checkbox.New(checkbox.LabelOpt(i18n.Translate(language, "cli.setup_autostart")), checkbox.Checked(startOnLogin), checkbox.OnToggle(func(value bool) {
		if err := setAutoStart(value); err != nil {
			showGUIError(application, language, i18n.Translate(language, "cli.setup_autostart_failed"))
			return
		}
		startOnLogin = value
	}))
	connect := button.New(button.TextOpt(i18n.Translate(language, "cli.setup_connect")), button.PainterOpt(material3.ButtonPainter{Theme: m3}), button.OnClick(func() {
		if err := validateServerURL(serverValue); err != nil {
			showGUIError(application, language, i18n.Translate(language, "cli.setup_invalid_url"))
			return
		}
		if tokenValue != "" && !validClientToken(tokenValue) {
			showGUIError(application, language, i18n.Translate(language, "cli.setup_invalid_token"))
			return
		}
		connection, err := testClientConnection(serverValue, tokenValue)
		if err != nil {
			showGUIError(application, language, i18n.Translate(language, "cli.setup_connection_failed"))
			return
		}
		if err := persistSetup(configPath, settings, serverValue, tokenValue, saveConfig, setDefault); err != nil {
			showGUIError(application, language, i18n.Translate(language, "cli.setup_save_failed"))
			return
		}
		notice := i18n.Translate(language, "cli.setup_connection_verified")
		notice += " " + i18n.TranslateFormat(language, "cli.setup_server_info", map[string]string{"name": connection.Name, "version": connection.Version})
		if connection.TokenKind != "" {
			notice += " " + i18n.TranslateFormat(language, "cli.setup_token_kind", map[string]string{"kind": connection.TokenKind})
		}
		application.SetRoot(buildClientGUI(application, m3, serverValue, tokenValue, language, notice, settings, responsive))
	}))
	items := []widget.Widget{primitives.Text(i18n.Translate(language, "cli.setup_title")).FontSize(clientGUIFontSize(26, responsive.fontScale)).Bold(), primitives.Text(i18n.Translate(language, "cli.setup_description")).FontSize(clientGUIFontSize(14, responsive.fontScale)), serverInput, tokenInput, saveOption}
	if configPath != configPathDefault() {
		items = append(items, defaultOption)
	}
	items = append(items, startOption, connect, primitives.Text("").ContentSignal(status))
	return guiScrollablePage(m3, items...)
}

func buildClientGUI(application *app.App, m3 *material3.Theme, serverURL, token, language, connectionNotice string, settings *clientConfig, responsive *clientGUIResponsiveLayout) widget.Widget {
	items := make([]widget.Widget, 0, len(guiCommands)+3)
	items = append(items, primitives.Text(i18n.Translate(language, "cli.title")).FontSize(clientGUIFontSize(28, responsive.fontScale)).Bold(), primitives.Text(i18n.Translate(language, "cli.gui_instructions")).FontSize(clientGUIFontSize(14, responsive.fontScale)))
	if connectionNotice != "" {
		items = append(items, primitives.Text(connectionNotice).FontSize(clientGUIFontSize(14, responsive.fontScale)))
	}
	items = append(items, gridview.New(
		gridview.ItemCount(len(guiCommands)),
		gridview.ColumnsSignal(responsive.columns),
		gridview.ItemSize(280, 56),
		gridview.Gap(12),
		gridview.BuildCell(func(index int, _ gridview.CellContext) widget.Widget {
			command := guiCommands[index]
			label := i18n.Translate(language, "cli."+command.labelKey)
			commandName := command.name
			return button.New(button.TextOpt(label), button.PainterOpt(material3.ButtonPainter{Theme: m3}), button.OnClick(func() {
				application.SetRoot(buildGUICommand(application, m3, serverURL, token, language, commandName, label, settings, responsive))
			}))
		}),
	))
	items = append(items, primitives.Text(fmt.Sprintf(i18n.Translate(language, "cli.gui_connected_server"), serverURL)).FontSize(clientGUIFontSize(12, responsive.fontScale)))
	return guiScrollablePage(m3, items...)
}

func guiScrollablePage(m3 *material3.Theme, items ...widget.Widget) widget.Widget {
	content := primitives.Box(items...).Padding(24).Gap(12)
	return scrollview.New(content, scrollview.DirectionOpt(scrollview.Vertical), scrollview.ScrollbarOpt(scrollview.ScrollbarAuto), scrollview.PainterOpt(material3.ScrollbarPainter{Theme: m3}))
}

func showGUIError(application *app.App, language, message string) {
	focusManager := application.Window().FocusManager()
	trigger := focusManager.Focused()
	dialog.Alert("WordList", message, restoreGUIFocus(trigger, focusManager.Focus)).Show(application.Window().Context())
}

func restoreGUIFocus(trigger widget.Focusable, restore func(widget.Focusable)) func() {
	return func() {
		if trigger != nil && trigger.IsFocusable() {
			restore(trigger)
		}
	}
}

func buildGUICommand(application *app.App, m3 *material3.Theme, serverURL, token, language, command, title string, settings *clientConfig, responsive *clientGUIResponsiveLayout) widget.Widget {
	defaults, _ := resolveClientInteractiveDefaults(defaultsFromSettings(settings))
	query, separator, capitalize := "", defaults.separator, defaults.capitalize
	searchLimit, searchMode := "", defaults.mode
	if defaults.limit > 0 {
		searchLimit = strconv.Itoa(defaults.limit)
	}
	result := state.NewSignal("")
	valueHint := i18n.Translate(language, "cli.search_placeholder")
	if command == "passphrase" || command == "random" || command == "letter" || command == "length" || command == "search" || command == "dice" {
		inputLabel := valueHint
		if command == "passphrase" {
			inputLabel = i18n.Translate(language, "cli.count_placeholder")
		} else if command == "random" {
			inputLabel = i18n.Translate(language, "cli.count_placeholder")
		}
		queryInput := textfield.New(textfield.Placeholder(inputLabel), textfield.A11yLabel(inputLabel), textfield.OnChange(func(value string) { query = strings.TrimSpace(value) }))
		var options []widget.Widget
		options = append(options, queryInput)
		if command == "passphrase" {
			separatorLabel := i18n.Translate(language, "cli.gui_separator")
			separatorInput := textfield.New(textfield.Placeholder(separatorLabel), textfield.A11yLabel(separatorLabel), textfield.OnChange(func(value string) { separator = value }))
			options = append(options, separatorInput, checkbox.New(checkbox.LabelOpt(i18n.Translate(language, "cli.gui_capitalize")), checkbox.Checked(true), checkbox.OnToggle(func(value bool) { capitalize = value })))
		}
		if command == "search" {
			limitLabel := i18n.Translate(language, "search.limit")
			limitInput := textfield.New(
				textfield.InitialValue(searchLimit),
				textfield.Placeholder(limitLabel),
				textfield.A11yLabel(limitLabel),
				textfield.OnChange(func(value string) { searchLimit = strings.TrimSpace(value) }),
			)
			modeLabel := i18n.Translate(language, "search.mode") + " (prefix|contains)"
			modeInput := textfield.New(
				textfield.InitialValue(searchMode),
				textfield.Placeholder(modeLabel),
				textfield.A11yLabel(modeLabel),
				textfield.OnChange(func(value string) {
					if value = strings.TrimSpace(value); value != "" {
						searchMode = value
					}
				}),
			)
			options = append(options, limitInput, modeInput)
		}
		run := button.New(button.TextOpt(i18n.Translate(language, "cli.gui_run")), button.PainterOpt(material3.ButtonPainter{Theme: m3}), button.OnClick(func() {
			var output bytes.Buffer
			var err error
			if command == "passphrase" {
				count := query
				if count == "" {
					count = strconv.Itoa(defaults.words)
				}
				err = runPassphrase([]string{"--words", count, "--separator", separator, "--capitalize=" + strconv.FormatBool(capitalize)}, &output, serverURL, token)
			} else {
				if serverURL == "" {
					showGUIError(application, language, i18n.Translate(language, "cli.gui_server_required"))
					return
				}
				path := ""
				switch command {
				case "random":
					count := defaultString(query, strconv.Itoa(defaults.count))
					parsedCount, parseErr := strconv.Atoi(count)
					if parseErr != nil || parsedCount < 1 || parsedCount > 100 {
						showGUIError(application, language, i18n.Translate(language, "error.validation"))
						return
					}
					path = "/api/v1/random/" + url.PathEscape(count) + ".txt"
					query = count
				case "letter":
					path = "/api/v1/letters/" + url.PathEscape(query) + ".txt"
				case "length":
					path = "/api/v1/lengths/" + url.PathEscape(query) + ".txt"
				case "search":
					if searchMode != "prefix" && searchMode != "contains" {
						showGUIError(application, language, i18n.Translate(language, "error.validation"))
						return
					}
					parameters := url.Values{}
					if searchLimit != "" {
						limit, parseErr := strconv.Atoi(searchLimit)
						if parseErr != nil || limit < 1 || limit > 1000 {
							showGUIError(application, language, i18n.Translate(language, "error.validation"))
							return
						}
						parameters.Set("limit", searchLimit)
					}
					parameters.Set("mode", searchMode)
					path = "/api/v1/search/" + url.PathEscape(query) + ".txt"
					if encoded := parameters.Encode(); encoded != "" {
						path += "?" + encoded
					}
				case "dice":
					path = "/api/v1/dice/" + url.PathEscape(query) + ".txt"
				}
				if query == "" {
					showGUIError(application, language, i18n.Translate(language, "cli.gui_value_required"))
					return
				}
				err = requestText(&output, serverURL, token, path)
			}
			if err != nil {
				showGUIError(application, language, localizeClientError(language, err))
			} else {
				result.Set(output.String())
			}
		}))
		options = append(options, run)
		return guiScrollablePage(m3, primitives.Text(title).FontSize(clientGUIFontSize(24, responsive.fontScale)).Bold(), primitives.Box(options...).Gap(12), primitives.Text("").ContentSignal(result), guiBackButton(application, m3, serverURL, token, language, settings, responsive))
	}
	run := button.New(button.TextOpt(i18n.Translate(language, "cli.gui_run")), button.PainterOpt(material3.ButtonPainter{Theme: m3}), button.OnClick(func() {
		if serverURL == "" {
			showGUIError(application, language, i18n.Translate(language, "cli.gui_server_required"))
			return
		}
		path := "/api/v1/words.txt"
		if command == "count" {
			path = "/api/v1/count.txt"
		} else if command == "stats" {
			path = "/api/v1/stats"
		}
		var output bytes.Buffer
		if err := requestText(&output, serverURL, token, path); err != nil {
			showGUIError(application, language, localizeClientError(language, err))
		} else {
			result.Set(output.String())
		}
	}))
	return guiScrollablePage(m3, primitives.Text(title).FontSize(clientGUIFontSize(24, responsive.fontScale)).Bold(), run, primitives.Text("").ContentSignal(result), guiBackButton(application, m3, serverURL, token, language, settings, responsive))
}

func guiBackButton(application *app.App, m3 *material3.Theme, serverURL, token, language string, settings *clientConfig, responsive *clientGUIResponsiveLayout) widget.Widget {
	return button.New(button.TextOpt(i18n.Translate(language, "cli.gui_back")), button.PainterOpt(material3.ButtonPainter{Theme: m3}), button.OnClick(func() {
		application.SetRoot(buildClientGUI(application, m3, serverURL, token, language, "", settings, responsive))
	}))
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
