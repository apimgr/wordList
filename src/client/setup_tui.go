package main

import (
	"errors"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/apimgr/wordList/src/common/i18n"
)

type setupTUIModel struct {
	configPath string
	settings   *clientConfig
	server     textinput.Model
	token      textinput.Model
	focus      int
	saveConfig bool
	setDefault bool
	status     string
	width      int
	height     int
	lang       string
	completed  bool
	verified   bool
	err        error
}

func runSetupTUI(configPath string, settings *clientConfig) error {
	server := textinput.New()
	server.Placeholder = i18n.Translate(settings.Lang, "cli.setup_server_url")
	server.CharLimit = 256
	server.SetWidth(72)
	if validateServerURL(settings.Server.Primary) == nil {
		server.SetValue(settings.Server.Primary)
	}
	token := textinput.New()
	token.Placeholder = i18n.Translate(settings.Lang, "cli.setup_token")
	token.EchoMode = textinput.EchoPassword
	token.CharLimit = 128
	token.SetWidth(72)
	if validClientToken(settings.Auth.Token) {
		token.SetValue(settings.Auth.Token)
	}
	model := setupTUIModel{configPath: configPath, settings: settings, server: server, token: token, saveConfig: true, width: 80, height: 24, lang: settings.Lang}
	model.resizeInputs()
	model.server.Focus()
	result, err := tea.NewProgram(model).Run()
	if err != nil {
		return withExitCode(1, fmt.Errorf("run setup wizard: %w", err))
	}
	finished, ok := result.(setupTUIModel)
	if !ok || !finished.completed {
		if finished.err != nil {
			return finished.err
		}
		return withExitCode(2, errors.New("setup was cancelled"))
	}
	return nil
}

func (model setupTUIModel) Init() tea.Cmd { return model.server.Focus() }

func (model setupTUIModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch message := message.(type) {
	case tea.WindowSizeMsg:
		model.width, model.height = message.Width, message.Height
		model.resizeInputs()
	case tea.KeyPressMsg:
		switch message.String() {
		case "ctrl+c", "esc":
			model.err = withExitCode(2, errors.New("setup was cancelled"))
			return model, tea.Quit
		case "tab":
			return model, model.setFocus((model.focus + 1) % model.focusCount())
		case "shift+tab":
			return model, model.setFocus((model.focus + model.focusCount() - 1) % model.focusCount())
		case "space":
			if model.focus == 2 {
				model.saveConfig = !model.saveConfig
			}
			if model.focus == 3 && model.configPath != configPathDefault() {
				model.setDefault = !model.setDefault
			}
		case "enter":
			if model.focus == 0 {
				return model, model.setFocus(1)
			}
			if model.focus == 1 {
				return model, model.setFocus(2)
			}
			if model.focus < model.focusCount()-1 {
				return model, model.setFocus(model.focus + 1)
			}
			if model.focus == model.focusCount()-1 {
				return model.connect()
			}
		default:
			var command tea.Cmd
			if model.focus == 0 {
				model.server, command = model.server.Update(message)
				model.verified = false
				model.status = ""
			}
			if model.focus == 1 {
				model.token, command = model.token.Update(message)
				model.verified = false
				model.status = ""
			}
			return model, command
		}
	}
	return model, nil
}

func (model setupTUIModel) connect() (tea.Model, tea.Cmd) {
	server := strings.TrimSpace(model.server.Value())
	token := strings.TrimSpace(model.token.Value())
	if model.verified {
		if err := persistSetup(model.configPath, model.settings, server, token, model.saveConfig, model.setDefault); err != nil {
			model.status = localizeClientError(model.lang, err)
			return model, nil
		}
		model.completed = true
		return model, tea.Quit
	}
	if err := validateServerURL(server); err != nil {
		model.status = i18n.Translate(model.lang, "cli.setup_invalid_url")
		return model, nil
	}
	if token != "" && !validClientToken(token) {
		model.status = i18n.Translate(model.lang, "cli.setup_invalid_token")
		return model, nil
	}
	connection, err := testClientConnection(server, token)
	if err != nil {
		model.status = i18n.Translate(model.lang, "cli.setup_connection_failed")
		return model, nil
	}
	model.verified = true
	model.status = i18n.Translate(model.lang, "cli.setup_connection_verified")
	model.status += " " + i18n.TranslateFormat(model.lang, "cli.setup_server_info", map[string]string{"name": connection.Name, "version": connection.Version})
	if connection.TokenKind != "" {
		model.status += " " + i18n.TranslateFormat(model.lang, "cli.setup_token_kind", map[string]string{"kind": connection.TokenKind})
	}
	return model, nil
}

func (model *setupTUIModel) focusCount() int {
	if model.configPath == configPathDefault() {
		return 4
	}
	return 5
}

func (model *setupTUIModel) setFocus(focus int) tea.Cmd {
	model.focus = focus
	model.server.Blur()
	model.token.Blur()
	if focus == 0 {
		return model.server.Focus()
	}
	if focus == 1 {
		return model.token.Focus()
	}
	return nil
}

func (model *setupTUIModel) resizeInputs() {
	width := maxInt(8, model.width-12)
	model.server.SetWidth(width)
	model.token.SetWidth(width)
}

func (model setupTUIModel) View() tea.View {
	mark := func(checked bool) string {
		if checked {
			return "[x]"
		}
		return "[ ]"
	}
	items := []string{
		lipgloss.NewStyle().Bold(true).Render(i18n.Translate(model.lang, "cli.setup_title")),
		i18n.Translate(model.lang, "cli.setup_description"),
		"",
		i18n.Translate(model.lang, "cli.setup_server_url"), model.server.View(),
		i18n.Translate(model.lang, "cli.setup_token"), model.token.View(),
		fmt.Sprintf("%s %s", mark(model.saveConfig), i18n.Translate(model.lang, "cli.setup_save")),
	}
	if model.focus == 2 {
		items[7] = lipgloss.NewStyle().Reverse(true).Render(items[7])
	}
	if model.configPath != configPathDefault() {
		items = append(items, fmt.Sprintf("%s %s", mark(model.setDefault), i18n.Translate(model.lang, "cli.setup_default")))
		index := 8
		if model.focus == 3 {
			items[index] = lipgloss.NewStyle().Reverse(true).Render(items[index])
		}
	}
	buttonKey := "cli.setup_connect"
	if model.verified {
		buttonKey = "cli.setup_continue"
	}
	button := i18n.Translate(model.lang, buttonKey)
	if model.focus == model.focusCount()-1 {
		button = lipgloss.NewStyle().Reverse(true).Render(button)
	}
	items = append(items, "", button, model.status, i18n.Translate(model.lang, "cli.setup_keyboard_help"))
	content := strings.Join(items, "\n")
	if model.width > 0 {
		content = lipgloss.NewStyle().Width(model.width - 2).Render(content)
	}
	view := tea.NewView(content)
	view.AltScreen = true
	return view
}
