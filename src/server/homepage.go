package server

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/config"
)

type homepageData struct {
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Actions     []homepageAction  `json:"actions"`
	Sections    []homepageSection `json:"sections"`
}

type homepageAction struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	URL     string `json:"url"`
	Primary bool   `json:"primary"`
}

type homepageSection struct {
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Items       []homepageItem `json:"items,omitempty"`
	Component   string         `json:"component,omitempty"`
}

type homepageItem struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

var homepageSectionIDPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

const homepagePassphraseGeneratorComponent = "Passphrase generator"

func homepageContent(lang string) homepageData {
	title := i18n.Translate(lang, "homepage.title")
	description := i18n.Translate(lang, "homepage.description")
	sectionID := "word-tools"
	section := homepageSection{
		ID:        sectionID,
		Component: homepagePassphraseGeneratorComponent,
	}
	return homepageData{Title: title, Description: description, Actions: []homepageAction{}, Sections: []homepageSection{section}}
}

func homepageRequestLanguage(cfg *config.ServerConfig, r *http.Request) string {
	defaultLanguage := "en"
	if cfg != nil {
		defaultLanguage = cfg.Server.I18N.DefaultLanguage
	}
	lang := i18n.AcceptLanguageWithDefault(r.Header.Get("Accept-Language"), defaultLanguage)
	if cfg != nil && preferenceConsentAllows(r, cfg) {
		lang = i18n.LanguageFromRequestWithDefault(r, defaultLanguage)
	}
	if requested := strings.TrimSpace(r.URL.Query().Get("lang")); requested != "" {
		if selected := normalizePreferenceLanguage(requested); selected != "" {
			lang = selected
		}
	}
	return lang
}

func validateHomepageContent(data homepageData) error {
	if strings.TrimSpace(data.Title) == "" {
		return errors.New("homepage title is required")
	}
	if data.Actions == nil {
		return errors.New("homepage actions must be an array")
	}
	if len(data.Actions) > 2 {
		return errors.New("homepage may have at most two actions")
	}
	seenActions := make(map[string]struct{}, len(data.Actions))
	for index, action := range data.Actions {
		if !homepageSectionIDPattern.MatchString(action.ID) {
			return errors.New("homepage action ID must be a lowercase slug")
		}
		if _, ok := seenActions[action.ID]; ok {
			return errors.New("homepage action IDs must be unique")
		}
		seenActions[action.ID] = struct{}{}
		if strings.TrimSpace(action.Label) == "" {
			return errors.New("homepage action label is required")
		}
		if action.Primary && index != 0 {
			return errors.New("only the first homepage action may be primary")
		}
		if index == 0 && !action.Primary {
			return errors.New("the first homepage action must be primary")
		}
		if err := validateHomepageURL(action.URL); err != nil {
			return err
		}
	}
	if data.Sections == nil {
		return errors.New("homepage sections must be an array")
	}
	seen := make(map[string]struct{}, len(data.Sections))
	for _, section := range data.Sections {
		if !homepageSectionIDPattern.MatchString(section.ID) {
			return errors.New("homepage section ID must be a lowercase slug")
		}
		if _, ok := seen[section.ID]; ok {
			return errors.New("homepage section IDs must be unique")
		}
		seen[section.ID] = struct{}{}
		if (section.Items == nil) == (section.Component == "") {
			return errors.New("homepage section must have either items or a functional component")
		}
		if section.Component != "" {
			if strings.TrimSpace(section.Title) == "" {
				if section.Title != "" || section.Description != "" {
					return errors.New("untitled homepage components must have empty title and description")
				}
			} else if strings.TrimSpace(section.Title) != section.Title {
				return errors.New("homepage component title is invalid")
			}
			if strings.TrimSpace(section.Component) != section.Component {
				return errors.New("homepage component name is invalid")
			}
			if section.Component != homepagePassphraseGeneratorComponent {
				return errors.New("homepage component is not registered")
			}
			continue
		}
		if strings.TrimSpace(section.Title) == "" {
			return errors.New("homepage sections with items require a title")
		}
		seenItems := make(map[string]struct{}, len(section.Items))
		for _, item := range section.Items {
			if !homepageSectionIDPattern.MatchString(item.ID) {
				return errors.New("homepage item ID must be a lowercase slug")
			}
			if _, ok := seenItems[item.ID]; ok {
				return errors.New("homepage item IDs must be unique within a section")
			}
			seenItems[item.ID] = struct{}{}
			if err := validateHomepageURL(item.URL); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateHomepageURL(value string) error {
	if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\\\r\n\t ") {
		return errors.New("homepage item URL is invalid")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil || parsed.Opaque != "" {
		return errors.New("homepage item URL is invalid")
	}
	if parsed.Scheme == "https" && parsed.Hostname() != "" && !strings.HasPrefix(parsed.Host, ".") {
		return nil
	}
	if parsed.Scheme != "" || parsed.Host != "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return errors.New("homepage item URL must be a same-origin path or HTTPS URL")
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == "." || segment == ".." {
			return errors.New("homepage item URL contains a traversal segment")
		}
	}
	return nil
}

func homepageAPIHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data := homepageContent(homepageRequestLanguage(cfg, r))
		if err := validateHomepageContent(data); err != nil {
			writeAPIErrorKey(w, r, http.StatusInternalServerError, "errors.homepage_content_invalid", nil)
			return
		}
		jsonResponse(w, data)
	}
}
