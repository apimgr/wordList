package email

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	emailtemplates "github.com/apimgr/wordList/src/server/template/email"
)

var templateFiles = emailtemplates.FS

var variablePattern = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)

var templateVariables = map[string]bool{
	"app_name": true, "app_url": true, "fqdn": true, "onion_url": true,
	"onion_address": true, "i2p_url": true, "i2p_address": true,
	"notification_reply_to": true, "timestamp": true, "year": true,
	"event": true, "ip": true, "details": true, "filename": true,
	"size": true, "error": true, "failure_stage": true, "expires_in": true, "expiry_date": true,
	"certificate_domain": true, "next_retry": true,
	"valid_until": true, "hostname": true, "version": true, "mode": true,
	"reason": true, "path": true, "used_percent": true, "free": true,
	"threshold_percent": true, "since": true, "task_name": true, "next_run": true,
	"current_version": true, "new_version": true, "channel": true,
	"health_url": true, "attempts": true, "elapsed": true,
	"previous_version": true, "staged_version": true, "manual_command": true,
	"subject": true, "translated_body": true,
	"replayed": true, "conflicts": true,
	"duration": true,
}

// Template is a parsed subject and plain-text body.
type Template struct {
	Subject string
	Body    string
	custom  bool
}

// IsCustom reports whether the template came from a valid on-disk override.
func (template Template) IsCustom() bool { return template.custom }

// TemplateNames returns the stable set of embedded notification templates.
func TemplateNames() []string {
	entries, _ := templateFiles.ReadDir(".")
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".txt") {
			names = append(names, strings.TrimSuffix(entry.Name(), ".txt"))
		}
	}
	sort.Strings(names)
	return names
}

// LoadTemplate reads a validated custom template, falling back to its embedded default.
func LoadTemplate(directory, name string) (Template, error) {
	if !validTemplateName(name) {
		return Template{}, fmt.Errorf("invalid email template name %q", name)
	}
	if directory != "" {
		customPath := filepath.Join(directory, name+".txt")
		if info, err := os.Lstat(customPath); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			data, err := os.ReadFile(customPath)
			if err != nil {
				return Template{}, fmt.Errorf("read email template %s: %w", name, err)
			}
			template, validationErr := ParseTemplate(string(data))
			if validationErr == nil {
				template.custom = true
				return template, nil
			}
		} else if err == nil {
			return Template{}, fmt.Errorf("email template %s must be a regular non-symlink file", name)
		}
	}
	data, err := templateFiles.ReadFile(name + ".txt")
	if err != nil {
		return Template{}, fmt.Errorf("unknown email template %q", name)
	}
	return ParseTemplate(string(data))
}

// ValidateTemplateOverrides validates every on-disk override and reports every problem.
func ValidateTemplateOverrides(directory string) []error {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return []error{fmt.Errorf("read email template directory: %w", err)}
	}
	known := make(map[string]bool)
	for _, name := range TemplateNames() {
		known[name+".txt"] = true
	}
	var validationErrors []error
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".txt" {
			continue
		}
		if !known[entry.Name()] {
			validationErrors = append(validationErrors, fmt.Errorf("unknown email template override %q", entry.Name()))
			continue
		}
		path := filepath.Join(directory, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("inspect email template %s: %w", entry.Name(), err))
			continue
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			validationErrors = append(validationErrors, fmt.Errorf("email template %s must be a regular non-symlink file", entry.Name()))
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("read email template %s: %w", entry.Name(), err))
			continue
		}
		if _, err := ParseTemplate(string(data)); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("%s: %w", entry.Name(), err))
		}
	}
	return validationErrors
}

// ParseTemplate validates and parses the Subject / --- / plain-text format.
func ParseTemplate(source string) (Template, error) {
	if strings.ContainsAny(source, "\r") {
		source = strings.ReplaceAll(source, "\r\n", "\n")
		if strings.Contains(source, "\r") {
			return Template{}, templateValidationError("Invalid template syntax")
		}
	}
	lines := strings.Split(strings.TrimSuffix(source, "\n"), "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "Subject:") {
		return Template{}, templateValidationError("Invalid template syntax at line 1")
	}
	subject := strings.TrimSpace(strings.TrimPrefix(lines[0], "Subject:"))
	if subject == "" {
		return Template{}, templateValidationError("Subject cannot be empty")
	}
	if strings.TrimSpace(lines[1]) != "---" {
		return Template{}, templateValidationError("Invalid template syntax at line 2")
	}
	body := strings.TrimSpace(strings.Join(lines[2:], "\n"))
	if body == "" {
		return Template{}, templateValidationError("Body cannot be empty")
	}
	for _, match := range variablePattern.FindAllStringSubmatch(source, -1) {
		if !templateVariables[match[1]] {
			return Template{}, templateValidationError(fmt.Sprintf("Unknown variable: {%s}. Did you mean {%s}?", match[1], closestVariable(match[1])))
		}
	}
	return Template{Subject: subject, Body: body}, nil
}

func closestVariable(unknown string) string {
	names := make([]string, 0, len(templateVariables))
	for name := range templateVariables {
		names = append(names, name)
	}
	sort.Strings(names)
	best, bestDistance := names[0], int(^uint(0)>>1)
	for _, name := range names {
		distance := editDistance(unknown, name)
		if distance < bestDistance {
			best, bestDistance = name, distance
		}
	}
	return best
}

func editDistance(left, right string) int {
	previous := make([]int, len(right)+1)
	for index := range previous {
		previous[index] = index
	}
	for leftIndex, leftRune := range left {
		current := make([]int, len(right)+1)
		current[0] = leftIndex + 1
		for rightIndex, rightRune := range right {
			cost := 0
			if leftRune != rightRune {
				cost = 1
			}
			current[rightIndex+1] = minInt(current[rightIndex]+1, previous[rightIndex+1]+1, previous[rightIndex]+cost)
		}
		previous = current
	}
	return previous[len(right)]
}

func minInt(values ...int) int {
	minimum := values[0]
	for _, value := range values[1:] {
		if value < minimum {
			minimum = value
		}
	}
	return minimum
}

// Render substitutes validated values without evaluating template expressions.
func (t Template) Render(values map[string]string) (string, string) {
	render := func(input string) string {
		return variablePattern.ReplaceAllStringFunc(input, func(token string) string {
			return values[strings.Trim(token, "{}")]
		})
	}
	return render(t.Subject), render(t.Body)
}

func validTemplateName(name string) bool {
	if name == "" || strings.ContainsAny(name, `/\\`) || name == "." || name == ".." {
		return false
	}
	for _, char := range name {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789_", char) {
			return false
		}
	}
	return true
}

func templateValidationError(message string) error {
	return errors.New(message)
}
