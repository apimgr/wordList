package scheduleexpr

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Validate checks a scheduler expression using the syntax accepted by the app.
func Validate(expression string) error {
	expression = strings.TrimSpace(expression)
	switch expression {
	case "@hourly":
		expression = "0 * * * *"
	case "@daily":
		expression = "0 0 * * *"
	case "@weekly":
		expression = "0 0 * * 0"
	case "@monthly":
		expression = "0 0 1 * *"
	}
	if strings.HasPrefix(expression, "@every ") {
		interval, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(expression, "@every ")))
		if err != nil || interval < 10*time.Second {
			return fmt.Errorf("invalid scheduler interval %q", expression)
		}
		return nil
	}
	fields := strings.Fields(expression)
	if len(fields) != 5 {
		return fmt.Errorf("scheduler expression %q must contain five cron fields", expression)
	}
	limits := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for index, field := range fields {
		if err := validateCronField(field, limits[index][0], limits[index][1]); err != nil {
			return fmt.Errorf("invalid scheduler expression %q: %w", expression, err)
		}
	}
	return nil
}

func validateCronField(field string, min, max int) error {
	if field == "" {
		return errors.New("cron field is empty")
	}
	for _, item := range strings.Split(field, ",") {
		if item == "" {
			return errors.New("cron list contains an empty item")
		}
		base, stepText, hasStep := strings.Cut(item, "/")
		if hasStep {
			parsed, err := strconv.Atoi(stepText)
			if err != nil || parsed < 1 {
				return fmt.Errorf("invalid step %q", stepText)
			}
		}
		low, high := min, max
		if base != "*" {
			parts := strings.Split(base, "-")
			if len(parts) > 2 {
				return fmt.Errorf("invalid range %q", base)
			}
			var err error
			low, err = strconv.Atoi(parts[0])
			if err != nil {
				return fmt.Errorf("invalid value %q", parts[0])
			}
			high = low
			if len(parts) == 2 {
				high, err = strconv.Atoi(parts[1])
				if err != nil {
					return fmt.Errorf("invalid value %q", parts[1])
				}
			} else if hasStep {
				high = max
			}
		}
		if low < min || high > max || low > high {
			return fmt.Errorf("value %q is outside %d-%d", item, min, max)
		}
	}
	return nil
}
