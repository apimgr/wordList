package scheduler

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/wordList/src/common/scheduleexpr"
)

func scheduleNextFunc(expression string, location *time.Location) (func(time.Time) time.Time, time.Duration, error) {
	if location == nil {
		location = time.UTC
	}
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
	if err := scheduleexpr.Validate(expression); err != nil {
		return nil, 0, err
	}
	if strings.HasPrefix(expression, "@every ") {
		interval, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(expression, "@every ")))
		if err != nil {
			return nil, 0, fmt.Errorf("invalid scheduler interval %q", expression)
		}
		return func(now time.Time) time.Time { return now.Add(interval) }, interval, nil
	}
	fields := strings.Fields(expression)
	return func(now time.Time) time.Time { return nextCronOccurrence(fields, location, now) }, 24 * time.Hour, nil
}

// NextRun returns the next scheduled time for a schedule expression.
func NextRun(expression string, location *time.Location, now time.Time) (time.Time, error) {
	next, _, err := scheduleNextFunc(expression, location)
	if err != nil {
		return time.Time{}, err
	}
	return next(now), nil
}

func nextCronOccurrence(fields []string, location *time.Location, now time.Time) time.Time {
	start := now.UTC().Truncate(time.Minute).Add(time.Minute)
	for minute := 0; minute < 5*366*24*60; minute++ {
		candidate := start.Add(time.Duration(minute) * time.Minute).In(location)
		if !cronFieldMatches(fields[0], candidate.Minute(), 0, 59) ||
			!cronFieldMatches(fields[1], candidate.Hour(), 0, 23) ||
			!cronFieldMatches(fields[3], int(candidate.Month()), 1, 12) {
			continue
		}
		dayMatches := cronFieldMatches(fields[2], candidate.Day(), 1, 31)
		weekday := int(candidate.Weekday())
		weekdayMatches := cronFieldMatches(fields[4], weekday, 0, 7)
		if weekday == 0 {
			weekdayMatches = weekdayMatches || cronFieldMatches(fields[4], 7, 0, 7)
		}
		dayWildcard, weekdayWildcard := fields[2] == "*", fields[4] == "*"
		if dayWildcard && weekdayMatches || weekdayWildcard && dayMatches || !dayWildcard && !weekdayWildcard && (dayMatches || weekdayMatches) {
			return candidate
		}
	}
	return time.Time{}
}

func cronFieldMatches(field string, value, min, max int) bool {
	for _, item := range strings.Split(field, ",") {
		base, stepText, hasStep := strings.Cut(item, "/")
		step := 1
		if hasStep {
			step, _ = strconv.Atoi(stepText)
		}
		low, high := min, max
		if base != "*" {
			parts := strings.Split(base, "-")
			low, _ = strconv.Atoi(parts[0])
			high = low
			if len(parts) == 2 {
				high, _ = strconv.Atoi(parts[1])
			} else if hasStep {
				high = max
			}
		}
		if value >= low && value <= high && (value-low)%step == 0 {
			return true
		}
	}
	return false
}
