package httputil

import (
	"mime"
	"strconv"
	"strings"
)

// AcceptsExplicit reports whether Accept names the exact media type with a positive quality.
func AcceptsExplicit(accept, mediaType string) bool {
	want, _, err := mime.ParseMediaType(mediaType)
	if err != nil {
		return false
	}
	for _, part := range strings.Split(accept, ",") {
		got, parameters, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil || !strings.EqualFold(got, want) {
			continue
		}
		if quality, ok := parameters["q"]; ok {
			value, err := strconv.ParseFloat(quality, 64)
			if err != nil || !(value > 0) || value > 1 {
				continue
			}
		}
		return true
	}
	return false
}
