package app

import (
	"fmt"
	"strings"

	"github.com/apimgr/wordList/src/geoip"
)

func geoIPUpdateFailure(statuses []geoip.Status) error {
	failed := make([]string, 0)
	for _, status := range statuses {
		if !status.Available || status.Degraded {
			failed = append(failed, string(status.Database))
		}
	}
	if len(failed) == 0 {
		return nil
	}
	return fmt.Errorf("GeoIP update failed for %s", strings.Join(failed, ", "))
}
