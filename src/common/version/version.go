package version

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	commonformat "github.com/apimgr/wordList/src/common/format"
)

func Output(binaryName, projectVersion, commitID, buildEpoch string, languages ...string) string {
	commitID = strings.TrimSpace(commitID)
	if len(commitID) > 7 {
		commitID = commitID[:7]
	}
	if commitID == "" {
		commitID = "unknown"
	}
	built := "N/A"
	if epoch, err := strconv.ParseInt(buildEpoch, 10, 64); err == nil && epoch > 0 {
		language := "en"
		if len(languages) > 0 && strings.TrimSpace(languages[0]) != "" {
			language = languages[0]
		}
		built = commonformat.FormatTimeInZone(time.Unix(epoch, 0), language, commonformat.ConfiguredTimeZone())
	}
	return fmt.Sprintf("%s %s (%s)\nBuilt: %s\nGo: %s\nOS/Arch: %s/%s\n", binaryName, projectVersion, commitID, built, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
