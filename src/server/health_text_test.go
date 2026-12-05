package server

import (
	"bytes"
	"strings"
	"testing"
)

func TestMachineFeatureTextUsesJSONBooleanValues(t *testing.T) {
	features := featureInfo{
		Cache:                cacheFeatureInfo{Fallback: false},
		GeoIP:                "active",
		PassphraseGeneration: true,
		WordList:             false,
	}
	var output bytes.Buffer
	writeFeatureText(&output, features)
	for _, expected := range []string{
		"features.cache.fallback: false",
		"features.geoip: active",
		"features.passphrase_generation: true",
		"features.word_list: false",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("machine feature text omitted %q: %s", expected, output.String())
		}
	}
}
