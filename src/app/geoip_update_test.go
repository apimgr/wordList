package app

import (
	"testing"

	"github.com/apimgr/wordList/src/geoip"
)

func TestGeoIPUpdateFailureReportsOnlyUnavailableOrDegradedDatasets(t *testing.T) {
	err := geoIPUpdateFailure([]geoip.Status{
		{Database: geoip.ASNDatabase, Available: true},
		{Database: geoip.CountryDatabase, Available: true, Degraded: true},
		{Database: geoip.CityIPv4Database},
		{Database: geoip.CityIPv6Database, Available: true},
	})
	if err == nil || err.Error() != "GeoIP update failed for user-country.mmdb, dbip-city-ipv4.mmdb" {
		t.Fatalf("geoIPUpdateFailure() = %v", err)
	}
}

func TestGeoIPUpdateFailureAcceptsAllHealthyDatasets(t *testing.T) {
	if err := geoIPUpdateFailure([]geoip.Status{
		{Database: geoip.ASNDatabase, Available: true},
		{Database: geoip.CountryDatabase, Available: true},
		{Database: geoip.CityIPv4Database, Available: true},
		{Database: geoip.CityIPv6Database, Available: true},
	}); err != nil {
		t.Fatalf("geoIPUpdateFailure() = %v, want nil", err)
	}
}
