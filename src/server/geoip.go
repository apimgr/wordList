package server

import (
	"context"
	"net"
	"net/http"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/geoip"
)

func geoIPMiddleware(cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if cfg == nil {
				next.ServeHTTP(writer, request)
				return
			}
			policy := cfg.Server.GeoIP
			needsCountryPolicy := len(policy.AllowCountries) > 0 || len(policy.DenyCountries) > 0 || policy.UnknownBehavior == "deny" || policy.TorBehavior == "deny"
			if !needsCountryPolicy && len(policy.ContentRestrictions) == 0 {
				next.ServeHTTP(writer, request)
				return
			}
			selector, country, countryPolicyApplies, lookupSucceeded := geoIPContentSelector(cfg, request)
			if lookupSucceeded {
				if denied := deniedContentIDs(policy.ContentRestrictions, selector); len(denied) > 0 {
					ctx := context.WithValue(request.Context(), contentRestrictionContextKey{}, denied)
					request = request.WithContext(ctx)
				}
			}
			if IsAllowlisted(request.Context()) || !needsCountryPolicy || !countryPolicyApplies {
				next.ServeHTTP(writer, request)
				return
			}
			if selector == "TOR" && policy.TorBehavior == "deny" {
				denyGeoIPRequest(writer, request, "TOR", "Tor request denied by GeoIP policy")
				return
			}
			if selector == "UNKNOWN" && policy.UnknownBehavior == "deny" {
				denyGeoIPRequest(writer, request, "UNKNOWN", "unknown-location request denied by GeoIP policy")
				return
			}
			if selector == "UNKNOWN" {
				next.ServeHTTP(writer, request)
				return
			}
			if geoip.CountryBlocked(country, policy.AllowCountries, policy.DenyCountries) {
				denyGeoIPRequest(writer, request, country, "country denied by GeoIP policy")
				return
			}
			next.ServeHTTP(writer, request)
		})
	}
}

func geoIPContentSelector(cfg *config.ServerConfig, request *http.Request) (selector, country string, countryPolicyApplies, lookupSucceeded bool) {
	if IsTorRequest(request) {
		return "TOR", "", true, true
	}
	address, ok := requestClientIP(cfg, request)
	if !ok {
		return "", "", false, false
	}
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() {
		return "UNKNOWN", "", false, true
	}
	manager := geoIPManager()
	if manager == nil {
		return "", "", false, false
	}
	country, found, err := manager.LookupCountry(net.IP(address.AsSlice()))
	if err != nil {
		return "", "", false, false
	}
	if !found {
		return "UNKNOWN", "", true, true
	}
	return country, country, true, true
}

func denyGeoIPRequest(writer http.ResponseWriter, request *http.Request, country, reason string) {
	recordSecurityAudit(request, "security.country_blocked", map[string]any{"country": country}, reason)
	writePolicyDenied(writer, request)
}
