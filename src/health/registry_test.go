package health

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegistryRefreshCachesInRegistrationOrderAndOmitsDisabled(t *testing.T) {
	var calls atomic.Int32
	enabled := false
	firstKey := "test_registry_first"
	secondKey := "test_registry_second"
	disabledKey := "test_registry_disabled"
	if err := Register(firstKey, false, func(context.Context) string {
		calls.Add(1)
		return "degraded"
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterWhen(disabledKey, false, func() bool { return enabled }, func(context.Context) string { return "ok" }); err != nil {
		t.Fatal(err)
	}
	if err := Register(secondKey, true, func(context.Context) string { return "ok" }); err != nil {
		t.Fatal(err)
	}
	Refresh(context.Background())
	if calls.Load() != 1 || Status().IsZero() {
		t.Fatalf("probe calls=%d refresh time=%v", calls.Load(), Status())
	}
	checks := Checks()
	position := map[string]int{}
	for index, check := range checks {
		position[check.Key] = index
	}
	if position[firstKey] >= position[secondKey] {
		t.Fatalf("registered checks lost order: %#v", checks)
	}
	if _, exists := position[disabledKey]; exists {
		t.Fatalf("disabled check is present: %#v", checks)
	}
	for _, check := range checks {
		if check.Key == firstKey && check.Status != "degraded" {
			t.Fatalf("cached status = %q, want degraded", check.Status)
		}
	}
}

func TestStatsMiddlewareExcludesHealthAndMetricsAndTracksActive(t *testing.T) {
	collector := &StatsCollector{buckets: make(map[int64]int64)}
	var activeDuring int
	handler := collector.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		activeDuring = int(collector.active.Load())
	}))
	for _, path := range []string{"/healthz", "/api/v1/server/healthz", "/api/v1/server/metrics", "/ordinary"} {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	total, recent, active := collector.Snapshot(time.Now())
	if total != 1 || recent != 1 || active != 0 || activeDuring != 1 {
		t.Fatalf("request stats total=%d recent=%d active=%d in-handler=%d", total, recent, active, activeDuring)
	}
}
