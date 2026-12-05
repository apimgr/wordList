package metrics

import (
	"strings"
	"testing"
	"time"
)

func TestSystemCollectorSamplesConfiguredMetricsAndStops(t *testing.T) {
	registry := New(Options{IncludeSystem: true, IncludeRuntime: true})
	collector := NewSystemCollector(registry, t.TempDir(), time.Hour)
	sampled := make(chan struct{}, 1)
	collector.collect = func() {
		registry.UpdateRuntime()
		registry.SetSystemStats(10, 20, 30, 40, 50, 60, 70)
		sampled <- struct{}{}
	}
	collector.Start()
	select {
	case <-sampled:
	case <-time.After(time.Second):
		t.Fatal("collector did not perform its initial sample")
	}
	collector.Stop()
	collector.Stop()
	output := scrape(t, registry)
	for _, expected := range []string{
		`wordlist_system_cpu_usage_percent 10`,
		`wordlist_system_memory_used_bytes 30`,
		`wordlist_system_disk_total_bytes{path="data_dir"} 70`,
		`wordlist_go_goroutines `,
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("metrics missing %q", expected)
		}
	}
}

func TestSystemCollectorStopBeforeStartAndDisabledGroups(t *testing.T) {
	collector := NewSystemCollector(New(Options{}), t.TempDir(), time.Second)
	collector.Stop()
	collector.Start()
	output := scrape(t, collector.registry)
	for _, excluded := range []string{"system_cpu_usage_percent", "go_goroutines"} {
		if strings.Contains(output, excluded) {
			t.Errorf("disabled metric group %q was exported", excluded)
		}
	}
}
