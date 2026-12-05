package metrics

import (
	"sync"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
)

// SystemCollector refreshes the optional OS and Go runtime metrics at a fixed interval.
type SystemCollector struct {
	registry *Registry
	dataDir  string
	interval time.Duration
	collect  func()
	stop     chan struct{}
	mu       sync.Mutex
	running  bool
	stopped  bool
	done     chan struct{}
}

// NewSystemCollector creates a collector. A non-positive interval defaults to 30 seconds.
func NewSystemCollector(registry *Registry, dataDir string, interval time.Duration) *SystemCollector {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	collector := &SystemCollector{registry: registry, dataDir: dataDir, interval: interval, stop: make(chan struct{}), done: make(chan struct{})}
	collector.collect = collector.collectCurrent
	return collector
}

// Start performs an initial sample, then refreshes until Stop is called.
func (collector *SystemCollector) Start() {
	if collector == nil {
		return
	}
	collector.mu.Lock()
	defer collector.mu.Unlock()
	if collector.running || collector.stopped {
		return
	}
	collector.running = true
	go collector.run()
}

// Stop terminates the collector and waits for its sampling goroutine.
func (collector *SystemCollector) Stop() {
	if collector == nil {
		return
	}
	collector.mu.Lock()
	if collector.stopped {
		collector.mu.Unlock()
		return
	}
	collector.stopped = true
	if !collector.running {
		close(collector.done)
		collector.mu.Unlock()
		return
	}
	close(collector.stop)
	collector.mu.Unlock()
	<-collector.done
}

func (collector *SystemCollector) run() {
	defer close(collector.done)
	ticker := time.NewTicker(collector.interval)
	defer ticker.Stop()
	collector.collect()
	for {
		select {
		case <-ticker.C:
			collector.collect()
		case <-collector.stop:
			return
		}
	}
}

func (collector *SystemCollector) collectCurrent() {
	if collector.registry == nil {
		return
	}
	if collector.registry.includeRuntime {
		collector.registry.UpdateRuntime()
	}
	if !collector.registry.includeSystem {
		return
	}
	var cpuPercent, memoryPercent, memoryUsed, memoryTotal, diskPercent, diskUsed, diskTotal float64
	if values, err := cpu.Percent(0, false); err == nil && len(values) > 0 {
		cpuPercent = values[0]
	}
	if memory, err := mem.VirtualMemory(); err == nil && memory != nil {
		memoryPercent = memory.UsedPercent
		memoryUsed = float64(memory.Used)
		memoryTotal = float64(memory.Total)
	}
	if usage, err := disk.Usage(collector.dataDir); err == nil && usage != nil {
		diskPercent = usage.UsedPercent
		diskUsed = float64(usage.Used)
		diskTotal = float64(usage.Total)
	}
	collector.registry.SetSystemStats(cpuPercent, memoryPercent, memoryUsed, memoryTotal, diskPercent, diskUsed, diskTotal)
}
