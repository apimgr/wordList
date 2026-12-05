// Package metrics provides bounded-cardinality Prometheus instrumentation.
package metrics

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const DefaultNamespace = "wordlist"

var (
	requestDurationBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	sizeBuckets            = []float64{100, 1000, 10000, 100000, 1000000, 10000000}
	databaseBuckets        = []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1}
	writeWaitBuckets       = requestDurationBuckets
	schedulerBuckets       = []float64{0.1, 0.5, 1, 5, 10, 30, 60, 300, 600}
)

// Options configures metrics namespace, build metadata, and the clock.
type Options struct {
	Namespace      string
	Version        string
	Commit         string
	BuildDate      string
	GoVersion      string
	IncludeSystem  bool
	IncludeRuntime bool
	Now            func() time.Time
}

// Registry owns an isolated Prometheus registry and safe update methods.
type Registry struct {
	registry       *prometheus.Registry
	started        time.Time
	now            func() time.Time
	paths          pathLimiter
	includeSystem  bool
	includeRuntime bool

	httpRequests      *prometheus.CounterVec
	httpDuration      *prometheus.HistogramVec
	httpRequestSize   *prometheus.HistogramVec
	httpResponseSize  *prometheus.HistogramVec
	httpActive        prometheus.Gauge
	dbQueries         *prometheus.CounterVec
	dbDuration        *prometheus.HistogramVec
	dbConnectionsOpen prometheus.Gauge
	dbConnectionsUse  prometheus.Gauge
	dbErrors          *prometheus.CounterVec
	dbBusy            prometheus.Counter
	dbWriteWait       prometheus.Histogram
	cacheHits         *prometheus.CounterVec
	cacheMisses       *prometheus.CounterVec
	cacheEvictions    *prometheus.CounterVec
	cacheSize         *prometheus.GaugeVec
	cacheBytes        *prometheus.GaugeVec
	authAttempts      *prometheus.CounterVec
	ownerTokens       *prometheus.GaugeVec
	schedulerTotal    *prometheus.CounterVec
	schedulerDuration *prometheus.HistogramVec
	schedulerRunning  *prometheus.GaugeVec
	schedulerLastRun  *prometheus.GaugeVec
	rateRequests      *prometheus.CounterVec
	rateBlocked       *prometheus.CounterVec
	contactBlocked    *prometheus.CounterVec
	remoteLogDropped  prometheus.Counter
	appInfo           *prometheus.GaugeVec
	appUptime         prometheus.Gauge
	appStart          prometheus.Gauge
	goGoroutines      prometheus.Gauge
	goMemAlloc        prometheus.Gauge
	goMemSys          prometheus.Gauge
	goGCRuns          prometheus.Counter
	goGCPause         prometheus.Counter
	systemCPU         prometheus.Gauge
	systemMemoryUse   prometheus.Gauge
	systemMemoryUsed  prometheus.Gauge
	systemMemoryTotal prometheus.Gauge
	systemDiskUse     *prometheus.GaugeVec
	systemDiskUsed    *prometheus.GaugeVec
	systemDiskTotal   *prometheus.GaugeVec
	passphrases       prometheus.Counter
	wordLookups       prometheus.Counter
	torEnabled        prometheus.Gauge
	torRunning        prometheus.Gauge
	torCircuit        prometheus.Gauge
	torRequests       prometheus.Counter
	lastGCRuns        atomic.Uint32
	lastGCPause       atomic.Uint64
}

type pathLimiter struct {
}

// New creates all standard collectors in a private registry. The project
// namespace is lowercase snake case to keep emitted metric names valid.
func New(options Options) *Registry {
	if options.Namespace == "" {
		options.Namespace = DefaultNamespace
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	started := options.Now().UTC()
	registry := prometheus.NewRegistry()
	metric := &Registry{registry: registry, started: started, now: options.Now, includeSystem: options.IncludeSystem, includeRuntime: options.IncludeRuntime}
	metric.httpRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "http_requests_total", Help: "Total HTTP requests."}, []string{"method", "path", "status"})
	metric.httpDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: options.Namespace, Name: "http_request_duration_seconds", Help: "HTTP request duration in seconds.", Buckets: requestDurationBuckets}, []string{"method", "path"})
	metric.httpRequestSize = prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: options.Namespace, Name: "http_request_size_bytes", Help: "HTTP request body size in bytes.", Buckets: sizeBuckets}, []string{"method", "path"})
	metric.httpResponseSize = prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: options.Namespace, Name: "http_response_size_bytes", Help: "HTTP response body size in bytes.", Buckets: sizeBuckets}, []string{"method", "path"})
	metric.httpActive = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "http_active_requests", Help: "HTTP requests currently being processed."})
	metric.dbQueries = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "db_queries_total", Help: "Total database queries."}, []string{"operation", "table"})
	metric.dbDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: options.Namespace, Name: "db_query_duration_seconds", Help: "Database query duration in seconds.", Buckets: databaseBuckets}, []string{"operation", "table"})
	metric.dbConnectionsOpen = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "db_connections_open", Help: "Open database connections."})
	metric.dbConnectionsUse = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "db_connections_in_use", Help: "Database connections currently in use."})
	metric.dbErrors = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "db_errors_total", Help: "Database errors by operation and bounded error class."}, []string{"operation", "error_type"})
	metric.dbBusy = prometheus.NewCounter(prometheus.CounterOpts{Namespace: options.Namespace, Name: "db_busy_total", Help: "SQLite busy or locked writes retried."})
	metric.dbWriteWait = prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: options.Namespace, Name: "db_write_wait_seconds", Help: "Time waiting for the SQLite write handle and file lock.", Buckets: writeWaitBuckets})
	metric.cacheHits = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "cache_hits_total", Help: "Total cache hits by bounded cache name."}, []string{"cache"})
	metric.cacheMisses = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "cache_misses_total", Help: "Total cache misses by bounded cache name."}, []string{"cache"})
	metric.cacheEvictions = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "cache_evictions_total", Help: "Total cache evictions by bounded cache name."}, []string{"cache"})
	metric.cacheSize = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "cache_size", Help: "Current item count in each bounded cache."}, []string{"cache"})
	metric.cacheBytes = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "cache_bytes", Help: "Current byte size of each bounded cache."}, []string{"cache"})
	metric.authAttempts = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "auth_attempts_total", Help: "Authentication attempts by bounded method and result."}, []string{"method", "status"})
	metric.ownerTokens = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "owner_tokens_active", Help: "Active owner tokens by token kind."}, []string{"kind"})
	metric.schedulerTotal = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "scheduler_tasks_total", Help: "Scheduled task executions by task and result."}, []string{"task", "status"})
	metric.schedulerDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: options.Namespace, Name: "scheduler_task_duration_seconds", Help: "Scheduled task execution duration.", Buckets: schedulerBuckets}, []string{"task"})
	metric.schedulerRunning = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "scheduler_tasks_running", Help: "Scheduled task instances currently running."}, []string{"task"})
	metric.schedulerLastRun = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "scheduler_last_run_timestamp", Help: "Unix timestamp of the last scheduled task run."}, []string{"task"})
	metric.rateRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "ratelimit_requests_total", Help: "Requests evaluated by rate limit class and result."}, []string{"limit", "status"})
	metric.rateBlocked = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "ratelimit_blocked_total", Help: "Requests blocked by rate limit class."}, []string{"limit"})
	metric.contactBlocked = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: options.Namespace, Name: "contact_blocked_total", Help: "Contact submissions blocked by bounded antispam reason."}, []string{"reason"})
	metric.remoteLogDropped = prometheus.NewCounter(prometheus.CounterOpts{Namespace: options.Namespace, Name: "remote_log_dropped_total", Help: "Log events dropped by bounded remote delivery queues or failed remote delivery."})
	metric.appInfo = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "app_info", Help: "Application build information."}, []string{"version", "commit", "build_date", "go_version"})
	metric.appUptime = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "app_uptime_seconds", Help: "Application uptime in seconds."})
	metric.appStart = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "app_start_timestamp", Help: "Unix timestamp when the application started."})
	metric.goGoroutines = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "go_goroutines", Help: "Current number of goroutines."})
	metric.goMemAlloc = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "go_mem_alloc_bytes", Help: "Heap bytes currently allocated."})
	metric.goMemSys = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "go_mem_sys_bytes", Help: "Bytes obtained from the operating system."})
	metric.goGCRuns = prometheus.NewCounter(prometheus.CounterOpts{Namespace: options.Namespace, Name: "go_gc_runs_total", Help: "Total garbage collection runs."})
	metric.goGCPause = prometheus.NewCounter(prometheus.CounterOpts{Namespace: options.Namespace, Name: "go_gc_pause_total_seconds", Help: "Total time spent in garbage collection pauses."})
	metric.systemCPU = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "system_cpu_usage_percent", Help: "Current system CPU utilization percentage."})
	metric.systemMemoryUse = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "system_memory_usage_percent", Help: "Current system memory utilization percentage."})
	metric.systemMemoryUsed = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "system_memory_used_bytes", Help: "System memory currently used."})
	metric.systemMemoryTotal = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "system_memory_total_bytes", Help: "Total system memory."})
	metric.systemDiskUse = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "system_disk_usage_percent", Help: "Data directory filesystem utilization percentage."}, []string{"path"})
	metric.systemDiskUsed = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "system_disk_used_bytes", Help: "Data directory filesystem space used."}, []string{"path"})
	metric.systemDiskTotal = prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "system_disk_total_bytes", Help: "Data directory filesystem total space."}, []string{"path"})
	metric.passphrases = prometheus.NewCounter(prometheus.CounterOpts{Namespace: options.Namespace, Name: "passphrases_generated_total", Help: "Passphrases generated by this application."})
	metric.wordLookups = prometheus.NewCounter(prometheus.CounterOpts{Namespace: options.Namespace, Name: "word_lookups_total", Help: "Word list lookups performed by this application."})
	metric.torEnabled = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "tor_enabled", Help: "Whether the Tor binary and hidden service are enabled."})
	metric.torRunning = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "tor_running", Help: "Whether the Tor process is running."})
	metric.torCircuit = prometheus.NewGauge(prometheus.GaugeOpts{Namespace: options.Namespace, Name: "tor_circuit_established", Help: "Whether the Tor circuit is established."})
	metric.torRequests = prometheus.NewCounter(prometheus.CounterOpts{Namespace: options.Namespace, Name: "tor_requests_total", Help: "Total requests served through the Tor hidden service."})
	collectors := []prometheus.Collector{
		metric.httpRequests, metric.httpDuration, metric.httpRequestSize, metric.httpResponseSize, metric.httpActive,
		metric.dbQueries, metric.dbDuration, metric.dbConnectionsOpen, metric.dbConnectionsUse, metric.dbErrors, metric.dbBusy, metric.dbWriteWait,
		metric.cacheHits, metric.cacheMisses, metric.cacheEvictions, metric.cacheSize, metric.cacheBytes,
		metric.authAttempts, metric.ownerTokens, metric.schedulerTotal, metric.schedulerDuration, metric.schedulerRunning, metric.schedulerLastRun,
		metric.rateRequests, metric.rateBlocked, metric.contactBlocked, metric.remoteLogDropped, metric.appInfo, metric.appUptime, metric.appStart,
		metric.passphrases, metric.wordLookups, metric.torEnabled, metric.torRunning, metric.torCircuit, metric.torRequests,
	}
	if options.IncludeRuntime {
		collectors = append(collectors, metric.goGoroutines, metric.goMemAlloc, metric.goMemSys, metric.goGCRuns, metric.goGCPause)
	}
	if options.IncludeSystem {
		collectors = append(collectors, metric.systemCPU, metric.systemMemoryUse, metric.systemMemoryUsed, metric.systemMemoryTotal, metric.systemDiskUse, metric.systemDiskUsed, metric.systemDiskTotal)
	}
	registry.MustRegister(collectors...)
	metric.appStart.Set(float64(started.Unix()))
	if options.GoVersion == "" {
		options.GoVersion = runtime.Version()
	}
	if options.Version == "" {
		options.Version = "unknown"
	}
	if options.Commit == "" {
		options.Commit = "unknown"
	}
	if options.BuildDate == "" {
		options.BuildDate = "unknown"
	}
	metric.SetApplicationInfo(options.Version, options.Commit, options.BuildDate, options.GoVersion)
	metric.SetOwnerTokens(0, 0)
	metric.SetTorStatus(false, false, false)
	return metric
}

// Handler serves the registry using Prometheus text exposition format.
func (registry *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		registry.UpdateUptime()
		promhttp.HandlerFor(registry.registry, promhttp.HandlerOpts{}).ServeHTTP(writer, request)
	})
}

// UpdateApplicationInfo sets the build information gauge to one.
func (registry *Registry) SetApplicationInfo(version, commit, buildDate, goVersion string) {
	registry.appInfo.Reset()
	registry.appInfo.WithLabelValues(version, commit, buildDate, goVersion).Set(1)
}

// UpdateUptime refreshes the uptime gauge.
func (registry *Registry) UpdateUptime() {
	registry.appUptime.Set(registry.now().Sub(registry.started).Seconds())
}

// UpdateRuntime refreshes runtime gauges and accumulates GC counters.
func (registry *Registry) UpdateRuntime() {
	if !registry.includeRuntime {
		return
	}
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	registry.goGoroutines.Set(float64(runtime.NumGoroutine()))
	registry.goMemAlloc.Set(float64(stats.Alloc))
	registry.goMemSys.Set(float64(stats.Sys))
	previousRuns := registry.lastGCRuns.Swap(stats.NumGC)
	if stats.NumGC > previousRuns {
		registry.goGCRuns.Add(float64(stats.NumGC - previousRuns))
	}
	previousPause := registry.lastGCPause.Swap(stats.PauseTotalNs)
	if stats.PauseTotalNs > previousPause {
		registry.goGCPause.Add(float64(stats.PauseTotalNs-previousPause) / float64(time.Second))
	}
}

// SetSystemStats records sampled system metrics. Disk labels are fixed to
// data_dir so host paths and usernames are never exposed as label values.
func (registry *Registry) SetSystemStats(cpuPercent, memoryPercent, memoryUsed, memoryTotal, diskPercent, diskUsed, diskTotal float64) {
	if !registry.includeSystem {
		return
	}
	registry.systemCPU.Set(cpuPercent)
	registry.systemMemoryUse.Set(memoryPercent)
	registry.systemMemoryUsed.Set(memoryUsed)
	registry.systemMemoryTotal.Set(memoryTotal)
	registry.systemDiskUse.WithLabelValues("data_dir").Set(diskPercent)
	registry.systemDiskUsed.WithLabelValues("data_dir").Set(diskUsed)
	registry.systemDiskTotal.WithLabelValues("data_dir").Set(diskTotal)
}

// ObserveDBQuery records a query using a fixed operation, table, and error set.
func (registry *Registry) ObserveDBQuery(operation, table string, duration time.Duration, err error) {
	operation = boundedValue(operation, "select", "insert", "update", "delete")
	table = boundedValue(table, "app_secrets", "audit_log", "api_tokens", "backups", "captcha_challenges", "owners", "rate_limits", "scheduler_history", "scheduler_tasks", "security_reports", "security_thanks")
	registry.dbQueries.WithLabelValues(operation, table).Inc()
	registry.dbDuration.WithLabelValues(operation, table).Observe(duration.Seconds())
	if err != nil {
		registry.dbErrors.WithLabelValues(operation, classifyDBError(err)).Inc()
	}
}

// SetDBConnections records database/sql pool gauges.
func (registry *Registry) SetDBConnections(open, inUse int) {
	registry.dbConnectionsOpen.Set(float64(max(open, 0)))
	registry.dbConnectionsUse.Set(float64(max(inUse, 0)))
}

// RecordDBBusy records a SQLite busy/locked operation that was retried.
func (registry *Registry) RecordDBBusy() { registry.dbBusy.Inc() }

// ObserveDBWriteWait records SQLite write-handle and file-lock wait time.
func (registry *Registry) ObserveDBWriteWait(duration time.Duration) {
	registry.dbWriteWait.Observe(duration.Seconds())
}

// RecordCacheHit records a hit for a known cache category.
func (registry *Registry) RecordCacheHit(cache string) {
	registry.cacheHits.WithLabelValues(cacheName(cache)).Inc()
}

// RecordCacheMiss records a miss for a known cache category.
func (registry *Registry) RecordCacheMiss(cache string) {
	registry.cacheMisses.WithLabelValues(cacheName(cache)).Inc()
}

// RecordCacheEviction records an eviction for a known cache category.
func (registry *Registry) RecordCacheEviction(cache string) {
	registry.cacheEvictions.WithLabelValues(cacheName(cache)).Inc()
}

// SetCacheStats updates item and byte gauges for a known cache category.
func (registry *Registry) SetCacheStats(cache string, items, bytes int64) {
	name := cacheName(cache)
	registry.cacheSize.WithLabelValues(name).Set(float64(max(items, 0)))
	registry.cacheBytes.WithLabelValues(name).Set(float64(max(bytes, 0)))
}

// RecordAuth records a successful or failed authentication attempt.
func (registry *Registry) RecordAuth(method, status string) {
	method = boundedValue(method, "operator_token", "owner_token", "api_token", "session")
	status = boundedValue(status, "success", "failed")
	registry.authAttempts.WithLabelValues(method, status).Inc()
}

// SetOwnerTokens records active owner token counts without exposing token IDs.
func (registry *Registry) SetOwnerTokens(primary, linked int) {
	registry.ownerTokens.WithLabelValues("primary").Set(float64(max(primary, 0)))
	registry.ownerTokens.WithLabelValues("linked").Set(float64(max(linked, 0)))
}

// RecordSchedulerStart increments the running count for a known task.
func (registry *Registry) RecordSchedulerStart(task string) {
	registry.schedulerRunning.WithLabelValues(schedulerTask(task)).Inc()
}

// RecordSchedulerEnd records bounded task result, duration, and last-run time.
func (registry *Registry) RecordSchedulerEnd(task string, duration time.Duration, err error) {
	task = schedulerTask(task)
	registry.schedulerRunning.WithLabelValues(task).Dec()
	registry.schedulerDuration.WithLabelValues(task).Observe(duration.Seconds())
	registry.schedulerLastRun.WithLabelValues(task).Set(float64(registry.now().Unix()))
	status := "success"
	if err != nil {
		status = "error"
	}
	registry.schedulerTotal.WithLabelValues(task, status).Inc()
}

// RecordRateLimit records request outcomes using only the bounded limit class.
func (registry *Registry) RecordRateLimit(limit, status string) {
	limit = boundedValue(limit, "global", "per_ip", "per_user", "per_endpoint")
	status = boundedValue(status, "allowed", "limited")
	registry.rateRequests.WithLabelValues(limit, status).Inc()
	if status == "limited" {
		registry.rateBlocked.WithLabelValues(limit).Inc()
	}
}

// RecordContactBlocked records contact antispam outcomes by bounded reason.
func (registry *Registry) RecordContactBlocked(reason string) {
	reason = boundedValue(reason, "shape", "honeypot", "fill_time", "captcha", "rate_ip", "rate_email", "rate_global", "content", "markup", "duplicate", "banned", "origin", "replay", "review")
	registry.contactBlocked.WithLabelValues(reason).Inc()
}

// RecordRemoteLogDropped increments the bounded remote logging drop counter.
func (registry *Registry) RecordRemoteLogDropped(count uint64) {
	if registry != nil && count > 0 {
		registry.remoteLogDropped.Add(float64(count))
	}
}

// RecordPassphraseGenerated records the application business counter.
func (registry *Registry) RecordPassphraseGenerated() { registry.passphrases.Inc() }

// RecordWordLookup records the application word lookup counter.
func (registry *Registry) RecordWordLookup() { registry.wordLookups.Inc() }

// SetTorStatus records Tor availability without exposing circuit or client IDs.
func (registry *Registry) SetTorStatus(enabled, running, circuitEstablished bool) {
	registry.torEnabled.Set(boolGauge(enabled))
	registry.torRunning.Set(boolGauge(running))
	registry.torCircuit.Set(boolGauge(circuitEstablished))
}

// RecordTorRequest records one request served through the Tor hidden service.
func (registry *Registry) RecordTorRequest() { registry.torRequests.Inc() }

// HTTPMiddleware records all response outcomes and bounds method/path/status
// label values. Request query strings, client IPs, request IDs, and body values
// are never used as metric labels.
func (registry *Registry) HTTPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		started := time.Now()
		method := httpMethod(request.Method)
		path := registry.paths.normalize(request.URL.Path)
		requestBody := &countingReadCloser{ReadCloser: request.Body}
		if request.Body != nil {
			request.Body = requestBody
		}
		response := &responseRecorder{ResponseWriter: writer, status: http.StatusOK}
		registry.httpActive.Inc()
		defer func() {
			registry.httpActive.Dec()
			registry.httpRequests.WithLabelValues(method, path, httpStatus(response.status)).Inc()
			registry.httpDuration.WithLabelValues(method, path).Observe(time.Since(started).Seconds())
			requestSize := requestBody.bytes.Load()
			if request.ContentLength >= 0 {
				requestSize = request.ContentLength
			}
			registry.httpRequestSize.WithLabelValues(method, path).Observe(float64(requestSize))
			registry.httpResponseSize.WithLabelValues(method, path).Observe(float64(response.size.Load()))
		}()
		next.ServeHTTP(response, request)
	})
}

type countingReadCloser struct {
	io.ReadCloser
	bytes atomic.Int64
}

func (reader *countingReadCloser) Read(buffer []byte) (int, error) {
	read, err := reader.ReadCloser.Read(buffer)
	reader.bytes.Add(int64(read))
	return read, err
}

type responseRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
	size   atomic.Int64
}

func (writer *responseRecorder) Unwrap() http.ResponseWriter { return writer.ResponseWriter }

func (writer *responseRecorder) WriteHeader(status int) {
	if writer.wrote {
		return
	}
	writer.wrote, writer.status = true, status
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *responseRecorder) Write(data []byte) (int, error) {
	if !writer.wrote {
		writer.WriteHeader(http.StatusOK)
	}
	written, err := writer.ResponseWriter.Write(data)
	writer.size.Add(int64(written))
	return written, err
}

func (writer *responseRecorder) Flush() {
	if !writer.wrote {
		writer.WriteHeader(http.StatusOK)
	}
	if flusher, ok := writer.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (writer *responseRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := writer.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (writer *responseRecorder) Push(target string, options *http.PushOptions) error {
	if pusher, ok := writer.ResponseWriter.(http.Pusher); ok {
		return pusher.Push(target, options)
	}
	return http.ErrNotSupported
}

func (writer *responseRecorder) ReadFrom(reader io.Reader) (int64, error) {
	if !writer.wrote {
		writer.WriteHeader(http.StatusOK)
	}
	count, err := io.Copy(writer.ResponseWriter, reader)
	writer.size.Add(count)
	return count, err
}

func (limiter *pathLimiter) normalize(path string) string {
	path = strings.SplitN(path, "?", 2)[0]
	if path == "" || path[0] != '/' {
		return "other"
	}
	for _, pattern := range metricRoutePatterns {
		if routeMatches(path, pattern) {
			return pattern
		}
	}
	return "other"
}

func routeMatches(path, pattern string) bool {
	pathParts, patternParts := strings.Split(strings.Trim(path, "/"), "/"), strings.Split(strings.Trim(pattern, "/"), "/")
	if len(pathParts) != len(patternParts) {
		return path == "/" && pattern == "/"
	}
	for index, expected := range patternParts {
		if expected != ":id" && expected != pathParts[index] {
			return false
		}
		if expected == ":id" && pathParts[index] == "" {
			return false
		}
	}
	return true
}

var metricRoutePatterns = []string{
	"/", "/generate", "/search", "/words", "/random", "/count", "/count.txt", "/letters", "/letters.txt",
	"/server/about", "/server/help", "/server/help/mcp", "/server/privacy", "/server/terms", "/server/contact", "/server/consent", "/server/ccpa", "/server/dpo",
	"/server/security", "/server/security/policy", "/server/security/thanks", "/server/security/report/:id", "/server/preferences", "/server/preferences/tokens", "/server/preferences/sync",
	"/server/docs/swagger", "/server/docs/graphql", "/server/healthz", "/server/healthz.txt", "/api/healthz", "/api/swagger", "/api/graphql", "/api/autodiscover", "/api/mcp", "/mcp",
	"/api/v1", "/api/v1/", "/api/v1/words", "/api/v1/words/random", "/api/v1/words/:id", "/api/v1/search", "/api/v1/count", "/api/v1/letters",
	"/api/v1/server/healthz", "/api/v1/server/healthz.txt", "/api/v1/server/about", "/api/v1/server/help", "/api/v1/server/help/mcp", "/api/v1/server/privacy", "/api/v1/server/terms", "/api/v1/server/contact", "/api/v1/server/dpo", "/api/v1/server/security", "/api/v1/server/mcp",
	"/api/v1/server/preferences", "/api/v1/server/preferences/tokens", "/api/v1/server/preferences/tokens/primary", "/api/v1/server/preferences/tokens/primary/reveal", "/api/v1/server/preferences/tokens/primary/rotate", "/api/v1/server/preferences/tokens/:id", "/api/v1/server/preferences/tokens/:id/reveal", "/api/v1/server/preferences/tokens/:id/rotate",
	"/api/v1/server/preferences/sync", "/api/v1/server/preferences/sync/import", "/api/v1/server/graphql", "/api/v1/server/swagger", "/api/v1/server/auth/check",
	"/server/metrics", "/server/metrics/prometheus", "/server/metrics/grafana", "/metrics", "/metrics/prometheus", "/metrics/grafana",
	"/static/:id", "/locales/:id", "/.well-known/security.txt", "/.well-known/pgp-key.asc", "/.well-known/llms.txt", "/llms.txt", "/robots.txt", "/sitemap.xml", "/feed.xml", "/rss.xml", "/manifest.json", "/sw.js",
}

func httpMethod(method string) string {
	method = strings.ToUpper(method)
	return boundedValue(method, "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD")
}

func httpStatus(status int) string {
	if status < 100 || status > 599 {
		return "other"
	}
	return strconv.Itoa(status)
}

func boundedValue(value string, allowed ...string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, candidate := range allowed {
		if value == strings.ToLower(candidate) {
			return candidate
		}
	}
	return "other"
}

func schedulerTask(task string) string {
	return boundedValue(task, "healthcheck_self", "disk_check", "database_check", "geoip_update", "blocklist_update", "cve_update", "keyserver_retry", "ssl_renewal", "update_check", "token_cleanup", "security_cleanup", "backup_daily", "backup_hourly", "log_rotation", "tor_health")
}

func cacheName(name string) string {
	return boundedValue(name, "blocklist", "geoip", "rate_limit", "tokens", "trusted_proxy_dns")
}

func boolGauge(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

func classifyDBError(err error) string {
	if err == nil {
		return "other"
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "connection"):
		return "connection"
	case strings.Contains(message, "deadline"), strings.Contains(message, "timeout"):
		return "timeout"
	case strings.Contains(message, "constraint"):
		return "constraint"
	case strings.Contains(message, "unique"), strings.Contains(message, "duplicate"):
		return "duplicate"
	default:
		return "other"
	}
}
