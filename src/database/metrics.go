package database

import (
	"time"
)

// MetricsObserver is implemented by the process metrics registry.
type MetricsObserver interface {
	ObserveDBQuery(operation, table string, duration time.Duration, err error)
	SetDBConnections(open, inUse int)
	RecordDBBusy()
	ObserveDBWriteWait(duration time.Duration)
}

// SetMetricsObserver attaches the process metrics registry to this store.
// The store remains usable with nil, which keeps package tests and tools that
// open a database independently from the server free of global state.
func (store *Store) SetMetricsObserver(observer MetricsObserver) {
	if store == nil {
		return
	}
	store.metricsMu.Lock()
	store.metrics = observer
	store.metricsMu.Unlock()
	store.updateConnectionMetrics()
}

func (store *Store) metricsObserver() MetricsObserver {
	if store == nil {
		return nil
	}
	store.metricsMu.RLock()
	defer store.metricsMu.RUnlock()
	return store.metrics
}

func (store *Store) observeDBQuery(operation, table string, duration time.Duration, err error) {
	if observer := store.metricsObserver(); observer != nil {
		observer.ObserveDBQuery(operation, table, duration, err)
	}
}

func (store *Store) updateConnectionMetrics() {
	if store == nil || store.writeDB == nil || store.readDB == nil {
		return
	}
	observer := store.metricsObserver()
	if observer == nil {
		return
	}
	writeStats, readStats := store.writeDB.Stats(), store.readDB.Stats()
	observer.SetDBConnections(writeStats.OpenConnections+readStats.OpenConnections, writeStats.InUse+readStats.InUse)
}

func (store *Store) recordBusy() {
	if observer := store.metricsObserver(); observer != nil {
		observer.RecordDBBusy()
	}
}

func (store *Store) observeWriteWait(duration time.Duration) {
	if observer := store.metricsObserver(); observer != nil {
		observer.ObserveDBWriteWait(duration)
	}
}
