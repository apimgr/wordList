package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	modernsqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const databaseIntegrityTimeout = 5 * time.Second
const databaseIntegrityResultLimit = 100

var ErrIntegrityAnomaly = errors.New("database integrity anomaly is active")

// IntegrityAnomaly describes a database integrity violation without row values.
type IntegrityAnomaly struct {
	Check  string
	Table  string
	Parent string
	Count  int
}

func (anomaly *IntegrityAnomaly) Error() string {
	if anomaly == nil {
		return "database integrity anomaly"
	}
	return fmt.Sprintf("database integrity check %s reported at least %d violation(s)", anomaly.Check, anomaly.Count)
}

// SetIntegrityAnomaly prevents Store.Write from mutating a database with a
// reported integrity violation.
func (s *Store) SetIntegrityAnomaly(active bool) {
	if s != nil {
		s.integrityAnomaly.Store(active)
		if !active {
			s.integrityMu.Lock()
			s.integrityDetail = nil
			s.integrityMu.Unlock()
		}
	}
}

func (s *Store) setIntegrityDetail(anomaly *IntegrityAnomaly) {
	if s == nil || anomaly == nil {
		return
	}
	copy := *anomaly
	s.integrityMu.Lock()
	s.integrityDetail = &copy
	s.integrityMu.Unlock()
	s.integrityAnomaly.Store(true)
}

func (s *Store) CurrentIntegrityAnomaly() *IntegrityAnomaly {
	if s == nil || !s.integrityAnomaly.Load() {
		return nil
	}
	s.integrityMu.RLock()
	defer s.integrityMu.RUnlock()
	if s.integrityDetail == nil {
		return &IntegrityAnomaly{Check: "integrity_check", Count: 1}
	}
	copy := *s.integrityDetail
	return &copy
}

func (s *Store) SetIntegrityAnomalyHandler(handler func()) {
	if s == nil {
		return
	}
	s.integrityHandlerMu.Lock()
	s.integrityHandler = handler
	s.integrityHandlerMu.Unlock()
}

func (s *Store) notifyIntegrityAnomaly() {
	s.integrityHandlerMu.RLock()
	handler := s.integrityHandler
	s.integrityHandlerMu.RUnlock()
	if handler != nil {
		go handler()
	}
}

func sqliteIntegrityAnomaly(err error) *IntegrityAnomaly {
	var sqliteErr *modernsqlite.Error
	if !errors.As(err, &sqliteErr) {
		return nil
	}
	check := sqliteIntegrityCheck(sqliteErr.Code())
	if check == "" {
		return nil
	}
	return &IntegrityAnomaly{Check: check, Count: 1}
}

func sqliteIntegrityCheck(code int) string {
	switch code & 0xff {
	case sqlite3.SQLITE_CORRUPT:
		return "sqlite_corrupt"
	case sqlite3.SQLITE_NOTADB:
		return "sqlite_notadb"
	case sqlite3.SQLITE_IOERR:
		return "sqlite_ioerr"
	}
	return ""
}

// CheckIntegrity runs bounded integrity and foreign-key checks on the active
// database handle while excluding application writes.
func (s *Store) CheckIntegrity(ctx context.Context) error {
	if s == nil || s.writeDB == nil {
		return errors.New("database integrity check is unavailable")
	}
	if ctx == nil {
		return errors.New("database integrity check requires a context")
	}
	// Vendor integrity scans are not portable SQL; remote engines enforce their own storage and foreign-key checks.
	if s.remote {
		return nil
	}
	checkCtx, cancel := context.WithTimeout(ctx, databaseIntegrityTimeout)
	defer cancel()
	if err := lockStoreWrite(checkCtx, &s.writeMu); err != nil {
		return fmt.Errorf("wait to run database integrity check: %w", err)
	}
	defer s.writeMu.Unlock()

	anomaly := &IntegrityAnomaly{}
	integrityRows, err := s.writeDB.QueryContext(checkCtx, fmt.Sprintf("PRAGMA integrity_check(%d)", databaseIntegrityResultLimit))
	if err != nil {
		return fmt.Errorf("run database integrity check: %w", err)
	}
	for integrityRows.Next() {
		var result string
		if err := integrityRows.Scan(&result); err != nil {
			_ = integrityRows.Close()
			return fmt.Errorf("read database integrity check result: %w", err)
		}
		if result != "ok" {
			anomaly.Check = "integrity_check"
			anomaly.Count++
			s.setIntegrityDetail(anomaly)
		}
	}
	integrityErr := integrityRows.Err()
	closeErr := integrityRows.Close()
	if integrityErr != nil {
		return fmt.Errorf("read database integrity check: %w", integrityErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close database integrity check: %w", closeErr)
	}

	foreignRows, err := s.writeDB.QueryContext(checkCtx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("run database foreign-key check: %w", err)
	}
	if foreignRows.Next() {
		var table string
		var rowID, parent, constraintIndex sql.NullString
		if err := foreignRows.Scan(&table, &rowID, &parent, &constraintIndex); err != nil {
			_ = foreignRows.Close()
			return fmt.Errorf("read database foreign-key check result: %w", err)
		}
		if anomaly.Check == "" {
			anomaly.Check = "foreign_key_check"
		}
		anomaly.Table = table
		anomaly.Parent = parent.String
		anomaly.Count++
		s.setIntegrityDetail(anomaly)
	}
	foreignErr := foreignRows.Err()
	foreignCloseErr := foreignRows.Close()
	if foreignErr != nil {
		return fmt.Errorf("read database foreign-key check: %w", foreignErr)
	}
	if foreignCloseErr != nil {
		return fmt.Errorf("close database foreign-key check: %w", foreignCloseErr)
	}
	if anomaly.Count > 0 {
		s.setIntegrityDetail(anomaly)
		return anomaly
	}
	s.SetIntegrityAnomaly(false)
	return nil
}

func lockStoreWrite(ctx context.Context, mutex *sync.Mutex) error {
	interval := time.NewTicker(5 * time.Millisecond)
	defer interval.Stop()
	for {
		if mutex.TryLock() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-interval.C:
		}
	}
}
