package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/mode"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/tursodatabase/libsql-client-go/libsql"
	"modernc.org/sqlite"
)

var (
	sqlOperationPattern = regexp.MustCompile(`(?i)^\s*(SELECT|INSERT|UPDATE|DELETE)\b`)
	sqlTablePattern     = regexp.MustCompile(`(?i)\b(?:FROM|INTO|UPDATE)\s+["'` + "`" + `]?([a-z_][a-z0-9_]*)`)
)

type observedSQLiteDriver struct {
	base     driver.Driver
	observer func(string, string, time.Duration, error)
}

type mutationCapture func(driver.Conn, string, []driver.NamedValue, driver.Result, error, bool)

func openObservedSQLite(dsn string, observer func(string, string, time.Duration, error), captures ...mutationCapture) (*sql.DB, error) {
	var capture mutationCapture
	if len(captures) > 0 {
		capture = captures[0]
	}
	return sql.OpenDB(observedSQLiteConnector{base: &sqlite.Driver{}, dsn: dsn, observer: observer, capture: capture}), nil
}

func openObservedRemote(driverName, dsn string, readers int, observer func(string, string, time.Duration, error), captures ...mutationCapture) (*sql.DB, *sql.DB, error) {
	var base driver.Driver
	switch driverName {
	case "pgx":
		base = stdlib.GetDefaultDriver()
	case "mysql":
		base = &mysql.MySQLDriver{}
	case "sqlserver":
		base = &mssql.Driver{}
	default:
		return nil, nil, fmt.Errorf("unsupported remote database driver %q", driverName)
	}
	if base == nil {
		return nil, nil, fmt.Errorf("database driver %q is unavailable", driverName)
	}
	var capture mutationCapture
	if len(captures) > 0 {
		capture = captures[0]
	}
	rewrite := func(query string) string {
		return rewriteRemoteQuery(query, driverName)
	}
	writeDB := sql.OpenDB(observedSQLiteConnector{base: base, dsn: dsn, observer: observer, rewrite: rewrite, capture: capture})
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	readDB := sql.OpenDB(observedSQLiteConnector{base: base, dsn: dsn, observer: observer, rewrite: rewrite})
	if readers < 1 {
		readers = 25
	}
	readDB.SetMaxOpenConns(readers)
	readDB.SetMaxIdleConns(min(readers, 5))
	readDB.SetConnMaxIdleTime(time.Minute)
	return writeDB, readDB, nil
}

func openObservedLibSQL(endpoint, token string, readers int, observer func(string, string, time.Duration, error), captures ...mutationCapture) (*sql.DB, *sql.DB, error) {
	options := []libsql.Option{}
	if token != "" {
		options = append(options, libsql.WithAuthToken(token))
	}
	base, err := libsql.NewConnector(endpoint, options...)
	if err != nil {
		return nil, nil, err
	}
	var capture mutationCapture
	if len(captures) > 0 {
		capture = captures[0]
	}
	writeConnector := observedSQLiteConnector{underlying: base, base: base.Driver(), observer: observer, rewrite: mapServerIdentifiers, capture: capture}
	readConnector := observedSQLiteConnector{underlying: base, base: base.Driver(), observer: observer, rewrite: mapServerIdentifiers}
	writeDB := sql.OpenDB(writeConnector)
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	readDB := sql.OpenDB(readConnector)
	if readers < 1 {
		readers = 25
	}
	readDB.SetMaxOpenConns(readers)
	readDB.SetMaxIdleConns(min(readers, 5))
	readDB.SetConnMaxIdleTime(time.Minute)
	return writeDB, readDB, nil
}

type observedSQLiteConnector struct {
	base       driver.Driver
	underlying driver.Connector
	dsn        string
	observer   func(string, string, time.Duration, error)
	rewrite    func(string) string
	capture    mutationCapture
}

func (connector observedSQLiteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	var connection driver.Conn
	var err error
	if connector.underlying != nil {
		connection, err = connector.underlying.Connect(ctx)
	} else {
		connection, err = connector.base.Open(connector.dsn)
	}
	if err != nil {
		return nil, err
	}
	return observedSQLiteConn{Conn: connection, observer: connector.observer, rewrite: connector.rewrite, capture: connector.capture}, nil
}

func (connector observedSQLiteConnector) Driver() driver.Driver {
	return observedSQLiteDriver{base: connector.base, observer: connector.observer}
}

func (d observedSQLiteDriver) Open(name string) (driver.Conn, error) {
	connection, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return observedSQLiteConn{Conn: connection, observer: d.observer}, nil
}

type observedSQLiteConn struct {
	driver.Conn
	observer func(string, string, time.Duration, error)
	rewrite  func(string) string
	capture  mutationCapture
}

func (c observedSQLiteConn) rewriteQuery(query string) string {
	if c.rewrite != nil {
		return c.rewrite(query)
	}
	return query
}

func (c observedSQLiteConn) Prepare(query string) (driver.Stmt, error) {
	query = c.rewriteQuery(query)
	statement, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return observedSQLiteStmt{Stmt: statement, query: query, observer: c.observer, conn: c.Conn, capture: c.capture}, nil
}

func (c observedSQLiteConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	query = c.rewriteQuery(query)
	var statement driver.Stmt
	var err error
	if preparer, ok := c.Conn.(driver.ConnPrepareContext); ok {
		statement, err = preparer.PrepareContext(ctx, query)
	} else {
		statement, err = c.Conn.Prepare(query)
	}
	if err != nil {
		return nil, err
	}
	return observedSQLiteStmt{Stmt: statement, query: query, observer: c.observer, conn: c.Conn, capture: c.capture}, nil
}

func (c observedSQLiteConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	if beginner, ok := c.Conn.(driver.ConnBeginTx); ok {
		return beginner.BeginTx(ctx, options)
	}
	if options.Isolation != driver.IsolationLevel(0) || options.ReadOnly {
		return nil, driver.ErrSkip
	}
	// The driver.Conn contract requires Begin as the compatibility fallback when its implementation lacks ConnBeginTx.
	//lint:ignore SA1019 Required fallback for drivers that expose only the legacy connection interface.
	return c.Conn.Begin() //nolint:staticcheck
}

func (c observedSQLiteConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	query = c.rewriteQuery(query)
	executor, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if c.capture != nil {
		c.capture(c.Conn, query, args, nil, nil, true)
	}
	started := time.Now()
	result, err := executor.ExecContext(ctx, query, args)
	if c.capture != nil && err != driver.ErrSkip {
		c.capture(c.Conn, query, args, result, err, false)
	}
	if err != driver.ErrSkip {
		c.observe(query, started, err)
	}
	return result, err
}

func (c observedSQLiteConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	query = c.rewriteQuery(query)
	querier, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := querier.QueryContext(ctx, query, args)
	if err != driver.ErrSkip {
		if err != nil {
			c.observe(query, started, err)
		} else {
			rows = &observedSQLiteResultRows{Rows: rows, observe: c.observation(query, started)}
		}
	}
	return rows, err
}

func (c observedSQLiteConn) Exec(query string, args []driver.Value) (driver.Result, error) {
	query = c.rewriteQuery(query)
	//lint:ignore SA1019 Required instrumentation fallback for legacy driver connections.
	executor, ok := c.Conn.(driver.Execer) //nolint:staticcheck
	if !ok {
		return nil, driver.ErrSkip
	}
	namedArgs := namedDriverValues(args)
	if c.capture != nil {
		c.capture(c.Conn, query, namedArgs, nil, nil, true)
	}
	started := time.Now()
	result, err := executor.Exec(query, args)
	if c.capture != nil && err != driver.ErrSkip {
		c.capture(c.Conn, query, namedArgs, result, err, false)
	}
	if err != driver.ErrSkip {
		c.observe(query, started, err)
	}
	return result, err
}

func namedDriverValues(values []driver.Value) []driver.NamedValue {
	result := make([]driver.NamedValue, len(values))
	for index, value := range values {
		result[index] = driver.NamedValue{Ordinal: index + 1, Value: value}
	}
	return result
}

func (c observedSQLiteConn) Query(query string, args []driver.Value) (driver.Rows, error) {
	query = c.rewriteQuery(query)
	//lint:ignore SA1019 Required instrumentation fallback for legacy driver connections.
	querier, ok := c.Conn.(driver.Queryer) //nolint:staticcheck
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := querier.Query(query, args)
	if err != driver.ErrSkip {
		if err != nil {
			c.observe(query, started, err)
		} else {
			rows = &observedSQLiteResultRows{Rows: rows, observe: c.observation(query, started)}
		}
	}
	return rows, err
}

func (c observedSQLiteConn) observe(query string, started time.Time, err error) {
	if mode.DebugQueriesEnabled() {
		logDBQuery(query, time.Since(started), err)
	}
	if c.observer == nil {
		return
	}
	operation, table := sqlMetricLabels(query)
	if operation != "" {
		c.observer(operation, table, time.Since(started), err)
	}
}

func (c observedSQLiteConn) observation(query string, started time.Time) func(error, int64) {
	operation, table := sqlMetricLabels(query)
	if (c.observer == nil && !mode.DebugQueriesEnabled()) || operation == "" {
		return nil
	}
	return func(err error, rowCount int64) {
		duration := time.Since(started)
		if mode.DebugQueriesEnabled() {
			logDBQuery(query, duration, err, rowCount)
		}
		if c.observer != nil {
			c.observer(operation, table, duration, err)
		}
	}
}

func logDBQuery(query string, duration time.Duration, err error, rowCounts ...int64) {
	attributes := []any{"query", query, "duration_ms", duration.Milliseconds()}
	if len(rowCounts) > 0 {
		attributes = append(attributes, "rows", rowCounts[0])
	}
	if err != nil {
		attributes = append(attributes, "error_type", fmt.Sprintf("%T", err))
		slog.Debug("db query failed", attributes...)
		return
	}
	slog.Debug("db query", attributes...)
}

type observedSQLiteStmt struct {
	driver.Stmt
	query    string
	observer func(string, string, time.Duration, error)
	conn     driver.Conn
	capture  mutationCapture
}

func (s observedSQLiteStmt) Exec(args []driver.Value) (driver.Result, error) {
	started := time.Now()
	namedArgs := namedDriverValues(args)
	if s.capture != nil {
		s.capture(s.conn, s.query, namedArgs, nil, nil, true)
	}
	//lint:ignore SA1019 Required instrumentation fallback for legacy statements.
	result, err := s.Stmt.Exec(args) //nolint:staticcheck
	if s.capture != nil {
		s.capture(s.conn, s.query, namedArgs, result, err, false)
	}
	s.observe(started, err)
	return result, err
}

func (s observedSQLiteStmt) Query(args []driver.Value) (driver.Rows, error) {
	started := time.Now()
	//lint:ignore SA1019 Required instrumentation fallback for legacy statements.
	rows, err := s.Stmt.Query(args) //nolint:staticcheck
	if err != nil {
		s.observe(started, err)
	} else {
		rows = &observedSQLiteResultRows{Rows: rows, observe: s.observation(started)}
	}
	return rows, err
}

func (s observedSQLiteStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	executor, ok := s.Stmt.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	if s.capture != nil {
		s.capture(s.conn, s.query, args, nil, nil, true)
	}
	result, err := executor.ExecContext(ctx, args)
	if s.capture != nil && err != driver.ErrSkip {
		s.capture(s.conn, s.query, args, result, err, false)
	}
	if err != driver.ErrSkip {
		s.observe(started, err)
	}
	return result, err
}

func (s observedSQLiteStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	querier, ok := s.Stmt.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := querier.QueryContext(ctx, args)
	if err != driver.ErrSkip {
		if err != nil {
			s.observe(started, err)
		} else {
			rows = &observedSQLiteResultRows{Rows: rows, observe: s.observation(started)}
		}
	}
	return rows, err
}

func (s observedSQLiteStmt) observe(started time.Time, err error) {
	operation, table := sqlMetricLabels(s.query)
	if operation == "" {
		return
	}
	duration := time.Since(started)
	if mode.DebugQueriesEnabled() {
		logDBQuery(s.query, duration, err)
	}
	if s.observer != nil {
		s.observer(operation, table, duration, err)
	}
}

func (s observedSQLiteStmt) observation(started time.Time) func(error, int64) {
	operation, table := sqlMetricLabels(s.query)
	if (s.observer == nil && !mode.DebugQueriesEnabled()) || operation == "" {
		return nil
	}
	return func(err error, rowCount int64) {
		duration := time.Since(started)
		if mode.DebugQueriesEnabled() {
			logDBQuery(s.query, duration, err, rowCount)
		}
		if s.observer != nil {
			s.observer(operation, table, duration, err)
		}
	}
}

type observedSQLiteResultRows struct {
	driver.Rows
	observe  func(error, int64)
	queryErr error
	rowCount int64
	once     sync.Once
}

func (rows *observedSQLiteResultRows) Next(destination []driver.Value) error {
	err := rows.Rows.Next(destination)
	if err != nil && err != io.EOF {
		rows.queryErr = err
	} else if err == nil {
		rows.rowCount++
	}
	return err
}

func (rows *observedSQLiteResultRows) Close() error {
	err := rows.Rows.Close()
	if rows.queryErr != nil {
		err = rows.queryErr
	}
	rows.once.Do(func() {
		if rows.observe != nil {
			rows.observe(err, rows.rowCount)
		}
	})
	return err
}

func sqlMetricLabels(query string) (string, string) {
	operationMatch := sqlOperationPattern.FindStringSubmatch(query)
	if len(operationMatch) != 2 {
		return "", ""
	}
	operation := strings.ToLower(operationMatch[1])
	table := "other"
	if tableMatch := sqlTablePattern.FindStringSubmatch(query); len(tableMatch) == 2 {
		table = strings.ToLower(tableMatch[1])
	}
	return operation, table
}
