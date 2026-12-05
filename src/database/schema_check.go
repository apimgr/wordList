package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

type schemaQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func validateSchema(ctx context.Context, query schemaQueryer, store *Store) error {
	for _, statement := range createStatements {
		table, expected, ok := createTableColumns(statement)
		if !ok {
			return fmt.Errorf("cannot validate a database schema statement")
		}
		rows, err := query.QueryContext(ctx, "PRAGMA table_info("+table+")")
		if err != nil {
			return fmt.Errorf("inspect database schema table: %w", err)
		}
		actual := make(map[string]struct{}, len(expected))
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, kind string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read database schema table: %w", err)
			}
			actual[name] = struct{}{}
		}
		rowsErr := rows.Err()
		closeErr := rows.Close()
		if rowsErr != nil {
			return fmt.Errorf("read database schema table: %w", rowsErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close database schema table: %w", closeErr)
		}
		anomaly := &IntegrityAnomaly{Check: "schema_check", Table: table}
		for _, column := range expected {
			if _, exists := actual[column]; !exists {
				anomaly.Count++
			}
		}
		if anomaly.Count > 0 {
			store.setIntegrityDetail(anomaly)
			return anomaly
		}
	}
	return nil
}

func createTableColumns(statement string) (string, []string, bool) {
	const prefix = "CREATE TABLE IF NOT EXISTS "
	if !strings.HasPrefix(strings.ToUpper(statement), prefix) {
		return "", nil, false
	}
	open := strings.IndexByte(statement, '(')
	if open < len(prefix) || len(statement) < open+2 || statement[len(statement)-1] != ')' {
		return "", nil, false
	}
	table := strings.TrimSpace(statement[len(prefix):open])
	if table == "" || strings.ContainsAny(table, " \t\r\n()\"`") {
		return "", nil, false
	}
	parts, ok := splitSchemaColumns(statement[open+1 : len(statement)-1])
	if !ok {
		return "", nil, false
	}
	columns := make([]string, 0, len(parts))
	for _, part := range parts {
		fields := strings.Fields(strings.TrimSpace(part))
		if len(fields) == 0 {
			return "", nil, false
		}
		name := strings.Trim(fields[0], "\"`[]")
		switch strings.ToUpper(name) {
		case "PRIMARY", "UNIQUE", "CHECK", "CONSTRAINT", "FOREIGN":
			continue
		}
		columns = append(columns, name)
	}
	return table, columns, len(columns) > 0
}

func splitSchemaColumns(schema string) ([]string, bool) {
	var parts []string
	start, depth := 0, 0
	var quote byte
	for index := 0; index < len(schema); index++ {
		current := schema[index]
		if quote != 0 {
			if quote == ']' {
				if current == ']' {
					quote = 0
				}
				continue
			}
			if current == quote {
				if index+1 < len(schema) && schema[index+1] == quote {
					index++
					continue
				}
				quote = 0
			}
			continue
		}
		switch current {
		case '\'', '"', '`':
			quote = current
		case '[':
			quote = ']'
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, false
			}
		case ',':
			if depth == 0 {
				parts = append(parts, schema[start:index])
				start = index + 1
			}
		}
	}
	if quote != 0 || depth != 0 {
		return nil, false
	}
	return append(parts, schema[start:]), true
}
