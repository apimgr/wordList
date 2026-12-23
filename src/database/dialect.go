package database

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// OpenRemote opens a PostgreSQL, MySQL/MariaDB, or MSSQL server database.
func OpenRemote(driverName, dsn string, readers int) (*Store, error) {
	store, err := OpenRemoteDeferred(driverName, dsn, readers)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := store.Probe(ctx); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("remote database ping failed: %w", err)
	}
	return store, nil
}

// OpenRemoteDeferred leaves a failed initial connectivity probe for the caller
// to resolve after attaching its local SQLite mirror.
func OpenRemoteDeferred(driverName, dsn string, readers int) (*Store, error) {
	driverName = strings.ToLower(strings.TrimSpace(driverName))
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("remote database connection URL is required")
	}
	if driverName != "pgx" && driverName != "mysql" && driverName != "sqlserver" {
		return nil, fmt.Errorf("unsupported remote database driver %q", driverName)
	}
	if driverName == "mysql" {
		var err error
		dsn, err = mysqlDSN(dsn)
		if err != nil {
			return nil, err
		}
	}
	store := &Store{tokenLookupEnabled: true, remote: true, dialect: driverName}
	observer := func(operation, table string, duration time.Duration, queryErr error) {
		store.observeDBQuery(operation, table, duration, queryErr)
		store.updateConnectionMetrics()
	}
	writeDB, readDB, err := openObservedRemote(driverName, dsn, readers, observer)
	if err != nil {
		return nil, err
	}
	store.writeDB, store.readDB = writeDB, readDB
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := writeDB.PingContext(ctx); err != nil {
		return store, nil
	}
	if err := store.EnsureSchema(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

func mysqlDSN(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (parsed.Scheme != "mysql" && parsed.Scheme != "mariadb") || parsed.User == nil {
		return "", errors.New("MySQL URL must include mysql://user@host/database")
	}
	socket := parsed.Query().Get("socket")
	if parsed.Host == "" && !strings.HasPrefix(socket, "/") {
		return "", errors.New("MySQL URL must include a host or absolute Unix socket")
	}
	config := mysql.NewConfig()
	config.User = parsed.User.Username()
	config.Passwd, _ = parsed.User.Password()
	config.Net = "tcp"
	config.Addr = parsed.Host
	if socket != "" {
		if !strings.HasPrefix(socket, "/") {
			return "", errors.New("MySQL Unix socket path must be absolute")
		}
		config.Net = "unix"
		config.Addr = socket
	}
	config.DBName = strings.TrimPrefix(parsed.EscapedPath(), "/")
	if decoded, err := url.PathUnescape(config.DBName); err == nil {
		config.DBName = decoded
	}
	config.ParseTime = true
	for key, values := range parsed.Query() {
		if len(values) > 0 {
			value := values[len(values)-1]
			switch strings.ToLower(key) {
			case "socket":
				if !strings.HasPrefix(value, "/") {
					return "", errors.New("MySQL Unix socket path must be absolute")
				}
				config.Net = "unix"
				config.Addr = value
			case "ssl":
				if strings.EqualFold(value, "optional") {
					config.TLSConfig = "preferred"
				} else {
					config.TLSConfig = value
				}
			case "tls":
				config.TLSConfig = value
			default:
				config.Params[key] = value
			}
		}
	}
	return config.FormatDSN(), nil
}

func rewriteRemoteQuery(query, driverName string) string {
	query = mapServerIdentifiers(query)
	if match := remoteTableInfo.FindStringSubmatch(query); len(match) == 2 {
		table := strings.Trim(match[1], "\"`[]")
		return remoteTableInfoQuery(table, driverName)
	}
	query = rewriteDDL(query, driverName)
	switch driverName {
	case "mysql":
		query = rewriteMySQLUpsert(query)
		query = strings.ReplaceAll(query, "MAX(srv_ip_blocks.expires_at,VALUES(expires_at))", "GREATEST(srv_ip_blocks.expires_at,VALUES(expires_at))")
		if strings.Contains(query, "srv_rate_limits") {
			query = rewriteKeyIdentifier(query, '`')
		}
	case "sqlserver":
		query = rewriteSQLServerUpsert(query)
		query = rewriteSQLServerIgnoreInsert(query)
		query = rewriteSQLServerFunctions(query)
		query = qualifySQLServerTables(query)
	case "pgx":
		query = rewritePostgresIgnoreInsert(query)
	}
	if driverName != "pgx" && driverName != "sqlserver" {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 8)
	argument := 0
	for index := 0; index < len(query); index++ {
		current := query[index]
		if current == '\'' || current == '"' || current == '`' {
			end := quotedSQLTokenEnd(query, index, current)
			out.WriteString(query[index:end])
			index = end - 1
			continue
		}
		if current == '-' && index+1 < len(query) && query[index+1] == '-' {
			end := index + 2
			for end < len(query) && query[end] != '\n' {
				end++
			}
			out.WriteString(query[index:end])
			index = end - 1
			continue
		}
		if current == '/' && index+1 < len(query) && query[index+1] == '*' {
			end := index + 2
			for end+1 < len(query) && (query[end] != '*' || query[end+1] != '/') {
				end++
			}
			if end+1 < len(query) {
				end += 2
			} else {
				end = len(query)
			}
			out.WriteString(query[index:end])
			index = end - 1
			continue
		}
		if current == '?' {
			argument++
			if driverName == "pgx" {
				out.WriteByte('$')
				out.WriteString(itoa(argument))
			} else {
				out.WriteString("@p")
				out.WriteString(itoa(argument))
			}
			continue
		}
		out.WriteByte(current)
	}
	return out.String()
}

var sqlServerTableReference = regexp.MustCompile(`(?i)\b(FROM|JOIN|INTO|UPDATE|MERGE|REFERENCES|ALTER\s+TABLE|ON)\s+(srv_[a-z_][a-z0-9_]*)\b`)

func qualifySQLServerTables(query string) string {
	return sqlServerTableReference.ReplaceAllString(query, "$1 dbo.$2")
}

func rewriteSQLServerFunctions(query string) string {
	query = rewriteSQLFunctionNames(query)
	if strings.Contains(query, "srv_rate_limits") {
		query = rewriteSQLServerKeyIdentifier(query)
	}
	query = strings.ReplaceAll(query, "MAX(srv_ip_blocks.expires_at,source.expires_at)", "CASE WHEN target.expires_at>source.expires_at THEN target.expires_at ELSE source.expires_at END")
	return query
}

func rewriteSQLServerKeyIdentifier(query string) string {
	return rewriteKeyIdentifier(query, '[')
}

func rewriteKeyIdentifier(query string, quote byte) string {
	var out strings.Builder
	previousWord := ""
	for index := 0; index < len(query); {
		current := query[index]
		if current == '\'' || current == '"' || current == '`' {
			end := quotedSQLTokenEnd(query, index, current)
			out.WriteString(query[index:end])
			index = end
			continue
		}
		if isSQLIdentifierStart(current) {
			end := index + 1
			for end < len(query) && isSQLIdentifierPart(query[end]) {
				end++
			}
			word := query[index:end]
			if strings.EqualFold(word, "key") && !strings.EqualFold(previousWord, "primary") && !strings.EqualFold(previousWord, "foreign") {
				if quote == '[' {
					out.WriteString("[key]")
				} else {
					out.WriteString("`key`")
				}
			} else {
				out.WriteString(word)
			}
			previousWord = word
			index = end
			continue
		}
		if current != ' ' && current != '\t' && current != '\r' && current != '\n' {
			if current != '.' {
				previousWord = ""
			}
		}
		out.WriteByte(current)
		index++
	}
	return out.String()
}

func rewriteSQLFunctionNames(query string) string {
	var out strings.Builder
	for index := 0; index < len(query); {
		current := query[index]
		if current == '\'' || current == '"' || current == '`' {
			end := quotedSQLTokenEnd(query, index, current)
			out.WriteString(query[index:end])
			index = end
			continue
		}
		if isSQLIdentifierStart(current) {
			end := index + 1
			for end < len(query) && isSQLIdentifierPart(query[end]) {
				end++
			}
			identifier := query[index:end]
			if end < len(query) && query[end] == '(' {
				switch strings.ToLower(identifier) {
				case "substr":
					identifier = "SUBSTRING"
				case "length":
					identifier = "LEN"
				}
			}
			out.WriteString(identifier)
			index = end
			continue
		}
		out.WriteByte(current)
		index++
	}
	return out.String()
}

var excludedColumn = regexp.MustCompile(`(?i)excluded\.([a-z_][a-z0-9_]*)`)
var mysqlDoNothing = regexp.MustCompile(`(?is)\s+ON\s+CONFLICT\s*\([^)]*\)\s+DO\s+NOTHING\s*$`)
var mysqlUpsert = regexp.MustCompile(`(?is)\s+ON\s+CONFLICT\s*\([^)]*\)\s+DO\s+UPDATE\s+SET\s+(.+?)\s*;?\s*$`)
var sqlServerUpsert = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)\s*VALUES\s*\(([^)]*)\)\s+ON\s+CONFLICT\s*\(([^)]*)\)\s+DO\s+UPDATE\s+SET\s+(.+?)\s*;?\s*$`)
var sqlServerIgnoreValues = regexp.MustCompile(`(?is)^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)\s*VALUES\s*\(([^)]*)\)\s*;?\s*$`)
var sqlServerDoNothing = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)\s*VALUES\s*\(([^)]*)\)\s+ON\s+CONFLICT\s+DO\s+NOTHING\s*;?\s*$`)
var sqlServerNonceInsert = regexp.MustCompile(`(?is)^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+srv_token_view_nonces\s*\(nonce,\s*expires_at\)\s*SELECT\s*(.+?)\s*WHERE\s*(.+?)\s*;?\s*$`)

func rewriteMySQLUpsert(query string) string {
	trimmed := strings.TrimSpace(query)
	if strings.HasPrefix(strings.ToUpper(trimmed), "INSERT OR IGNORE INTO ") {
		trimmed = "INSERT IGNORE INTO " + strings.TrimSpace(trimmed[len("INSERT OR IGNORE INTO "):])
	}
	if match := mysqlUpsert.FindStringSubmatch(trimmed); len(match) == 2 {
		assignments := excludedColumn.ReplaceAllStringFunc(match[1], func(value string) string {
			column := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(value), "excluded."))
			return "VALUES(" + column + ")"
		})
		trimmed = mysqlUpsert.ReplaceAllString(trimmed, " ON DUPLICATE KEY UPDATE "+assignments)
	} else if mysqlDoNothing.MatchString(trimmed) {
		trimmed = mysqlDoNothing.ReplaceAllString(trimmed, "")
		trimmed = strings.Replace(trimmed, "INSERT INTO ", "INSERT IGNORE INTO ", 1)
	} else if strings.HasSuffix(strings.ToUpper(trimmed), "ON CONFLICT DO NOTHING") {
		trimmed = strings.TrimSuffix(trimmed, "ON CONFLICT DO NOTHING")
		trimmed = strings.Replace(trimmed, "INSERT INTO ", "INSERT IGNORE INTO ", 1)
	}
	return trimmed
}

func rewritePostgresIgnoreInsert(query string) string {
	trimmed := strings.TrimSpace(query)
	if !strings.HasPrefix(strings.ToUpper(trimmed), "INSERT OR IGNORE INTO ") {
		return query
	}
	trimmed = "INSERT INTO " + strings.TrimSpace(trimmed[len("INSERT OR IGNORE INTO "):])
	if strings.HasSuffix(trimmed, ";") {
		return strings.TrimSuffix(trimmed, ";") + " ON CONFLICT DO NOTHING;"
	}
	return trimmed + " ON CONFLICT DO NOTHING"
}

func rewriteSQLServerUpsert(query string) string {
	match := sqlServerUpsert.FindStringSubmatch(strings.TrimSpace(query))
	if len(match) != 6 {
		return query
	}
	table := strings.TrimSpace(match[1])
	columns := splitSQLList(match[2])
	values := splitSQLList(match[3])
	keys := splitSQLList(match[4])
	if len(columns) == 0 || len(columns) != len(values) || len(keys) == 0 {
		return query
	}
	sourceValues := strings.Join(values, ",")
	sourceColumns := strings.Join(columns, ",")
	join := make([]string, 0, len(keys))
	for _, key := range keys {
		key = strings.TrimSpace(key)
		join = append(join, "target."+key+"=source."+key)
	}
	assignments := splitSQLList(match[5])
	for index, assignment := range assignments {
		assignments[index] = regexp.MustCompile(`(?i)excluded\.`).ReplaceAllString(assignment, "source.")
		assignments[index] = regexp.MustCompile(`(?i)([a-z_][a-z0-9_]*)\s*=`).ReplaceAllString(assignments[index], "target.$1=")
	}
	sourceInsertValues := make([]string, len(columns))
	for index, column := range columns {
		sourceInsertValues[index] = "source." + column
	}
	return "MERGE " + table + " WITH (HOLDLOCK) AS target USING (VALUES(" + sourceValues + ")) AS source (" + sourceColumns + ") ON " + strings.Join(join, " AND ") + " WHEN MATCHED THEN UPDATE SET " + strings.Join(assignments, ",") + " WHEN NOT MATCHED THEN INSERT (" + sourceColumns + ") VALUES (" + strings.Join(sourceInsertValues, ",") + ")"
}

func rewriteSQLServerIgnoreInsert(query string) string {
	if match := sqlServerNonceInsert.FindStringSubmatch(query); len(match) == 3 {
		return "INSERT INTO srv_token_view_nonces (nonce,expires_at) SELECT " + match[1] + " WHERE " + match[2] + " AND NOT EXISTS (SELECT 1 FROM srv_token_view_nonces WHERE nonce=@p1)"
	}
	match := sqlServerIgnoreValues.FindStringSubmatch(query)
	if len(match) != 4 {
		match = sqlServerDoNothing.FindStringSubmatch(query)
	}
	if len(match) != 4 {
		return query
	}
	table := strings.TrimSpace(match[1])
	logicalTable := strings.TrimPrefix(table, "srv_")
	key := map[string]string{"app_secrets": "name", "token_view_nonces": "nonce"}[logicalTable]
	if key == "" {
		return query
	}
	columns := splitSQLList(match[2])
	values := splitSQLList(match[3])
	if len(columns) == 0 || len(columns) != len(values) {
		return query
	}
	if key == "" {
		key = columns[0]
	}
	return "MERGE " + table + " WITH (HOLDLOCK) AS target USING (VALUES(" + strings.Join(values, ",") + ")) AS source (" + strings.Join(columns, ",") + ") ON target." + key + "=source." + key + " WHEN NOT MATCHED THEN INSERT (" + strings.Join(columns, ",") + ") VALUES (" + strings.Join(prefixSQLColumns(columns, "source."), ",") + ")"
}

func prefixSQLColumns(columns []string, prefix string) []string {
	result := make([]string, len(columns))
	for index, column := range columns {
		result[index] = prefix + column
	}
	return result
}

func splitSQLList(value string) []string {
	parts := make([]string, 0, strings.Count(value, ",")+1)
	start, depth := 0, 0
	var quote byte
	for index := 0; index < len(value); index++ {
		current := value[index]
		if quote != 0 {
			if current == quote {
				if index+1 < len(value) && value[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		switch current {
		case '\'', '"', '`':
			quote = current
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, value[start:index])
				start = index + 1
			}
		}
	}
	parts = append(parts, value[start:])
	for index := range parts {
		parts[index] = strings.TrimSpace(parts[index])
	}
	return parts
}

var createTablePattern = regexp.MustCompile(`(?is)^\s*CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s*(\(.*\))\s*;?\s*$`)
var createIndexPattern = regexp.MustCompile(`(?is)^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*)\s*(\(.*\))\s*;?\s*$`)
var renameColumnPattern = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+([a-z_][a-z0-9_]*)\s+RENAME\s+COLUMN\s+([a-z_][a-z0-9_]*)\s+TO\s+([a-z_][a-z0-9_]*)\s*;?\s*$`)

func rewriteDDL(query, driverName string) string {
	if driverName == "pgx" {
		query = strings.ReplaceAll(query, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
		query = strings.ReplaceAll(query, " BLOB ", " BYTEA ")
		query = strings.ReplaceAll(query, "strftime('%s','now')", "EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%dT%H:%M:%fZ','now')", "to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')")
		return query
	}
	if driverName == "mysql" {
		if strings.Contains(query, "idx_api_tokens_primary") {
			return "CREATE UNIQUE INDEX idx_api_tokens_primary ON srv_api_tokens(active_primary_owner_id)"
		}
		if strings.Contains(query, "idx_api_tokens_active") {
			return "CREATE INDEX idx_api_tokens_active ON srv_api_tokens(revoked_at)"
		}
		query = strings.ReplaceAll(query, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT PRIMARY KEY AUTO_INCREMENT")
		query = strings.ReplaceAll(query, "TEXT PRIMARY KEY", "VARCHAR(255) PRIMARY KEY")
		query = strings.ReplaceAll(query, "TEXT NOT NULL UNIQUE", "VARCHAR(255) NOT NULL UNIQUE")
		query = strings.ReplaceAll(query, "TEXT UNIQUE", "VARCHAR(255) UNIQUE")
		query = strings.ReplaceAll(query, "BLOB NOT NULL", "LONGBLOB NOT NULL")
		query = strings.ReplaceAll(query, "strftime('%s','now')", "UNIX_TIMESTAMP()")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%dT%H:%M:%fZ','now')", "DATE_FORMAT(UTC_TIMESTAMP(3),'%Y-%m-%dT%H:%i:%s.%fZ')")
		query = strings.ReplaceAll(query, "CREATE UNIQUE INDEX IF NOT EXISTS", "CREATE UNIQUE INDEX")
		query = strings.ReplaceAll(query, "CREATE INDEX IF NOT EXISTS", "CREATE INDEX")
		return query
	}
	if driverName != "sqlserver" {
		return query
	}
	if match := createTablePattern.FindStringSubmatch(query); len(match) == 3 {
		body := translateSQLServerTypes(match[2])
		return "IF OBJECT_ID(N'dbo." + match[1] + "', N'U') IS NULL CREATE TABLE dbo." + match[1] + " " + body
	}
	if match := createIndexPattern.FindStringSubmatch(query); len(match) == 5 {
		unique := strings.TrimSpace(match[1])
		return "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name=N'" + match[2] + "' AND object_id=OBJECT_ID(N'dbo." + match[3] + "')) CREATE " + unique + " INDEX " + match[2] + " ON dbo." + match[3] + " " + match[4]
	}
	query = strings.ReplaceAll(query, " ADD COLUMN ", " ADD ")
	if match := renameColumnPattern.FindStringSubmatch(query); len(match) == 4 {
		return "EXEC sp_rename N'dbo." + match[1] + "." + match[2] + "', N'" + match[3] + "', 'COLUMN'"
	}
	return translateSQLServerTypes(query)
}

func translateSQLServerTypes(query string) string {
	query = strings.ReplaceAll(query, "INTEGER PRIMARY KEY AUTOINCREMENT", "INT IDENTITY(1,1) PRIMARY KEY")
	query = strings.ReplaceAll(query, "TEXT PRIMARY KEY", "NVARCHAR(255) PRIMARY KEY")
	query = strings.ReplaceAll(query, "TEXT NOT NULL UNIQUE", "NVARCHAR(255) NOT NULL UNIQUE")
	query = strings.ReplaceAll(query, "TEXT UNIQUE", "NVARCHAR(255) UNIQUE")
	query = strings.ReplaceAll(query, " INTEGER ", " INT ")
	query = strings.ReplaceAll(query, " BLOB ", " VARBINARY(MAX) ")
	query = strings.ReplaceAll(query, " TEXT ", " NVARCHAR(MAX) ")
	query = strings.ReplaceAll(query, " TIMESTAMP ", " DATETIME2 ")
	query = strings.ReplaceAll(query, " BOOLEAN ", " BIT ")
	query = strings.ReplaceAll(query, "DEFAULT FALSE", "DEFAULT 0")
	query = strings.ReplaceAll(query, "DEFAULT TRUE", "DEFAULT 1")
	query = strings.ReplaceAll(query, "strftime('%s','now')", "DATEDIFF_BIG(SECOND,'1970-01-01',SYSUTCDATETIME())")
	query = strings.ReplaceAll(query, "strftime('%Y-%m-%dT%H:%M:%fZ','now')", "CONVERT(varchar(23),SYSUTCDATETIME(),126)+'Z'")
	return query
}

var remoteTableInfo = regexp.MustCompile(`(?i)^\s*PRAGMA\s+table_info\(\s*([a-z_][a-z0-9_]*)\s*\)\s*;?\s*$`)

func remoteTableInfoQuery(table, driverName string) string {
	if driverName == "sqlserver" {
		return "SELECT c.column_id-1, c.name, CASE WHEN t.name IN ('int','bigint','smallint','tinyint') THEN 'INTEGER' ELSE t.name END, CASE WHEN c.is_nullable=0 THEN 1 ELSE 0 END, CONVERT(nvarchar(max), dc.definition), CASE WHEN EXISTS (SELECT 1 FROM sys.indexes i JOIN sys.index_columns ic ON i.object_id=ic.object_id AND i.index_id=ic.index_id WHERE i.is_primary_key=1 AND ic.object_id=c.object_id AND ic.column_id=c.column_id) THEN 1 ELSE 0 END FROM sys.columns c JOIN sys.types t ON c.user_type_id=t.user_type_id LEFT JOIN sys.default_constraints dc ON c.default_object_id=dc.object_id WHERE c.object_id=OBJECT_ID(N'dbo." + table + "') ORDER BY c.column_id"
	}
	return "SELECT ordinal_position-1, column_name, CASE WHEN data_type IN ('integer','int','bigint','smallint','tinyint') THEN 'INTEGER' ELSE data_type END, CASE WHEN is_nullable='NO' THEN 1 ELSE 0 END, column_default, 0 FROM information_schema.columns WHERE table_name='" + strings.ReplaceAll(table, "'", "''") + "' ORDER BY ordinal_position"
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}
