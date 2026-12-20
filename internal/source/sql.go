package source

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/anuclei/chaincheck/internal/scan"
)

// SQLSpec names the table and columns to read.
type SQLSpec struct {
	Table string
	Hash  string
	Prev  string
	// OrderBy is the order the project's own verifier reads the table in,
	// as a comma-separated column list, each optionally followed by asc/desc.
	OrderBy string
	// Chain is optional: the column that separates chains, or several
	// separated by commas when a chain is identified by more than one
	// (an organisation and a project, say).
	Chain string
	// ID is an optional column to identify entries in reports.
	ID string
	// SkipUnhashed leaves out rows whose hash is NULL instead of refusing
	// them. Logs that predate their own chaining have such rows.
	SkipUnhashed bool
}

// chainCols returns the chain columns, trimmed.
func (s SQLSpec) chainCols() []string {
	if strings.TrimSpace(s.Chain) == "" {
		return nil
	}
	parts := strings.Split(s.Chain, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

var (
	identRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)
	orderRE = regexp.MustCompile(`(?i)^[A-Za-z_][A-Za-z0-9_]*(\s+(asc|desc))?$`)
)

// Validate reports whether the spec names plain identifiers only. Nothing
// from it is ever sent to a database before this has passed.
func (s SQLSpec) Validate() error {
	need := map[string]string{"--table": s.Table, "--hash": s.Hash, "--prev": s.Prev, "--order-by": s.OrderBy}
	for flag, v := range need {
		if v == "" {
			return fmt.Errorf("%s is required", flag)
		}
	}
	for flag, v := range map[string]string{"--table": s.Table, "--hash": s.Hash, "--prev": s.Prev, "--id": s.ID} {
		if v != "" && !identRE.MatchString(v) {
			return fmt.Errorf("%s %q is not a plain identifier", flag, v)
		}
	}
	for _, c := range s.chainCols() {
		if !identRE.MatchString(c) {
			return fmt.Errorf("--chain %q: %q is not a plain identifier", s.Chain, c)
		}
	}
	for _, part := range strings.Split(s.OrderBy, ",") {
		if !orderRE.MatchString(strings.TrimSpace(part)) {
			return fmt.Errorf("--order-by %q: %q is not a column name with optional asc/desc", s.OrderBy, strings.TrimSpace(part))
		}
	}
	return nil
}

func (s SQLSpec) query() string {
	cols := []string{s.Hash, s.Prev}
	cols = append(cols, s.chainCols()...)
	if s.ID != "" {
		cols = append(cols, s.ID)
	}
	return "SELECT " + strings.Join(cols, ", ") + " FROM " + s.Table + " ORDER BY " + s.OrderBy
}

// text renders a column value. Binary hashes become hex so they compare and
// print the same way as text ones.
func text(v any) (string, bool) {
	switch t := v.(type) {
	case nil:
		return "", true
	case string:
		return t, false
	case []byte:
		if utf8.Valid(t) && !strings.ContainsRune(string(t), 0) {
			return string(t), false
		}
		return hex.EncodeToString(t), false
	default:
		return fmt.Sprint(t), false
	}
}

func readRows(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, s SQLSpec) ([]scan.Row, int, error) {
	rs, err := q.QueryContext(ctx, s.query())
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	chainCols := s.chainCols()
	var out []scan.Row
	n, unhashed := 0, 0
	for rs.Next() {
		n++
		var hash, prev, id any
		chain := make([]any, len(chainCols))
		dest := []any{&hash, &prev}
		for i := range chain {
			dest = append(dest, &chain[i])
		}
		if s.ID != "" {
			dest = append(dest, &id)
		}
		if err := rs.Scan(dest...); err != nil {
			return nil, 0, err
		}
		row := scan.Row{ID: fmt.Sprintf("row %d", n)}
		var null bool
		if row.Hash, null = text(hash); null {
			if s.SkipUnhashed {
				unhashed++
				continue
			}
			return nil, 0, fmt.Errorf("row %d: %s is NULL; entries without a hash are not part of a chain. "+
				"Pass --skip-unhashed to leave them out and have them counted", n, s.Hash)
		}
		row.Prev, row.PrevNull = text(prev)
		if len(chain) > 0 {
			parts := make([]string, len(chain))
			for i, c := range chain {
				v, isNull := text(c)
				if isNull {
					v = "(null)"
				}
				parts[i] = v
			}
			row.Chain = strings.Join(parts, " / ")
		}
		if s.ID != "" {
			if v, isNull := text(id); !isNull {
				row.ID = v
			}
		}
		out = append(out, row)
	}
	return out, unhashed, rs.Err()
}

// sqliteReadOnlyDSN builds a read-only URI for path. The path is escaped so
// that a "?" or "#" in a file name cannot end the path early and drop or
// override mode=ro.
func sqliteReadOnlyDSN(path string) string {
	u := url.URL{Scheme: "file", Opaque: (&url.URL{Path: path}).EscapedPath(), RawQuery: "mode=ro"}
	return u.String()
}

// ReadSQLite reads from a SQLite file, opened read-only.
//
// The second result is how many rows were left out for having no hash; it is
// always zero unless s.SkipUnhashed is set.
func ReadSQLite(ctx context.Context, path string, s SQLSpec) ([]scan.Row, int, error) {
	if err := s.Validate(); err != nil {
		return nil, 0, err
	}
	db, err := sql.Open("sqlite", sqliteReadOnlyDSN(path))
	if err != nil {
		return nil, 0, err
	}
	defer db.Close()
	return readRows(ctx, db, s)
}

// ReadPostgres reads from Postgres inside a read-only transaction, so the
// whole scan sees one consistent snapshot and cannot write.
func ReadPostgres(ctx context.Context, dsn string, s SQLSpec) ([]scan.Row, int, error) {
	if err := s.Validate(); err != nil {
		return nil, 0, err
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, 0, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	return readRows(ctx, tx, s)
}
