// Package source reads log entries out of the places hash-chained logs are
// usually kept: JSON-lines files, SQLite and Postgres.
package source

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/anuclei/chaincheck/internal/scan"
)

// Common names projects give the two fields, tried in order when the caller
// does not name them.
var (
	DefaultHashNames = []string{"hash", "entry_hash", "content_hash", "entryHash"}
	DefaultPrevNames = []string{"prev_hash", "previous_hash", "prevHash", "previousHash", "prev"}
)

// JSONLFields names the fields to read. Names may be dotted paths
// ("data.prev_hash"). Empty Hash or Prev means "detect from the first entry".
type JSONLFields struct {
	Hash, Prev, Chain, ID string
	// LineHash is for logs that store no hash of their own in each entry:
	// the entry's hash is the digest of its line. The only supported value
	// is "sha256", the hex SHA-256 of the line without surrounding
	// whitespace. When set, Hash is ignored.
	LineHash string
}

func lookup(obj map[string]any, path string) (any, bool) {
	var cur any = obj
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[part]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func detect(obj map[string]any, names []string) string {
	for _, n := range names {
		if _, ok := obj[n]; ok {
			return n
		}
	}
	return ""
}

// ReadJSONL reads one entry per line, in file order. Blank lines are skipped.
func ReadJSONL(r io.Reader, f JSONLFields) ([]scan.Row, error) {
	if f.LineHash != "" && f.LineHash != "sha256" {
		return nil, fmt.Errorf("--line-hash %q is not supported; use sha256", f.LineHash)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	var rows []scan.Row
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return nil, fmt.Errorf("line %d: not a JSON object: %w", line, err)
		}
		if f.LineHash == "" && f.Hash == "" {
			if f.Hash = detect(obj, DefaultHashNames); f.Hash == "" {
				return nil, fmt.Errorf("line %d: no hash field found (tried %s); name it with --hash",
					line, strings.Join(DefaultHashNames, ", "))
			}
		}
		if f.Prev == "" {
			if f.Prev = detect(obj, DefaultPrevNames); f.Prev == "" {
				return nil, fmt.Errorf("line %d: no predecessor field found (tried %s); name it with --prev",
					line, strings.Join(DefaultPrevNames, ", "))
			}
		}
		row := scan.Row{ID: "line " + strconv.Itoa(line)}
		if f.LineHash != "" {
			sum := sha256.Sum256([]byte(text))
			row.Hash = hex.EncodeToString(sum[:])
		} else {
			hv, ok := lookup(obj, f.Hash)
			if !ok || hv == nil {
				return nil, fmt.Errorf("line %d: field %q is missing", line, f.Hash)
			}
			row.Hash = asString(hv)
		}
		if pv, ok := lookup(obj, f.Prev); !ok || pv == nil {
			row.PrevNull = true
		} else {
			row.Prev = asString(pv)
		}
		if f.Chain != "" {
			if cv, ok := lookup(obj, f.Chain); ok && cv != nil {
				row.Chain = asString(cv)
			}
		}
		if f.ID != "" {
			if iv, ok := lookup(obj, f.ID); ok && iv != nil {
				row.ID = asString(iv)
			}
		}
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}
