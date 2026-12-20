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
//
// A line that is not a JSON object is not an error: concurrent writers to a
// file produce torn and interleaved lines, and that is damage to report, not a
// reason to stop. Such lines are returned separately. Only a file in which no
// line parses is rejected, since that is not a JSON-lines log at all.
func ReadJSONL(r io.Reader, f JSONLFields) ([]scan.Row, []scan.Unreadable, error) {
	if f.LineHash != "" && f.LineHash != "sha256" {
		return nil, nil, fmt.Errorf("--line-hash %q is not supported; use sha256", f.LineHash)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	var rows []scan.Row
	var bad []scan.Unreadable
	prevSeen := f.Prev != ""
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		id := "line " + strconv.Itoa(line)
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil || obj == nil {
			bad = append(bad, scan.Unreadable{ID: id, Reason: "not a JSON object"})
			continue
		}
		if dec.More() {
			bad = append(bad, scan.Unreadable{ID: id, Reason: "more than one JSON value on the line"})
			continue
		}
		if f.LineHash == "" && f.Hash == "" {
			if f.Hash = detect(obj, DefaultHashNames); f.Hash == "" {
				return nil, nil, fmt.Errorf("line %d: no hash field found (tried %s); name it with --hash",
					line, strings.Join(DefaultHashNames, ", "))
			}
		}
		// The first entry of a chain may simply omit the predecessor field, so
		// keep looking for its name until an entry carries one.
		if f.Prev == "" {
			f.Prev = detect(obj, DefaultPrevNames)
		}
		row := scan.Row{ID: id}
		if f.LineHash != "" {
			sum := sha256.Sum256([]byte(text))
			row.Hash = hex.EncodeToString(sum[:])
		} else {
			hv, ok := lookup(obj, f.Hash)
			if !ok || hv == nil {
				bad = append(bad, scan.Unreadable{ID: id, Reason: "entry has no " + f.Hash + " field"})
				continue
			}
			row.Hash = asString(hv)
		}
		row.PrevNull = true
		if f.Prev != "" {
			if pv, ok := lookup(obj, f.Prev); ok && pv != nil {
				row.Prev, row.PrevNull = asString(pv), false
				prevSeen = true
			} else if ok {
				prevSeen = true
			}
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
		return nil, nil, err
	}
	if len(rows) == 0 && len(bad) > 0 {
		return nil, nil, fmt.Errorf("no line could be read as an entry (first problem at %s: %s); is this a JSON-lines log?",
			bad[0].ID, bad[0].Reason)
	}
	// With several entries and no predecessor field in any of them, the scan
	// would call every entry a first entry. That is a wrong field name far
	// more often than a real log, so say so.
	if len(rows) > 1 && !prevSeen {
		return nil, nil, fmt.Errorf("no entry has a predecessor field (tried %s); name it with --prev",
			strings.Join(DefaultPrevNames, ", "))
	}
	return rows, bad, nil
}
