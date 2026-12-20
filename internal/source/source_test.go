package source

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadJSONLDetectsFieldsAndNulls(t *testing.T) {
	in := `{"seq":0,"hash":"a","prev_hash":null}

{"seq":1,"hash":"b","prev_hash":"a"}
`
	rows, _, err := ReadJSONL(strings.NewReader(in), JSONLFields{ID: "seq"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || !rows[0].PrevNull || rows[1].Prev != "a" || rows[1].ID != "1" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}

func TestReadJSONLDottedPathsAndChain(t *testing.T) {
	in := `{"org":"o1","data":{"hash":"a","prev_hash":"0"}}
{"org":"o2","data":{"hash":"x","prev_hash":"0"}}
`
	rows, _, err := ReadJSONL(strings.NewReader(in), JSONLFields{Hash: "data.hash", Prev: "data.prev_hash", Chain: "org"})
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].Chain != "o1" || rows[1].Chain != "o2" || rows[1].Hash != "x" || rows[0].ID != "line 1" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}

func TestReadJSONLErrors(t *testing.T) {
	if _, _, err := ReadJSONL(strings.NewReader(`{"foo":1}`), JSONLFields{}); err == nil {
		t.Error("want an error when no hash field can be found")
	}
	if _, _, err := ReadJSONL(strings.NewReader(`not json`), JSONLFields{}); err == nil {
		t.Error("want an error for a non-JSON line")
	}
	rows, bad, err := ReadJSONL(strings.NewReader(`{"hash":"a","prev_hash":null}`+"\n"+`{"prev_hash":"a"}`), JSONLFields{})
	if err != nil || len(rows) != 1 || len(bad) != 1 || bad[0].ID != "line 2" {
		t.Errorf("an entry with no hash should be reported as unreadable, got rows=%v bad=%v err=%v", rows, bad, err)
	}
}

func TestSQLSpecRejectsNonIdentifiers(t *testing.T) {
	ok := SQLSpec{Table: "public.audit", Hash: "hash", Prev: "prev_hash", OrderBy: "timestamp, id DESC"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}
	bad := []SQLSpec{
		{Table: "audit; drop table x", Hash: "h", Prev: "p", OrderBy: "id"},
		{Table: "audit", Hash: "h", Prev: "p", OrderBy: "id; select 1"},
		{Table: "audit", Hash: "h", Prev: "p", OrderBy: "id", Chain: "a b"},
		{Table: "audit", Hash: "h", Prev: "p"},
	}
	for _, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("spec %+v should be rejected", s)
		}
	}
}

func TestReadSQLiteIsReadOnlyAndHandlesBlobs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`create table audit (id integer primary key, tenant text, h blob, p blob);
		insert into audit (tenant, h, p) values ('t1', x'ff01', null), ('t1', x'ff02', x'ff01'), ('t2', x'aa', x'0000');`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	spec := SQLSpec{Table: "audit", Hash: "h", Prev: "p", OrderBy: "id", Chain: "tenant", ID: "id"}
	rows, _, err := ReadSQLite(context.Background(), path, spec)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0].Hash != "ff01" || !rows[0].PrevNull || rows[1].Prev != "ff01" || rows[2].Chain != "t2" || rows[2].ID != "3" {
		t.Fatalf("unexpected rows: %+v", rows)
	}

	// The read-only handle must refuse writes.
	ro, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if _, err := ro.Exec(`delete from audit`); err == nil {
		t.Fatal("read-only connection accepted a write")
	}
}

// Some logs store only the predecessor's hash; an entry's own hash is the
// digest of its line.
func TestReadJSONLLineHash(t *testing.T) {
	first := `{"id":"a","previous_hash":"genesis"}`
	sum := sha256.Sum256([]byte(first))
	second := `{"id":"b","previous_hash":"` + hex.EncodeToString(sum[:]) + `"}`
	rows, _, err := ReadJSONL(strings.NewReader(first+"\n"+second+"  \n"), JSONLFields{LineHash: "sha256", ID: "id"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Hash != hex.EncodeToString(sum[:]) || rows[1].Prev != rows[0].Hash {
		t.Fatalf("line hashes do not link: %+v", rows)
	}
	if _, _, err := ReadJSONL(strings.NewReader(first), JSONLFields{LineHash: "md5"}); err == nil {
		t.Fatal("want an error for an unsupported digest")
	}
}

// A torn or interleaved line is damage to report, not a reason to stop.
func TestReadJSONLReportsTornLines(t *testing.T) {
	in := `{"hash":"a","prev_hash":null}
{"hash":"b","prev_ha
{"hash":"c","prev_hash":"b"}{"hash":"d","prev_hash":"c"}
[1,2]
{"hash":"e","prev_hash":"d"}
`
	rows, bad, err := ReadJSONL(strings.NewReader(in), JSONLFields{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || len(bad) != 3 {
		t.Fatalf("want 2 entries and 3 unreadable lines, got %d and %d: %+v", len(rows), len(bad), bad)
	}
	if bad[0].ID != "line 2" || bad[1].ID != "line 3" || bad[2].ID != "line 4" {
		t.Fatalf("wrong lines reported: %+v", bad)
	}
}

// The first entry of a chain may leave the predecessor field out altogether.
func TestReadJSONLFirstEntryOmitsPredecessor(t *testing.T) {
	rows, bad, err := ReadJSONL(strings.NewReader(`{"hash":"a"}`+"\n"+`{"hash":"b","previous_hash":"a"}`), JSONLFields{})
	if err != nil || len(bad) != 0 {
		t.Fatalf("err=%v bad=%v", err, bad)
	}
	if !rows[0].PrevNull || rows[1].Prev != "a" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
	// But several entries with no predecessor field anywhere is a wrong name.
	if _, _, err := ReadJSONL(strings.NewReader(`{"hash":"a"}`+"\n"+`{"hash":"b"}`), JSONLFields{}); err == nil {
		t.Fatal("want an error when no entry has a predecessor field")
	}
}

// A "?" or "#" in a file name must not be able to change how SQLite opens it.
func TestSQLiteReadOnlyDSNEscapesPath(t *testing.T) {
	for _, name := range []string{"a#b.db", "a?mode=rwc.db", "plain name.db"} {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "seed.db"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`create table audit (id integer primary key, hash text, prev_hash text); insert into audit (hash) values ('a')`); err != nil {
			t.Fatal(err)
		}
		db.Close()
		if err := os.Rename(filepath.Join(dir, "seed.db"), path); err != nil {
			t.Fatal(err)
		}
		rows, _, err := ReadSQLite(context.Background(), path, SQLSpec{Table: "audit", Hash: "hash", Prev: "prev_hash", OrderBy: "id"})
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: rows=%v err=%v", name, rows, err)
		}
		ro, err := sql.Open("sqlite", sqliteReadOnlyDSN(path))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ro.Exec(`delete from audit`); err == nil {
			t.Fatalf("%s: connection accepted a write", name)
		}
		ro.Close()
		entries, _ := os.ReadDir(dir)
		if len(entries) != 1 {
			t.Fatalf("%s: opening created extra files: %v", name, entries)
		}
	}
}

// A chain can be identified by more than one column, and a log can hold rows
// from before it was chained at all.
func TestReadSQLiteMultiColumnChainAndUnhashedRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`create table audit (id integer primary key, org text, project text, h text, p text);
		insert into audit (org, project, h, p) values
		  ('o1', 'p1', null, null),
		  ('o1', 'p1', 'a', null),
		  ('o1', null, 'x', null),
		  ('o1', 'p1', 'b', 'a');`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	spec := SQLSpec{Table: "audit", Hash: "h", Prev: "p", OrderBy: "id", Chain: "org, project"}
	if _, _, err := ReadSQLite(context.Background(), path, spec); err == nil {
		t.Fatal("a NULL hash must be refused unless SkipUnhashed is set")
	}
	spec.SkipUnhashed = true
	rows, unhashed, err := ReadSQLite(context.Background(), path, spec)
	if err != nil {
		t.Fatal(err)
	}
	if unhashed != 1 || len(rows) != 3 {
		t.Fatalf("want 3 rows and 1 unhashed, got %d and %d", len(rows), unhashed)
	}
	if rows[0].Chain != "o1 / p1" || rows[1].Chain != "o1 / (null)" || rows[2].Chain != "o1 / p1" {
		t.Fatalf("unexpected chain names: %q %q %q", rows[0].Chain, rows[1].Chain, rows[2].Chain)
	}
	bad := SQLSpec{Table: "audit", Hash: "h", Prev: "p", OrderBy: "id", Chain: "org, project; drop"}
	if err := bad.Validate(); err == nil {
		t.Fatal("a bad chain column must be rejected")
	}
}
