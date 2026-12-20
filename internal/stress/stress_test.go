package stress

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anuclei/chaincheck/internal/scan"
	"github.com/anuclei/chaincheck/internal/source"
)

func TestExpand(t *testing.T) {
	got := Expand("s-{run}-{phase}-{writer}-{n}-{other}", Vars{Run: "ab", Phase: "control", Writer: 3, N: 7})
	if got != "s-ab-control-3-7-{other}" {
		t.Fatalf("got %q", got)
	}
}

func TestMaxOverlap(t *testing.T) {
	t0 := time.Unix(0, 0)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	serial := []span{{at(0), at(10)}, {at(10), at(20)}, {at(20), at(30)}}
	if got := maxOverlap(serial); got != 1 {
		t.Errorf("back-to-back spans: want 1, got %d", got)
	}
	three := []span{{at(0), at(30)}, {at(5), at(15)}, {at(10), at(40)}, {at(50), at(60)}}
	if got := maxOverlap(three); got != 3 {
		t.Errorf("want 3, got %d", got)
	}
	if got := maxOverlap(nil); got != 0 {
		t.Errorf("empty: want 0, got %d", got)
	}
}

func chain(name string, rows int, verdict string) scan.ChainReport {
	return scan.ChainReport{Chain: name, Rows: rows, Verdict: verdict}
}

func TestAttributeSeparatesCausedFromPreexisting(t *testing.T) {
	before := scan.Report{Rows: 30, PerChain: []scan.ChainReport{
		chain("untouched-bad", 10, scan.VerdictForked),
		chain("was-ok", 10, scan.VerdictOK),
		chain("was-bad", 10, scan.VerdictForked),
	}}
	after := scan.Report{Rows: 55, PerChain: []scan.ChainReport{
		chain("untouched-bad", 10, scan.VerdictForked),
		chain("was-ok", 15, scan.VerdictReordered),
		chain("was-bad", 15, scan.VerdictForked),
		chain("new-ok", 5, scan.VerdictOK),
		chain("new-bad", 10, scan.VerdictForked),
	}}
	d := Attribute(before, after)
	if d.RowsAdded != 25 || d.Touched != 4 {
		t.Fatalf("rows/touched: %+v", d)
	}
	if len(d.Caused) != 2 || d.Verdict != scan.VerdictForked {
		t.Fatalf("want was-ok and new-bad caused, worst forked; got %+v", d)
	}
	if len(d.AlreadyDamaged) != 1 || d.AlreadyDamaged[0] != "was-bad" {
		t.Fatalf("want was-bad as already damaged, got %+v", d.AlreadyDamaged)
	}
}

// memLog is an in-memory hash-chained log. With safe=false the append reads
// the head, yields, then writes, which is the classic race.
type memLog struct {
	mu   sync.Mutex
	rows []scan.Row
	safe bool
	fail bool
	drop bool
}

func (m *memLog) Append(_ context.Context, v Vars) error {
	if m.fail {
		return errors.New("boom")
	}
	if m.drop {
		return nil
	}
	if m.safe {
		m.mu.Lock()
		defer m.mu.Unlock()
		time.Sleep(time.Millisecond) // hold the lock long enough that callers queue up
		m.write(m.head(), v)
		return nil
	}
	m.mu.Lock()
	h := m.head()
	m.mu.Unlock()
	time.Sleep(2 * time.Millisecond)
	m.mu.Lock()
	m.write(h, v)
	m.mu.Unlock()
	return nil
}

func (m *memLog) head() string {
	if len(m.rows) == 0 {
		return ""
	}
	return m.rows[len(m.rows)-1].Hash
}

func (m *memLog) write(prev string, v Vars) {
	id := fmt.Sprintf("%s-%d-%d", v.Phase, v.Writer, v.N)
	m.rows = append(m.rows, scan.Row{ID: id, Hash: "h-" + id, Prev: prev})
}

func (m *memLog) scan(context.Context) (scan.Report, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return scan.Analyze(append([]scan.Row(nil), m.rows...), scan.Options{VerifierCount: -1}), nil
}

func cfg() Config {
	return Config{Run: "t", Writers: 6, Count: 10, ControlCount: 8, PerAppend: 5 * time.Second}
}

func TestRunFailsARacyLogAndPassesItsControl(t *testing.T) {
	m := &memLog{}
	res, err := Run(context.Background(), m, m.scan, cfg())
	if err != nil {
		t.Fatal(err)
	}
	if res.ControlDelta.Verdict != scan.VerdictOK || res.ControlDelta.RowsAdded != 8 {
		t.Fatalf("control should be clean: %+v", res.ControlDelta)
	}
	if res.Outcome != OutcomeFail || res.ConcurrentDelta.Verdict != scan.VerdictForked {
		t.Fatalf("want fail/forked, got %s: %s", res.Outcome, res.Reason)
	}
}

func TestRunPassesALockedLog(t *testing.T) {
	m := &memLog{safe: true}
	res, err := Run(context.Background(), m, m.scan, cfg())
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutcomePass || res.Concurrent.MaxOverlap < 2 {
		t.Fatalf("want pass with overlap, got %s (overlap %d): %s", res.Outcome, res.Concurrent.MaxOverlap, res.Reason)
	}
}

// With a single writer nothing overlaps, so a clean result proves nothing.
func TestRunInconclusiveWhenAppendsNeverOverlap(t *testing.T) {
	m := &memLog{safe: true}
	c := cfg()
	c.Writers = 1
	res, err := Run(context.Background(), m, m.scan, c)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutcomeInconclusive || !strings.Contains(res.Reason, "no two successful appends") {
		t.Fatalf("got %s: %s", res.Outcome, res.Reason)
	}
}

func TestRunInconclusiveWhenEveryAppendFails(t *testing.T) {
	m := &memLog{fail: true}
	res, _ := Run(context.Background(), m, m.scan, cfg())
	if res.Outcome != OutcomeInconclusive || !strings.Contains(res.Reason, "every control append failed (boom)") {
		t.Fatalf("got %s: %s", res.Outcome, res.Reason)
	}
	if res.Concurrent.Attempted != 0 {
		t.Fatal("concurrent phase must not run after a failed control")
	}
}

func TestRunInconclusiveWhenLogDoesNotGrow(t *testing.T) {
	m := &memLog{drop: true}
	res, _ := Run(context.Background(), m, m.scan, cfg())
	if res.Outcome != OutcomeInconclusive || !strings.Contains(res.Reason, "did not grow") {
		t.Fatalf("got %s: %s", res.Outcome, res.Reason)
	}
}

// brokenLog is wrong even with one writer: every entry claims to be first.
type brokenLog struct{ memLog }

func (b *brokenLog) Append(_ context.Context, v Vars) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.write("", v)
	return nil
}

func TestRunStopsWhenControlItselfIsDamaged(t *testing.T) {
	b := &brokenLog{}
	res, _ := Run(context.Background(), b, b.scan, cfg())
	if res.Outcome != OutcomeInconclusive || !strings.Contains(res.Reason, "single writer") {
		t.Fatalf("got %s: %s", res.Outcome, res.Reason)
	}
	if res.Concurrent.Attempted != 0 {
		t.Fatal("concurrent phase must not run when the control is damaged")
	}
}

// End to end through real processes and a real file: a shell writer that reads
// the last hash, pauses, then appends.
func TestExecAppenderAgainstJSONLFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "log.jsonl")
	script := filepath.Join(dir, "append.sh")
	body := `#!/bin/sh
prev=$(tail -n 1 "$1" 2>/dev/null | sed -n 's/.*"hash":"\([^"]*\)".*/\1/p')
sleep 0.05
printf '{"hash":"%s","prev_hash":"%s"}\n' "$2" "$prev" >> "$1"
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	a := ExecAppender{Command: script + " " + log + " {phase}-{writer}-{n}"}
	sc := func(context.Context) (scan.Report, error) {
		f, err := os.Open(log)
		if os.IsNotExist(err) {
			return scan.Analyze(nil, scan.Options{VerifierCount: -1}), nil
		}
		if err != nil {
			return scan.Report{}, err
		}
		defer f.Close()
		rows, bad, err := source.ReadJSONL(f, source.JSONLFields{})
		if err != nil {
			return scan.Report{}, err
		}
		return scan.Analyze(rows, scan.Options{VerifierCount: -1, Unreadable: bad}), nil
	}
	res, err := Run(context.Background(), a, sc, Config{Run: "t", Writers: 4, Count: 3, ControlCount: 4, PerAppend: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.ControlDelta.Verdict != scan.VerdictOK {
		t.Fatalf("control should be clean, got %+v", res.ControlDelta)
	}
	if res.Outcome != OutcomeFail {
		t.Fatalf("want fail, got %s: %s", res.Outcome, res.Reason)
	}
}

// lossy keeps the chain intact but, under concurrency, drops some appends
// while still reporting success.
type lossy struct {
	memLog
	n int
}

func (l *lossy) Append(_ context.Context, v Vars) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	time.Sleep(time.Millisecond)
	l.n++
	if v.Phase == "concurrent" && l.n%3 == 0 {
		return nil // reported as written, never written
	}
	l.write(l.head(), v)
	return nil
}

func TestRunDoesNotPassWhenSuccessfulAppendsGoMissing(t *testing.T) {
	l := &lossy{}
	res, err := Run(context.Background(), l, l.scan, cfg())
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutcomeInconclusive || !strings.Contains(res.Reason, "fewer than the control") {
		t.Fatalf("got %s: %s", res.Outcome, res.Reason)
	}
}

// onlyWriterZero refuses every writer but one, so nothing overlaps for real.
type onlyWriterZero struct{ memLog }

func (o *onlyWriterZero) Append(ctx context.Context, v Vars) error {
	if v.Writer != 0 {
		time.Sleep(time.Millisecond)
		return errors.New("refused")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.write(o.head(), v)
	return nil
}

func TestOverlapCountsOnlySuccessfulAppends(t *testing.T) {
	o := &onlyWriterZero{}
	res, err := Run(context.Background(), o, o.scan, cfg())
	if err != nil {
		t.Fatal(err)
	}
	if res.Concurrent.MaxOverlap != 1 {
		t.Fatalf("failed appends must not count as overlap, got %d", res.Concurrent.MaxOverlap)
	}
	if res.Outcome != OutcomeInconclusive || !strings.Contains(res.Reason, "no two successful appends") {
		t.Fatalf("got %s: %s", res.Outcome, res.Reason)
	}
}

func TestAttributeCountsNewUnreadableEntries(t *testing.T) {
	before := scan.Report{Rows: 5, Unreadable: 1, PerChain: []scan.ChainReport{chain("", 5, scan.VerdictOK)}}
	after := scan.Report{Rows: 9, Unreadable: 3, PerChain: []scan.ChainReport{chain("", 9, scan.VerdictOK)}}
	d := Attribute(before, after)
	if d.UnreadableAdded != 2 || !d.Damaged() || d.Verdict != scan.VerdictBroken {
		t.Fatalf("got %+v", d)
	}
}

// A command that leaves a child running must still be cut off by the timeout.
func TestExecAppenderTimeoutStopsChildren(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	marker := filepath.Join(t.TempDir(), "late")
	a := ExecAppender{Command: "(sleep 3; echo late > " + marker + ") & wait"}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	began := time.Now()
	err := a.Append(ctx, Vars{})
	if err == nil {
		t.Fatal("want an error from a timed-out command")
	}
	if took := time.Since(began); took > 2500*time.Millisecond {
		t.Fatalf("timeout did not bound the append: took %s", took)
	}
	time.Sleep(3500 * time.Millisecond)
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the child kept running after the timeout and wrote its file")
	}
}

func TestHTTPAppenderSendsHostHeaderAndFailsOnNon2xx(t *testing.T) {
	var gotHost, gotCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotCT = r.Host, r.Header.Get("Content-Type")
		if r.URL.Path == "/bad" {
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	a := HTTPAppender{Method: "POST", URL: srv.URL + "/ok", Headers: []string{"Host: example.test", "content-type: application/json"}}
	if err := a.Append(context.Background(), Vars{}); err != nil {
		t.Fatal(err)
	}
	if gotHost != "example.test" || gotCT != "application/json" {
		t.Fatalf("host=%q content-type=%q", gotHost, gotCT)
	}
	a.URL = srv.URL + "/bad"
	if err := a.Append(context.Background(), Vars{}); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("want HTTP 500 error, got %v", err)
	}
}
