// Package stress drives a log with overlapping writers and works out which
// damage, if any, those writers caused.
//
// It never writes to a log itself. The caller supplies the append: a command
// to run or an HTTP request to send. The package runs that append once at a
// time (the control), then from several writers at once, and compares scans
// taken before and after each phase.
package stress

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anuclei/chaincheck/internal/scan"
)

// Vars are the values substituted into command, URL, header and body
// templates.
type Vars struct {
	Run    string // random per invocation of chaincheck
	Phase  string // "control" or "concurrent"
	Writer int
	N      int
}

// Expand replaces {run}, {phase}, {writer} and {n} in tpl.
func Expand(tpl string, v Vars) string {
	return strings.NewReplacer(
		"{run}", v.Run,
		"{phase}", v.Phase,
		"{writer}", strconv.Itoa(v.Writer),
		"{n}", strconv.Itoa(v.N),
	).Replace(tpl)
}

// Appender performs one append to the log under test.
type Appender interface {
	Append(ctx context.Context, v Vars) error
}

// ExecAppender runs a shell command per append. A non-zero exit is a failure.
type ExecAppender struct{ Command string }

func (e ExecAppender) Append(ctx context.Context, v Vars) error {
	cmd := exec.CommandContext(ctx, "sh", "-c", Expand(e.Command, v))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	// On timeout, stop the whole process group, not just the shell: a child
	// the shell started would otherwise keep running, keep writing to the log,
	// and keep the stderr pipe open so that Run never returns. WaitDelay is
	// the backstop for a child that escapes the group.
	killGroupOnCancel(cmd)
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		// The last line of stderr is usually the actual error; the lines
		// before it are usually a stack trace.
		msg := strings.TrimSpace(stderr.String())
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = strings.TrimSpace(msg[i+1:])
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// HTTPAppender sends one request per append. Any status outside 2xx is a
// failure.
type HTTPAppender struct {
	Method  string
	URL     string
	Body    string
	Headers []string // "Name: value"
	Client  *http.Client
}

func (h HTTPAppender) Append(ctx context.Context, v Vars) error {
	req, err := http.NewRequestWithContext(ctx, h.Method, Expand(h.URL, v), strings.NewReader(Expand(h.Body, v)))
	if err != nil {
		return err
	}
	for _, hd := range h.Headers {
		name, value, ok := strings.Cut(Expand(hd, v), ":")
		if !ok {
			return fmt.Errorf("header %q is not in the form \"Name: value\"", hd)
		}
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if strings.EqualFold(name, "Host") {
			req.Host = value // Go sends req.Host and ignores a Host header
			continue
		}
		req.Header.Set(name, value)
	}
	client := h.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// PhaseStats describes one phase of appends.
type PhaseStats struct {
	Phase     string         `json:"phase"`
	Writers   int            `json:"writers"`
	Attempted int            `json:"attempted"`
	Succeeded int            `json:"succeeded"`
	Failed    int            `json:"failed"`
	Errors    map[string]int `json:"errors,omitempty"`
	// MaxOverlap is the largest number of successful appends that were in
	// flight at the same moment. Failed appends are left out: a writer whose
	// every request is refused exercises nothing. Below 2, no two appends that
	// reached the log ran concurrently, whatever was asked for.
	MaxOverlap int           `json:"max_overlap"`
	Duration   time.Duration `json:"duration_ns"`
}

type span struct{ start, end time.Time }

// maxOverlap returns the largest number of spans open at one instant.
func maxOverlap(spans []span) int {
	type ev struct {
		t     time.Time
		delta int
	}
	evs := make([]ev, 0, len(spans)*2)
	for _, s := range spans {
		evs = append(evs, ev{s.start, 1}, ev{s.end, -1})
	}
	sort.Slice(evs, func(i, j int) bool {
		if evs[i].t.Equal(evs[j].t) {
			return evs[i].delta < evs[j].delta // close before open at the same instant
		}
		return evs[i].t.Before(evs[j].t)
	})
	cur, best := 0, 0
	for _, e := range evs {
		cur += e.delta
		if cur > best {
			best = cur
		}
	}
	return best
}

// RunPhase runs count appends from each of writers writers. All writers are
// released together, and each sends its appends one after another.
func RunPhase(ctx context.Context, a Appender, run, phase string, writers, count int, perAppend time.Duration) PhaseStats {
	st := PhaseStats{Phase: phase, Writers: writers, Errors: map[string]int{}}
	var mu sync.Mutex
	var spans []span
	var wg sync.WaitGroup
	release := make(chan struct{})
	began := time.Now()
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-release
			for n := 0; n < count; n++ {
				if ctx.Err() != nil {
					return
				}
				cctx, cancel := context.WithTimeout(ctx, perAppend)
				s := span{start: time.Now()}
				err := a.Append(cctx, Vars{Run: run, Phase: phase, Writer: w, N: n})
				s.end = time.Now()
				cancel()
				mu.Lock()
				st.Attempted++
				if err == nil {
					spans = append(spans, s)
				}
				if err != nil {
					st.Failed++
					msg := err.Error()
					if len(msg) > 160 {
						msg = msg[:160]
					}
					st.Errors[msg]++
				} else {
					st.Succeeded++
				}
				mu.Unlock()
			}
		}(w)
	}
	close(release)
	wg.Wait()
	st.Duration = time.Since(began)
	st.MaxOverlap = maxOverlap(spans)
	if len(st.Errors) == 0 {
		st.Errors = nil
	}
	return st
}

// Delta is what changed in a log between two scans.
type Delta struct {
	RowsAdded int `json:"rows_added"`
	// Touched is how many chains gained entries.
	Touched int `json:"chains_touched"`
	// Caused are chains that gained entries and are damaged now, but were
	// sound (or did not exist) before. This is damage the phase caused.
	Caused []scan.ChainReport `json:"caused,omitempty"`
	// AlreadyDamaged are chains that gained entries but were damaged before
	// the phase began, so nothing can be concluded about them.
	AlreadyDamaged []string `json:"already_damaged,omitempty"`
	// UnreadableAdded is how many more entries could not be parsed than
	// before: torn or interleaved lines that appeared during the phase.
	UnreadableAdded int `json:"unreadable_added"`
	// Verdict is the worst verdict among Caused, or "ok".
	Verdict string `json:"verdict"`
}

// Damaged reports whether the phase left damage that it caused.
func (d Delta) Damaged() bool { return len(d.Caused) > 0 || d.UnreadableAdded > 0 }

var rank = map[string]int{scan.VerdictOK: 0, scan.VerdictReordered: 1, scan.VerdictBroken: 2, scan.VerdictForked: 3}

// Attribute compares two scans of the same log.
func Attribute(before, after scan.Report) Delta {
	prev := map[string]scan.ChainReport{}
	for _, c := range before.PerChain {
		prev[c.Chain] = c
	}
	d := Delta{RowsAdded: after.Rows - before.Rows, Verdict: scan.VerdictOK}
	if n := after.Unreadable - before.Unreadable; n > 0 {
		d.UnreadableAdded = n
		d.Verdict = scan.VerdictBroken
	}
	for _, c := range after.PerChain {
		p, existed := prev[c.Chain]
		if existed && p.Rows == c.Rows {
			continue
		}
		d.Touched++
		if c.Verdict == scan.VerdictOK {
			continue
		}
		if existed && p.Verdict != scan.VerdictOK {
			d.AlreadyDamaged = append(d.AlreadyDamaged, c.Chain)
			continue
		}
		d.Caused = append(d.Caused, c)
		if rank[c.Verdict] > rank[d.Verdict] {
			d.Verdict = c.Verdict
		}
	}
	return d
}

// Outcomes of a stress run.
const (
	OutcomePass         = "pass"
	OutcomeFail         = "fail"
	OutcomeInconclusive = "inconclusive"
)

// Result is the full record of a stress run.
type Result struct {
	Outcome string `json:"outcome"`
	// Reason says, in one sentence, why the outcome is what it is.
	Reason          string     `json:"reason"`
	Run             string     `json:"run"`
	BaselineRows    int        `json:"baseline_rows"`
	BaselineVerdict string     `json:"baseline_verdict"`
	Control         PhaseStats `json:"control"`
	ControlDelta    Delta      `json:"control_delta"`
	Concurrent      PhaseStats `json:"concurrent"`
	ConcurrentDelta Delta      `json:"concurrent_delta"`
}

// Scanner reads the log under test and analyses it.
type Scanner func(ctx context.Context) (scan.Report, error)

// Config sets the size of a run.
type Config struct {
	Run          string
	Writers      int
	Count        int // appends per writer in the concurrent phase
	ControlCount int // appends in the single-writer control phase
	Settle       time.Duration
	PerAppend    time.Duration
}

func firstError(st PhaseStats) string {
	best, n := "", 0
	for msg, c := range st.Errors {
		if c > n || (c == n && msg < best) {
			best, n = msg, c
		}
	}
	return best
}

// phaseProblem returns a reason the phase tells us nothing, or "".
func phaseProblem(st PhaseStats, d Delta) string {
	if st.Succeeded == 0 {
		return fmt.Sprintf("every %s append failed (%s)", st.Phase, firstError(st))
	}
	if d.RowsAdded <= 0 && d.UnreadableAdded == 0 {
		return fmt.Sprintf("%d %s appends succeeded but the log did not grow; "+
			"check that the scan reads the log the appends write to, or raise --settle if writes are buffered",
			st.Succeeded, st.Phase)
	}
	return ""
}

// Run performs a baseline scan, a single-writer control phase and a
// concurrent phase, and decides the outcome.
func Run(ctx context.Context, a Appender, sc Scanner, cfg Config) (Result, error) {
	res := Result{Run: cfg.Run, Outcome: OutcomeInconclusive}

	base, err := sc(ctx)
	if err != nil {
		return res, fmt.Errorf("baseline scan: %w", err)
	}
	res.BaselineRows, res.BaselineVerdict = base.Rows, base.Verdict

	settle := func() {
		if cfg.Settle > 0 {
			select {
			case <-time.After(cfg.Settle):
			case <-ctx.Done():
			}
		}
	}

	res.Control = RunPhase(ctx, a, cfg.Run, "control", 1, cfg.ControlCount, cfg.PerAppend)
	settle()
	afterControl, err := sc(ctx)
	if err != nil {
		return res, fmt.Errorf("scan after control: %w", err)
	}
	res.ControlDelta = Attribute(base, afterControl)
	if p := phaseProblem(res.Control, res.ControlDelta); p != "" {
		res.Reason = p
		return res, nil
	}
	if len(res.ControlDelta.AlreadyDamaged) > 0 {
		res.Reason = "the control wrote to a chain that was already damaged before the test; start from a clean log or a fresh chain"
		return res, nil
	}
	if res.ControlDelta.Damaged() {
		res.Reason = fmt.Sprintf("the log came out %s with a single writer and no overlap, so the concurrent phase "+
			"was not run: whatever is wrong does not need concurrency, or the scan's fields or order are set wrongly",
			res.ControlDelta.Verdict)
		return res, nil
	}

	res.Concurrent = RunPhase(ctx, a, cfg.Run, "concurrent", cfg.Writers, cfg.Count, cfg.PerAppend)
	settle()
	afterConc, err := sc(ctx)
	if err != nil {
		return res, fmt.Errorf("scan after concurrent phase: %w", err)
	}
	res.ConcurrentDelta = Attribute(afterControl, afterConc)
	if p := phaseProblem(res.Concurrent, res.ConcurrentDelta); p != "" {
		res.Reason = p
		return res, nil
	}

	// What one successful append adds to the log, as the control measured it.
	// Fewer entries than that in the concurrent phase means appends that
	// reported success left nothing behind. That may be lost or overwritten
	// entries, or writes still sitting in a buffer; the tool cannot tell which,
	// so it does not call it a pass.
	lost := 0
	if c := res.Control; c.Succeeded > 0 && res.ControlDelta.RowsAdded > 0 {
		expected := res.Concurrent.Succeeded * res.ControlDelta.RowsAdded / c.Succeeded
		if got := res.ConcurrentDelta.RowsAdded + res.ConcurrentDelta.UnreadableAdded; got < expected {
			lost = expected - got
		}
	}

	switch {
	case res.ConcurrentDelta.Damaged():
		res.Outcome = OutcomeFail
		res.Reason = fmt.Sprintf("the log stayed sound with one writer and came out %s with %d writers "+
			"(up to %d appends in flight at once)", res.ConcurrentDelta.Verdict, cfg.Writers, res.Concurrent.MaxOverlap)
	case len(res.ConcurrentDelta.AlreadyDamaged) > 0:
		res.Reason = "the concurrent phase wrote to a chain that was already damaged before it began"
	case lost > 0:
		res.Reason = fmt.Sprintf("%d concurrent appends reported success but only %d entries reached the log, "+
			"%d fewer than the control's rate predicts; entries were lost or overwritten, or writes are "+
			"buffered (raise --settle and run again)",
			res.Concurrent.Succeeded, res.ConcurrentDelta.RowsAdded, lost)
	case res.Concurrent.MaxOverlap < 2:
		res.Reason = "no two successful appends were ever in flight at the same time, so concurrency was not exercised; " +
			"raise --writers or --count, or use a slower append"
	default:
		res.Outcome = OutcomePass
		res.Reason = fmt.Sprintf("the log stayed sound through %d appends from %d writers "+
			"(up to %d in flight at once); this shows no damage at this load, not that none is possible",
			res.Concurrent.Succeeded, cfg.Writers, res.Concurrent.MaxOverlap)
	}
	return res, nil
}
