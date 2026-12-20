package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/anuclei/chaincheck/internal/scan"
	"github.com/anuclei/chaincheck/internal/stress"
)

type stressOpts struct {
	exec, url, method, body string
	headers                 multi
	writers, count, control int
	settle, timeout         time.Duration
}

func (o *stressOpts) register(fs *flag.FlagSet) {
	fs.StringVar(&o.exec, "exec", "", "")
	fs.StringVar(&o.url, "url", "", "")
	fs.StringVar(&o.method, "method", "POST", "")
	fs.StringVar(&o.body, "body", "", "")
	fs.Var(&o.headers, "header", "")
	fs.IntVar(&o.writers, "writers", 8, "")
	fs.IntVar(&o.count, "count", 25, "")
	fs.IntVar(&o.control, "control", 20, "")
	fs.DurationVar(&o.settle, "settle", 0, "")
	fs.DurationVar(&o.timeout, "timeout", 30*time.Second, "")
}

func (o *stressOpts) appender() (stress.Appender, error) {
	switch {
	case o.exec != "" && o.url != "":
		return nil, fmt.Errorf("give --exec or --url, not both")
	case o.exec != "":
		return stress.ExecAppender{Command: o.exec}, nil
	case o.url != "":
		return stress.HTTPAppender{
			Method: o.method, URL: o.url, Body: o.body, Headers: o.headers,
			Client: &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: o.writers, MaxConnsPerHost: 0}},
		}, nil
	}
	return nil, fmt.Errorf("stress needs --exec CMD or --url URL: the append it should perform")
}

func runID() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprint(time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func runStress(ctx context.Context, t *target, o stressOpts, stdout io.Writer, fail func(error) int) int {
	a, err := o.appender()
	if err != nil {
		return fail(err)
	}
	if o.writers < 2 {
		return fail(fmt.Errorf("--writers must be at least 2"))
	}
	if o.count < 1 || o.control < 1 {
		return fail(fmt.Errorf("--count and --control must be at least 1"))
	}
	if o.timeout <= 0 {
		return fail(fmt.Errorf("--timeout must be greater than zero"))
	}
	if o.settle < 0 {
		return fail(fmt.Errorf("--settle must not be negative"))
	}

	sc := func(ctx context.Context) (scan.Report, error) { return t.analyze(ctx, true) }
	res, err := stress.Run(ctx, a, sc, stress.Config{
		Run: runID(), Writers: o.writers, Count: o.count, ControlCount: o.control,
		Settle: o.settle, PerAppend: o.timeout,
	})
	if err != nil {
		return fail(err)
	}

	if t.asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return fail(err)
		}
	} else {
		printStress(stdout, t, res)
	}
	switch res.Outcome {
	case stress.OutcomePass:
		return 0
	case stress.OutcomeFail:
		return 1
	}
	return 3
}

func printPhase(w io.Writer, name string, st stress.PhaseStats, d stress.Delta) {
	if st.Attempted == 0 {
		fmt.Fprintf(w, "  %-11s not run\n", name)
		return
	}
	fmt.Fprintf(w, "  %-11s %d writer(s), %d of %d appends succeeded, up to %d in flight at once, +%d entries → %s\n",
		name, st.Writers, st.Succeeded, st.Attempted, st.MaxOverlap, d.RowsAdded, strings.ToUpper(d.Verdict))
	if st.Failed > 0 {
		msgs := make([]string, 0, len(st.Errors))
		for m := range st.Errors {
			msgs = append(msgs, m)
		}
		sort.Slice(msgs, func(i, j int) bool { return st.Errors[msgs[i]] > st.Errors[msgs[j]] })
		if len(msgs) > 3 {
			msgs = msgs[:3]
		}
		for _, m := range msgs {
			fmt.Fprintf(w, "              %d× %s\n", st.Errors[m], clean(m))
		}
	}
}

func printStress(w io.Writer, t *target, res stress.Result) {
	fmt.Fprintf(w, "%s (run %s)\n", clean(t.describe()), res.Run)
	fmt.Fprintf(w, "  %-11s %d entries → %s\n", "baseline", res.BaselineRows, strings.ToUpper(res.BaselineVerdict))
	printPhase(w, "control", res.Control, res.ControlDelta)
	printPhase(w, "concurrent", res.Concurrent, res.ConcurrentDelta)
	fmt.Fprintf(w, "\nRESULT: %s — %s\n", strings.ToUpper(res.Outcome), clean(res.Reason))

	caused := res.ConcurrentDelta.Caused
	if len(res.ControlDelta.Caused) > 0 {
		caused = res.ControlDelta.Caused
	}
	if len(caused) > 0 {
		fmt.Fprintf(w, "\nDamage caused, %d chain(s):\n", len(caused))
		printChains(w, caused, t.maxChains)
	}
	if n := res.ControlDelta.UnreadableAdded + res.ConcurrentDelta.UnreadableAdded; n > 0 {
		fmt.Fprintf(w, "\n%d entr%s could not be parsed after the run: torn or interleaved writes.\n", n, plural(n))
	}
}
