// Command chaincheck checks whether a hash-chained log is still one chain.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"unicode"

	"github.com/anuclei/chaincheck/internal/scan"
	"github.com/anuclei/chaincheck/internal/source"
)

const usage = `chaincheck checks whether a hash-chained log is still one chain.

Usage:
  chaincheck scan   jsonl|sqlite|postgres [file] [flags]
  chaincheck stress jsonl|sqlite|postgres [file] --exec CMD | --url URL [flags]
  chaincheck version

scan reads a log and reports forks, reordering and broken links.
stress WRITES to the log through a command or request you supply: first one
append at a time, then from several writers at once, scanning in between.
Point it at a test instance, never at a log you need to keep.

Scan flags (both commands):
  --hash NAME           field or column holding each entry's own hash
  --prev NAME           field or column holding the predecessor's hash
  --line-hash sha256    jsonl only: entries store no hash of their own; an
                        entry's hash is the SHA-256 of its line
  --chain NAME          field or column that separates chains (tenant, session);
                        for sqlite and postgres, several columns separated
                        by commas
  --skip-unhashed       sqlite, postgres: leave out rows whose hash is NULL
                        and report how many, instead of refusing them
  --id NAME             field or column to identify entries in the report
  --table NAME          table to read (sqlite, postgres)
  --order-by COLS       order the project's own verifier reads the table in,
                        e.g. "id" or "timestamp, id" (sqlite, postgres)
  --dsn URL             Postgres connection string; defaults to $CHAINCHECK_DSN
  --genesis VALUE       extra predecessor value meaning "first entry"; repeatable
  --verifier-count N    entries the project's own verifier reported checking
  --json                print the full report as JSON
  --max-chains N        chains to detail in the text report (default 10)

Stress flags:
  --exec CMD            shell command that performs one append
  --url URL             send one HTTP request per append instead
  --method M            HTTP method (default POST)
  --body TEXT           HTTP request body
  --header "N: v"       HTTP header; repeatable
  --writers N           concurrent writers (default 8)
  --count N             appends per writer (default 25)
  --control N           appends in the single-writer control (default 20)
  --settle DURATION     wait before each scan, for logs that buffer writes
  --timeout DURATION    limit per append (default 30s)

In --exec, --url, --body and --header, {writer}, {n}, {phase} and {run} are
replaced with the writer number, the append number, "control" or "concurrent",
and an id unique to this run.

For jsonl, --hash and --prev are detected from common names when omitted, and
may be dotted paths such as data.prev_hash. Entries are read in file order.

Exit status: 0 nothing found (stress: pass), 1 something found or no entries read
(stress: fail), 2 could not run, 3 stress was inconclusive.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// target holds the flags that say which log to read and how.
type target struct {
	kind, positional                           string
	hash, prev, chain, id, table, orderBy, dsn string
	lineHash                                   string
	genesis                                    multi
	verifierCount, maxChains                   int
	asJSON                                     bool
	skipUnhashed                               bool
}

func (t *target) register(fs *flag.FlagSet) {
	fs.StringVar(&t.hash, "hash", "", "")
	fs.StringVar(&t.prev, "prev", "", "")
	fs.StringVar(&t.lineHash, "line-hash", "", "")
	fs.StringVar(&t.chain, "chain", "", "")
	fs.StringVar(&t.id, "id", "", "")
	fs.StringVar(&t.table, "table", "", "")
	fs.StringVar(&t.orderBy, "order-by", "", "")
	fs.StringVar(&t.dsn, "dsn", "", "")
	fs.Var(&t.genesis, "genesis", "")
	fs.IntVar(&t.verifierCount, "verifier-count", -1, "")
	fs.IntVar(&t.maxChains, "max-chains", 10, "")
	fs.BoolVar(&t.asJSON, "json", false, "")
	fs.BoolVar(&t.skipUnhashed, "skip-unhashed", false, "")
}

// check validates the target before anything is run against it.
func (t *target) check() error {
	switch t.kind {
	case "jsonl", "sqlite":
		if t.positional == "" {
			return fmt.Errorf("%s needs a file", t.kind)
		}
	case "postgres":
		if t.dsn == "" {
			t.dsn = os.Getenv("CHAINCHECK_DSN")
		}
		if t.dsn == "" {
			return fmt.Errorf("postgres needs --dsn or $CHAINCHECK_DSN")
		}
	default:
		return fmt.Errorf("unknown log type %q; use jsonl, sqlite or postgres", t.kind)
	}
	// Everything below is checked here, before any command runs, so that
	// stress never writes to a log and only then finds the scan cannot work.
	if t.kind == "jsonl" {
		if t.lineHash != "" && t.lineHash != "sha256" {
			return fmt.Errorf("--line-hash %q is not supported; use sha256", t.lineHash)
		}
		for flagName, v := range map[string]string{"--table": t.table, "--order-by": t.orderBy, "--dsn": t.dsn} {
			if v != "" {
				return fmt.Errorf("%s does not apply to jsonl", flagName)
			}
		}
		if t.skipUnhashed {
			return fmt.Errorf("--skip-unhashed does not apply to jsonl")
		}
		return nil
	}
	if t.lineHash != "" {
		return fmt.Errorf("--line-hash only applies to jsonl")
	}
	return t.sqlSpec().Validate()
}

func (t *target) sqlSpec() source.SQLSpec {
	s := sqlSpec(t.table, t.hash, t.prev, t.orderBy, t.chain, t.id)
	s.SkipUnhashed = t.skipUnhashed
	return s
}

func (t *target) describe() string {
	switch t.kind {
	case "jsonl":
		return t.positional
	case "sqlite":
		return t.positional + " table " + t.table
	}
	return "postgres table " + t.table
}

// read loads the log. missingOK lets a file that does not exist yet count as
// an empty log, which is how a stress run against a fresh log starts.
func (t *target) read(ctx context.Context, missingOK bool) ([]scan.Row, []scan.Unreadable, int, error) {
	switch t.kind {
	case "jsonl":
		f, err := os.Open(t.positional)
		if err != nil {
			if missingOK && os.IsNotExist(err) {
				return nil, nil, 0, nil
			}
			return nil, nil, 0, err
		}
		defer f.Close()
		rows, bad, err := source.ReadJSONL(f, source.JSONLFields{Hash: t.hash, Prev: t.prev, Chain: t.chain, ID: t.id, LineHash: t.lineHash})
		return rows, bad, 0, err
	case "sqlite":
		if _, err := os.Stat(t.positional); err != nil {
			if missingOK && os.IsNotExist(err) {
				return nil, nil, 0, nil
			}
			return nil, nil, 0, err
		}
		rows, unhashed, err := source.ReadSQLite(ctx, t.positional, t.sqlSpec())
		return rows, nil, unhashed, err
	}
	rows, unhashed, err := source.ReadPostgres(ctx, t.dsn, t.sqlSpec())
	return rows, nil, unhashed, err
}

func (t *target) analyze(ctx context.Context, missingOK bool) (scan.Report, error) {
	rows, bad, unhashed, err := t.read(ctx, missingOK)
	if err != nil {
		return scan.Report{}, err
	}
	return scan.Analyze(rows, scan.Options{Genesis: t.genesis, VerifierCount: t.verifierCount, Unreadable: bad, Unhashed: unhashed}), nil
}

// version reports the module version the binary was built from.
func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(stdout, "chaincheck", version())
		return 0
	}
	if len(args) < 2 || (args[0] != "scan" && args[0] != "stress") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	t := &target{kind: args[1]}
	rest := args[2:]

	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	t.register(fs)
	var so stressOpts
	if args[0] == "stress" {
		so.register(fs)
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "chaincheck:", clean(err.Error()))
		return 2
	}
	// The file and the flags may come in any order. Go's flag package stops
	// at the first non-flag argument, so keep parsing past it; otherwise every
	// flag after the file name would be dropped without a word.
	for {
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		if t.positional != "" {
			return fail(fmt.Errorf("unexpected argument %q (the log is already %q)", fs.Arg(0), t.positional))
		}
		t.positional = fs.Arg(0)
		rest = fs.Args()[1:]
	}
	if t.kind == "postgres" && t.positional != "" {
		return fail(fmt.Errorf("unexpected argument %q; postgres takes --dsn, not a file", t.positional))
	}
	if err := t.check(); err != nil {
		return fail(err)
	}
	ctx := context.Background()

	if args[0] == "stress" {
		return runStress(ctx, t, so, stdout, fail)
	}

	rep, err := t.analyze(ctx, false)
	if err != nil {
		return fail(err)
	}
	if t.asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return fail(err)
		}
	} else {
		printText(stdout, t.describe(), rep, t.maxChains)
	}
	// An empty scan must not pass: "checked nothing" is not "found nothing".
	if rep.Rows == 0 || !rep.Clean() {
		return 1
	}
	return 0
}

func sqlSpec(table, hash, prev, orderBy, chain, id string) source.SQLSpec {
	if hash == "" {
		hash = "hash"
	}
	if prev == "" {
		prev = "prev_hash"
	}
	return source.SQLSpec{Table: table, Hash: hash, Prev: prev, OrderBy: orderBy, Chain: chain, ID: id}
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16] + "…"
	}
	return h
}

func printText(w io.Writer, what string, rep scan.Report, maxChains int) {
	fmt.Fprintf(w, "%s: %d entries in %d chain(s)\n", clean(what), rep.Rows, rep.Chains)
	if rep.Rows == 0 {
		fmt.Fprintln(w, "RESULT: nothing to check (no entries read)")
	} else if rep.Clean() {
		fmt.Fprintln(w, "RESULT: ok — every chain is a single line, stored in link order")
	} else if rep.Verdict == scan.VerdictOK {
		// The chains are sound but something else is wrong (the verifier's
		// count does not match). Never print a bare OK next to a failing exit.
		fmt.Fprintln(w, "RESULT: CHAINS OK, BUT SEE BELOW — the scan found a problem that is not in the chains themselves")
	} else {
		var parts []string
		for _, v := range []string{scan.VerdictForked, scan.VerdictBroken, scan.VerdictReordered, scan.VerdictOK} {
			if n := rep.Counts[v]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, v))
			}
		}
		fmt.Fprintf(w, "RESULT: %s (chains: %s)\n", strings.ToUpper(rep.Verdict), strings.Join(parts, ", "))
	}
	if rep.Unhashed > 0 {
		fmt.Fprintf(w, "note: %d entr%s with no hash left out of the scan (--skip-unhashed); they are outside any chain and were not checked\n",
			rep.Unhashed, plural(rep.Unhashed))
	}
	for _, f := range rep.Global {
		fmt.Fprintf(w, "\n%s: %s\n", f.Kind, clean(f.Detail))
		if len(f.IDs) > 0 {
			more := ""
			if f.Count > len(f.IDs) {
				more = fmt.Sprintf(" and %d more", f.Count-len(f.IDs))
			}
			fmt.Fprintf(w, "    entries: %s%s\n", clean(strings.Join(f.IDs, ", ")), more)
		}
	}

	printChains(w, rep.PerChain, maxChains)

	switch rep.Verdict {
	case scan.VerdictReordered:
		fmt.Fprintln(w, "\nReordered means the links still form one line, but the entries are stored in a different order.")
		fmt.Fprintln(w, "A verifier that walks in stored order will report tampering that did not happen.")
	case scan.VerdictForked:
		fmt.Fprintln(w, "\nForked means the log is no longer one line: several entries follow the same predecessor.")
		fmt.Fprintln(w, "Concurrent writers that each read the same chain head produce this without any tampering.")
	}
}

func printChains(w io.Writer, chains []scan.ChainReport, maxChains int) {
	shown := 0
	for _, c := range chains {
		if c.Verdict == scan.VerdictOK && len(c.Findings) == 0 {
			continue
		}
		if shown == maxChains {
			fmt.Fprintf(w, "\n… more chains with findings not shown; use --max-chains or --json\n")
			break
		}
		shown++
		name := c.Chain
		if name == "" {
			name = "(single chain)"
		}
		fmt.Fprintf(w, "\nchain %s: %s, %d entries\n", clean(name), strings.ToUpper(c.Verdict), c.Rows)
		if c.WalkBreaks > 0 {
			fmt.Fprintf(w, "  a verifier walking in stored order fails at %d entr%s, first at %s\n",
				c.WalkBreaks, plural(c.WalkBreaks), clean(c.FirstWalkBreak))
		}
		for _, f := range c.Findings {
			line := "  " + f.Kind + ": " + f.Detail
			if f.Hash != "" {
				line += " (" + clean(short(f.Hash)) + ")"
			}
			fmt.Fprintln(w, line)
			if len(f.IDs) > 0 {
				more := ""
				if f.Count > len(f.IDs) {
					more = fmt.Sprintf(" and %d more", f.Count-len(f.IDs))
				}
				fmt.Fprintf(w, "    entries: %s%s\n", clean(strings.Join(f.IDs, ", ")), more)
			}
		}
	}
}

// clean makes a value from the log safe to print on a terminal. Chain names,
// entry ids and hashes come from the log being scanned, which may be hostile;
// printed raw, control characters in them could rewrite the screen or hide the
// result. Anything that is not printable is shown as an escape instead.
func clean(s string) string {
	ok := true
	for _, r := range s {
		if !unicode.IsPrint(r) {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	q := strconv.QuoteToASCII(s)
	return q[1 : len(q)-1]
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}
