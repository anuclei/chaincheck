// Package scan checks the structure of a hash-chained log: whether the links
// between entries form one unbroken line, and whether the order the entries
// are stored in matches the order they were linked in.
//
// It reads only each entry's own hash and the hash it names as its
// predecessor. It never recomputes a hash, so it needs no knowledge of how a
// particular project hashes its entries, and it cannot tell whether an entry's
// content was edited. It answers a narrower question: is this still a chain?
package scan

import (
	"sort"
	"strconv"
	"strings"
)

// Row is one log entry as the scanner sees it.
type Row struct {
	// Chain names the chain the entry belongs to (a tenant, a session). Empty
	// when the log holds a single chain.
	Chain string
	// ID identifies the entry in reports (a primary key, a line number).
	ID string
	// Hash is the entry's own hash.
	Hash string
	// Prev is the hash the entry names as its predecessor. PrevNull is true
	// when the stored value was NULL or absent.
	Prev     string
	PrevNull bool
}

// Options tunes how predecessor values are read.
type Options struct {
	// Genesis lists extra predecessor values that mean "first entry", beyond
	// the built-in ones (NULL, empty, all zeros, "genesis").
	Genesis []string
	// VerifierCount is the number of entries the project's own verifier said
	// it checked. Negative means not supplied.
	VerifierCount int
	// Unreadable lists entries that could not be parsed at all (a torn or
	// interleaved line). They are not part of any chain, and their presence
	// alone makes the log broken.
	Unreadable []Unreadable
	// Unhashed is how many entries the reader left out because they carry no
	// hash at all. They are outside any chain, so they are counted and
	// reported, not judged.
	Unhashed int
}

// Unreadable is one entry the reader could not parse.
type Unreadable struct {
	ID     string
	Reason string
}

// Kinds of finding.
const (
	KindFork          = "fork"
	KindMultipleRoots = "multiple_roots"
	KindDangling      = "dangling_link"
	KindDuplicateHash = "duplicate_hash"
	KindOrderMismatch = "order_mismatch"
	KindMidChainStart = "starts_mid_chain"
	KindCoverage      = "verifier_coverage"
	KindUnreadable    = "unreadable_entry"
)

// Verdicts, from worst to best.
const (
	VerdictForked    = "forked"
	VerdictBroken    = "broken"
	VerdictReordered = "reordered"
	VerdictOK        = "ok"
)

// Finding is one structural problem.
type Finding struct {
	Kind string `json:"kind"`
	// Hash is the value the finding is about: the shared predecessor for a
	// fork, the unmatched predecessor for a dangling link, the repeated hash
	// for a duplicate. Empty for the others.
	Hash string `json:"hash,omitempty"`
	// IDs are the entries involved, in stored order.
	IDs []string `json:"ids,omitempty"`
	// Count is how many entries are involved (IDs may be truncated).
	Count  int    `json:"count"`
	Detail string `json:"detail"`
}

// ChainReport is the result for one chain.
type ChainReport struct {
	Chain   string `json:"chain"`
	Rows    int    `json:"rows"`
	Verdict string `json:"verdict"`
	// WalkBreaks is how many entries fail the usual check "my predecessor is
	// the entry stored just before me". It is what a simple verifier that
	// walks the log in stored order would trip over.
	WalkBreaks int `json:"walk_breaks"`
	// FirstWalkBreak is the ID of the first such entry.
	FirstWalkBreak string    `json:"first_walk_break,omitempty"`
	Findings       []Finding `json:"findings,omitempty"`
}

// Report is the result for a whole scan.
type Report struct {
	Rows     int            `json:"rows"`
	Chains   int            `json:"chains"`
	Verdict  string         `json:"verdict"`
	Counts   map[string]int `json:"chains_by_verdict"`
	Global   []Finding      `json:"findings,omitempty"`
	PerChain []ChainReport  `json:"chain_reports"`
	// Unreadable is how many entries could not be parsed.
	Unreadable int `json:"unreadable_entries"`
	// Unhashed is how many entries were left out for having no hash.
	Unhashed int `json:"unhashed_entries_skipped"`
}

// Clean reports whether nothing at all was found.
func (r Report) Clean() bool {
	return r.Verdict == VerdictOK && len(r.Global) == 0
}

const maxIDs = 8

func isGenesis(r Row, extra map[string]bool) bool {
	if r.PrevNull || r.Prev == "" {
		return true
	}
	if extra[r.Prev] {
		return true
	}
	if strings.EqualFold(r.Prev, "genesis") {
		return true
	}
	return strings.Trim(r.Prev, "0") == ""
}

func capIDs(ids []string) []string {
	if len(ids) > maxIDs {
		return ids[:maxIDs]
	}
	return ids
}

// Analyze checks rows, which must be in the order the log's own verifier
// reads them, and returns a report. Rows of different chains may be
// interleaved; each chain is checked on its own.
func Analyze(rows []Row, opt Options) Report {
	extra := map[string]bool{}
	for _, g := range opt.Genesis {
		extra[g] = true
	}

	var order []string
	byChain := map[string][]Row{}
	for _, r := range rows {
		if _, ok := byChain[r.Chain]; !ok {
			order = append(order, r.Chain)
		}
		byChain[r.Chain] = append(byChain[r.Chain], r)
	}
	sort.Strings(order)

	rep := Report{Rows: len(rows), Chains: len(order), Counts: map[string]int{}, Unhashed: opt.Unhashed}
	rank := map[string]int{VerdictOK: 0, VerdictReordered: 1, VerdictBroken: 2, VerdictForked: 3}
	rep.Verdict = VerdictOK
	for _, c := range order {
		cr := analyzeChain(c, byChain[c], extra)
		rep.PerChain = append(rep.PerChain, cr)
		rep.Counts[cr.Verdict]++
		if rank[cr.Verdict] > rank[rep.Verdict] {
			rep.Verdict = cr.Verdict
		}
	}

	if n := len(opt.Unreadable); n > 0 {
		rep.Unreadable = n
		ids := make([]string, 0, n)
		for _, u := range opt.Unreadable {
			ids = append(ids, u.ID)
		}
		rep.Global = append(rep.Global, Finding{
			Kind: KindUnreadable, IDs: capIDs(ids), Count: n,
			Detail: countOf(n, "entry", "entries") + " could not be parsed (" + opt.Unreadable[0].Reason +
				"); writers whose output interleaved, or a write cut short, produce this",
		})
		if rank[rep.Verdict] < rank[VerdictBroken] {
			rep.Verdict = VerdictBroken
		}
	}

	if opt.VerifierCount >= 0 && opt.VerifierCount != len(rows) {
		rep.Global = append(rep.Global, Finding{
			Kind:  KindCoverage,
			Count: opt.VerifierCount,
			Detail: "the project's verifier reported checking " + itoa(opt.VerifierCount) +
				" entries, but the log holds " + itoa(len(rows)) +
				"; a verifier that reads a different set of entries can pass without checking this log",
		})
	}
	return rep
}

func analyzeChain(name string, rows []Row, extra map[string]bool) ChainReport {
	cr := ChainReport{Chain: name, Rows: len(rows)}

	byHash := map[string][]string{}
	for _, r := range rows {
		byHash[r.Hash] = append(byHash[r.Hash], r.ID)
	}

	// Duplicate hashes.
	var dupHashes []string
	for h, ids := range byHash {
		if len(ids) > 1 {
			dupHashes = append(dupHashes, h)
		}
	}
	sort.Strings(dupHashes)
	for _, h := range dupHashes {
		ids := byHash[h]
		cr.Findings = append(cr.Findings, Finding{
			Kind: KindDuplicateHash, Hash: h, IDs: capIDs(ids), Count: len(ids),
			Detail: itoa(len(ids)) + " entries carry the same hash",
		})
	}

	// Group entries by the predecessor they name.
	var roots []string
	children := map[string][]string{}
	var childOrder []string
	for _, r := range rows {
		if isGenesis(r, extra) {
			roots = append(roots, r.ID)
			continue
		}
		if _, ok := children[r.Prev]; !ok {
			childOrder = append(childOrder, r.Prev)
		}
		children[r.Prev] = append(children[r.Prev], r.ID)
	}

	forked := false
	for _, p := range childOrder {
		ids := children[p]
		if len(ids) > 1 {
			forked = true
			cr.Findings = append(cr.Findings, Finding{
				Kind: KindFork, Hash: p, IDs: capIDs(ids), Count: len(ids),
				Detail: itoa(len(ids)) + " entries name the same predecessor",
			})
		}
	}
	// Walk in stored order, as a simple verifier would.
	broken := false
	midStart := ""
	var mismatchIDs []string
	for i, r := range rows {
		gen := isGenesis(r, extra)
		var walkOK bool
		if i == 0 {
			walkOK = gen
		} else {
			walkOK = !gen && r.Prev == rows[i-1].Hash
		}
		if walkOK {
			continue
		}
		cr.WalkBreaks++
		if cr.FirstWalkBreak == "" {
			cr.FirstWalkBreak = r.ID
		}
		if gen {
			continue // a starting point that is not stored first; judged below
		}
		if _, exists := byHash[r.Prev]; exists {
			mismatchIDs = append(mismatchIDs, r.ID)
			continue
		}
		if i == 0 {
			midStart = r.ID
			cr.Findings = append(cr.Findings, Finding{
				Kind: KindMidChainStart, Hash: r.Prev, IDs: []string{r.ID}, Count: 1,
				Detail: "the first entry names a predecessor that is not in the scanned data; " +
					"expected when scanning a rotated or partial log",
			})
			continue
		}
		broken = true
		cr.Findings = append(cr.Findings, Finding{
			Kind: KindDangling, Hash: r.Prev, IDs: []string{r.ID}, Count: 1,
			Detail: "the entry names a predecessor that matches no entry in this chain",
		})
	}
	// A chain has one starting point: either one entry marked as first, or a
	// first entry whose predecessor lies outside the scanned data. More than
	// one means the log is several separate lines, not one.
	starts := roots
	if midStart != "" {
		starts = append([]string{midStart}, roots...)
	}
	if len(starts) > 1 {
		forked = true
		cr.Findings = append(cr.Findings, Finding{
			Kind: KindMultipleRoots, IDs: capIDs(starts), Count: len(starts),
			Detail: itoa(len(starts)) + " entries start a chain here (marked as first, or naming a " +
				"predecessor outside the scanned data); writers that each started their own chain " +
				"produce this, and so do logs that deliberately store unchained entries",
		})
	}
	if len(mismatchIDs) > 0 {
		cr.Findings = append(cr.Findings, Finding{
			Kind: KindOrderMismatch, IDs: capIDs(mismatchIDs), Count: len(mismatchIDs),
			Detail: itoa(len(mismatchIDs)) + " entries link to a real entry that is not the one stored just before them",
		})
	}
	if len(dupHashes) > 0 {
		broken = true
	}

	switch {
	case forked:
		cr.Verdict = VerdictForked
	case broken:
		cr.Verdict = VerdictBroken
	case len(mismatchIDs) > 0:
		cr.Verdict = VerdictReordered
	default:
		cr.Verdict = VerdictOK
	}
	return cr
}

func itoa(n int) string { return strconv.Itoa(n) }

func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return itoa(n) + " " + many
}
