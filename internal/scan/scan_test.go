package scan

import "testing"

func r(id, hash, prev string) Row { return Row{ID: id, Hash: hash, Prev: prev} }
func root(id, hash string) Row    { return Row{ID: id, Hash: hash, PrevNull: true} }

func kinds(cr ChainReport) map[string]int {
	m := map[string]int{}
	for _, f := range cr.Findings {
		m[f.Kind] += f.Count
	}
	return m
}

func none() Options { return Options{VerifierCount: -1} }

func TestLinearChainIsOK(t *testing.T) {
	rep := Analyze([]Row{root("1", "a"), r("2", "b", "a"), r("3", "c", "b")}, none())
	if !rep.Clean() || rep.PerChain[0].WalkBreaks != 0 {
		t.Fatalf("want clean, got %+v", rep)
	}
}

func TestGenesisSpellings(t *testing.T) {
	for _, g := range []string{"", "0", "0000000000000000", "genesis", "GENESIS"} {
		rep := Analyze([]Row{r("1", "a", g), r("2", "b", "a")}, none())
		if !rep.Clean() {
			t.Errorf("genesis %q: want clean, got %s", g, rep.Verdict)
		}
	}
	rep := Analyze([]Row{r("1", "a", "START"), r("2", "b", "a")}, Options{Genesis: []string{"START"}, VerifierCount: -1})
	if !rep.Clean() {
		t.Errorf("custom genesis: want clean, got %s", rep.Verdict)
	}
}

func TestForkTwoEntriesSharePredecessor(t *testing.T) {
	rep := Analyze([]Row{root("1", "a"), r("2", "b", "a"), r("3", "c", "a")}, none())
	cr := rep.PerChain[0]
	if cr.Verdict != VerdictForked || kinds(cr)[KindFork] != 2 {
		t.Fatalf("want fork of 2, got %s %+v", cr.Verdict, cr.Findings)
	}
}

// Two writers that each start from an empty log: two roots, each line intact.
func TestTwoWritersEachStartTheirOwnChain(t *testing.T) {
	rep := Analyze([]Row{root("1", "a"), r("2", "b", "a"), root("3", "x"), r("4", "y", "x")}, none())
	cr := rep.PerChain[0]
	k := kinds(cr)
	if cr.Verdict != VerdictForked || k[KindMultipleRoots] != 2 || k[KindFork] != 0 {
		t.Fatalf("want multiple_roots only, got %s %+v", cr.Verdict, cr.Findings)
	}
	if cr.WalkBreaks != 1 || cr.FirstWalkBreak != "3" {
		t.Fatalf("want one walk break at 3, got %d at %s", cr.WalkBreaks, cr.FirstWalkBreak)
	}
}

// Links form one line, storage order differs: must not be called a fork.
func TestReorderedIsNotAFork(t *testing.T) {
	rep := Analyze([]Row{root("1", "a"), r("2", "c", "b"), r("3", "b", "a"), r("4", "d", "c")}, none())
	cr := rep.PerChain[0]
	k := kinds(cr)
	if cr.Verdict != VerdictReordered || k[KindFork] != 0 || k[KindMultipleRoots] != 0 {
		t.Fatalf("want reordered with no fork, got %s %+v", cr.Verdict, cr.Findings)
	}
	if k[KindOrderMismatch] == 0 || cr.WalkBreaks == 0 {
		t.Fatalf("want order mismatches and walk breaks, got %+v", cr)
	}
}

func TestReorderedWithRootNotFirst(t *testing.T) {
	rep := Analyze([]Row{r("1", "b", "a"), root("2", "a"), r("3", "c", "b")}, none())
	if v := rep.PerChain[0].Verdict; v != VerdictReordered {
		t.Fatalf("want reordered, got %s %+v", v, rep.PerChain[0].Findings)
	}
}

func TestDanglingLinkIsBroken(t *testing.T) {
	rep := Analyze([]Row{root("1", "a"), r("2", "b", "a"), r("3", "c", "zzz")}, none())
	cr := rep.PerChain[0]
	if cr.Verdict != VerdictBroken || kinds(cr)[KindDangling] != 1 {
		t.Fatalf("want broken with one dangling link, got %s %+v", cr.Verdict, cr.Findings)
	}
}

// A rotated log starts mid-chain; that alone is not a defect.
func TestPartialLogStartingMidChain(t *testing.T) {
	rep := Analyze([]Row{r("1", "b", "a"), r("2", "c", "b")}, none())
	cr := rep.PerChain[0]
	if cr.Verdict != VerdictOK || kinds(cr)[KindMidChainStart] != 1 {
		t.Fatalf("want ok with a mid-chain note, got %s %+v", cr.Verdict, cr.Findings)
	}
}

func TestDuplicateHashIsBroken(t *testing.T) {
	rep := Analyze([]Row{root("1", "a"), r("2", "b", "a"), r("3", "b", "b")}, none())
	cr := rep.PerChain[0]
	if cr.Verdict != VerdictBroken || kinds(cr)[KindDuplicateHash] != 2 {
		t.Fatalf("want broken with duplicate hash, got %s %+v", cr.Verdict, cr.Findings)
	}
}

func TestChainsAreCheckedSeparately(t *testing.T) {
	rows := []Row{
		{Chain: "s1", ID: "1", Hash: "a", PrevNull: true},
		{Chain: "s2", ID: "2", Hash: "x", PrevNull: true},
		{Chain: "s1", ID: "3", Hash: "b", Prev: "a"},
		{Chain: "s2", ID: "4", Hash: "y", Prev: "x"},
		{Chain: "s2", ID: "5", Hash: "z", Prev: "x"},
	}
	rep := Analyze(rows, none())
	if rep.Chains != 2 || rep.Counts[VerdictOK] != 1 || rep.Counts[VerdictForked] != 1 || rep.Verdict != VerdictForked {
		t.Fatalf("want one ok and one forked chain, got %+v", rep)
	}
}

func TestVerifierCoverage(t *testing.T) {
	rows := []Row{root("1", "a"), r("2", "b", "a")}
	if rep := Analyze(rows, Options{VerifierCount: 2}); !rep.Clean() {
		t.Fatalf("matching count should be clean, got %+v", rep.Global)
	}
	rep := Analyze(rows, Options{VerifierCount: 0})
	if rep.Clean() || len(rep.Global) != 1 || rep.Global[0].Kind != KindCoverage {
		t.Fatalf("want a coverage finding, got %+v", rep.Global)
	}
	if rep.Verdict != VerdictOK {
		t.Fatalf("coverage must not change the chain verdict, got %s", rep.Verdict)
	}
}

func TestEmptyInput(t *testing.T) {
	rep := Analyze(nil, none())
	if rep.Rows != 0 || rep.Chains != 0 || rep.Verdict != VerdictOK {
		t.Fatalf("unexpected report for empty input: %+v", rep)
	}
}

// A first entry cut off from its predecessor, followed by a separate chain
// that starts from scratch, is two lines, not one.
func TestMidChainStartPlusRootIsNotOK(t *testing.T) {
	rep := Analyze([]Row{r("1", "x1", "gone"), root("2", "a1"), r("3", "b1", "a1")}, none())
	cr := rep.PerChain[0]
	if cr.Verdict != VerdictForked || kinds(cr)[KindMultipleRoots] != 2 {
		t.Fatalf("want forked with two starting points, got %s %+v", cr.Verdict, cr.Findings)
	}
	if rep.Clean() {
		t.Fatal("a spliced log must not be clean")
	}
}

func TestUnreadableEntriesMakeTheLogBroken(t *testing.T) {
	rows := []Row{root("1", "a"), r("2", "b", "a")}
	rep := Analyze(rows, Options{VerifierCount: -1, Unreadable: []Unreadable{{ID: "line 3", Reason: "not a JSON object"}}})
	if rep.Clean() || rep.Verdict != VerdictBroken || rep.Unreadable != 1 {
		t.Fatalf("want broken with one unreadable entry, got %+v", rep)
	}
	if len(rep.Global) != 1 || rep.Global[0].Kind != KindUnreadable || rep.Global[0].IDs[0] != "line 3" {
		t.Fatalf("unexpected findings: %+v", rep.Global)
	}
}
