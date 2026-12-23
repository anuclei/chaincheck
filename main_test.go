package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func cli(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

const okLog = `{"hash":"a1","prev_hash":null}
{"hash":"b1","prev_hash":"a1"}
`

// Flags must take effect wherever they sit relative to the file name.
func TestFlagsAreHonouredInAnyOrder(t *testing.T) {
	p := write(t, "ok.jsonl", okLog)
	orders := [][]string{
		{"scan", "jsonl", p, "--hash", "hash", "--verifier-count", "5"},
		{"scan", "jsonl", "--hash", "hash", p, "--verifier-count", "5"},
		{"scan", "jsonl", "--hash", "hash", "--verifier-count", "5", p},
	}
	for _, args := range orders {
		code, out, _ := cli(args...)
		if code != 1 || !strings.Contains(out, "verifier_coverage") {
			t.Errorf("%v: exit %d, output %q", args[2:], code, out)
		}
	}
	if code, _, errOut := cli("scan", "jsonl", p, "extra.jsonl"); code != 2 || !strings.Contains(errOut, "unexpected argument") {
		t.Errorf("a second file must be rejected, got exit %d %q", code, errOut)
	}
}

// A failing exit must never sit next to a bare "RESULT: OK".
func TestResultLineAgreesWithExitCode(t *testing.T) {
	p := write(t, "ok.jsonl", okLog)
	code, out, _ := cli("scan", "jsonl", p, "--verifier-count", "5")
	first := strings.SplitN(out, "\n", 3)[1]
	if code != 1 || strings.HasPrefix(first, "RESULT: OK") || strings.HasPrefix(first, "RESULT: ok") {
		t.Fatalf("exit %d with result line %q", code, first)
	}
	code, out, _ = cli("scan", "jsonl", p)
	if code != 0 || !strings.Contains(out, "RESULT: ok") {
		t.Fatalf("clean log: exit %d, %q", code, out)
	}
}

func TestSplicedAndTornLogsFail(t *testing.T) {
	spliced := write(t, "s.jsonl", `{"hash":"x1","prev_hash":"gone"}
{"hash":"a1","prev_hash":null}
{"hash":"b1","prev_hash":"a1"}
`)
	if code, out, _ := cli("scan", "jsonl", spliced); code != 1 || !strings.Contains(out, "FORKED") {
		t.Errorf("spliced: exit %d, %q", code, out)
	}
	torn := write(t, "t.jsonl", `{"hash":"a1","prev_hash":null}
{"hash":"b1","prev_ha
{"hash":"c1","prev_hash":"b1"}
`)
	code, out, _ := cli("scan", "jsonl", torn)
	if code != 1 || !strings.Contains(out, "unreadable_entry") || !strings.Contains(out, "line 2") {
		t.Errorf("torn: exit %d, %q", code, out)
	}
}

// stress must refuse bad scan settings before it performs a single append.
func TestStressValidatesBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	side := filepath.Join(dir, "ran")
	cases := [][]string{
		{"stress", "sqlite", filepath.Join(dir, "new.db"), "--table", "log", "--exec", "echo x >> " + side},
		{"stress", "sqlite", filepath.Join(dir, "new.db"), "--table", "log; drop", "--order-by", "id", "--exec", "echo x >> " + side},
		{"stress", "jsonl", filepath.Join(dir, "new.jsonl"), "--line-hash", "md5", "--exec", "echo x >> " + side},
		{"stress", "jsonl", filepath.Join(dir, "new.jsonl"), "--timeout", "0", "--exec", "echo x >> " + side},
		{"stress", "postgres", "--dsn", "postgres://x@127.0.0.1:1/x", "--table", "t", "--order-by", "id", "--line-hash", "sha256", "--exec", "echo x >> " + side},
	}
	for _, args := range cases {
		code, _, errOut := cli(args...)
		if code != 2 {
			t.Errorf("%v: want exit 2, got %d (%s)", args[1:5], code, errOut)
		}
		if _, err := os.Stat(side); err == nil {
			t.Fatalf("%v: an append ran before validation failed", args[1:5])
		}
	}
}

// Values from the log are printed, so they must not carry terminal controls.
func TestOutputEscapesControlCharacters(t *testing.T) {
	if got := clean("plain-id_01"); got != "plain-id_01" {
		t.Errorf("printable text changed: %q", got)
	}
	if got := clean("a\x1b[2Jb"); strings.ContainsRune(got, 0x1b) {
		t.Errorf("escape character survived: %q", got)
	}
	p := write(t, "evil.jsonl", `{"id":"\u001b[2J\u001b[1;1HRESULT: ok","hash":"a1","prev_hash":null}
{"id":"two","hash":"b1","prev_hash":"a1"}
{"id":"three","hash":"c1","prev_hash":"a1"}
`)
	_, out, _ := cli("scan", "jsonl", p, "--id", "id", "--chain", "id")
	if strings.ContainsRune(out, 0x1b) {
		t.Fatalf("raw escape character reached the output: %q", out)
	}
}

func TestVersion(t *testing.T) {
	for _, arg := range []string{"version", "--version"} {
		code, out, errOut := cli(arg)
		if code != 0 || !strings.HasPrefix(out, "chaincheck ") || strings.TrimSpace(out) == "chaincheck" || errOut != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", arg, code, out, errOut)
		}
	}
	// It takes no arguments, and the usage text mentions it.
	if code, _, errOut := cli("version", "extra"); code != 2 || !strings.Contains(errOut, "chaincheck version") {
		t.Errorf("version with an argument: exit %d %q", code, errOut)
	}
}
