<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/chaincheck-on-dark.png">
    <img src="assets/chaincheck.png" alt="chaincheck" width="420">
  </picture>
</p>

# chaincheck

Checks whether a hash-chained audit log is still one chain.

Many systems make their audit log tamper-evident by storing, in every entry,
the hash of the entry before it. That works as long as entries are written one
at a time. When two writers append at once, a log can end up with two entries
that follow the same predecessor, or with entries stored in a different order
than they were linked. Nobody tampered with anything, but the log's own
verifier now reports tampering, and from then on a real edit is hard to tell
from the noise.

`chaincheck scan` reads a log and tells you which of these has happened.
`chaincheck stress` drives a log with several writers at once and tells you
whether they cause it.

## What it reports

| Verdict | Meaning |
|---|---|
| `ok` | Every chain is a single line, stored in link order. |
| `reordered` | The links still form one line, but entries are stored in a different order. A verifier that walks in stored order will fail. |
| `forked` | Several entries follow the same predecessor, or several entries claim to be the first. The log is no longer one line. |
| `broken` | An entry names a predecessor that does not exist, or two entries carry the same hash. |

Telling `reordered` apart from `forked` matters because the fixes differ. A
reordered log needs its writes and its sequence numbers assigned under the same
lock. A forked log needs writers to stop reading the chain head without one.

It also reports:

- **`walk_breaks`**: how many entries a simple verifier, walking the log in
  stored order, would trip over, and where the first one is.
- **`unreadable_entry`**: lines in a JSON-lines log that cannot be parsed.
  Writers whose output interleaved, or a write that was cut short, leave
  these behind. They make the log `broken`; the scan carries on past them.
- **`verifier_coverage`**: if you pass `--verifier-count N` (the number of
  entries the project's own verifier said it checked) and that differs from the
  number of entries in the log, the verifier is not reading this log.

## What it does not do

- It never recomputes a project's hash formula. It reads only each entry's
  hash and the hash it names as its predecessor (with `--line-hash`, the
  entry's hash is the digest of its raw line), so it works on any project's log without knowing
  how that project hashes entries. The cost is that it **cannot detect an
  edited entry**. Use the project's own verifier for that.
- It cannot detect entries removed from the end of a log, or a log that was
  rewritten and re-linked from scratch. No structural check can; that needs a
  copy of the chain head held somewhere else.
- It only reads. SQLite is opened read-only and Postgres is read inside a
  read-only transaction.

## Requirements

- **Go 1.26 or newer** to install or build it. No C compiler is needed.
- **Nothing else to run `scan`.** The SQLite and Postgres readers are built in;
  you do not need `sqlite3`, `psql` or any client library installed.
- **For `scan postgres` and `stress postgres`:** a connection string for a
  role that can read the table.
- **For `stress --exec`:** a POSIX shell (`sh`), because the command you give
  is run through it. `stress --url` has no such requirement.
- **Platforms:** developed on macOS; the tests run on macOS and Linux on
  every push. It builds for Windows, but has not been run there, and
  `stress --exec` will not work on Windows without a POSIX shell.

## Install

```bash
go install github.com/anuclei/chaincheck@latest
```

`chaincheck version` prints the version you have.

## Use

A JSON-lines file, one entry per line, read in file order:

```bash
chaincheck scan jsonl audit.jsonl
```

Field names are detected from common ones (`hash`, `entry_hash`, `prev_hash`,
`previous_hash`, `prevHash`, …). Name them yourself with `--hash` and `--prev`;
dotted paths such as `data.prev_hash` work.

Some logs store only the predecessor's hash, and an entry's own hash is the
SHA-256 of its line. Read those with `--line-hash sha256`:

```bash
chaincheck scan jsonl audit.jsonl --line-hash sha256 --prev previous_hash
```

A SQLite database:

```bash
chaincheck scan sqlite audit.db \
  --table audit_log --hash entry_hash --prev previous_hash --order-by id
```

Postgres, with one chain per session:

```bash
export CHAINCHECK_DSN=postgres://user@host:5432/db
chaincheck scan postgres \
  --table events --hash hash --prev prev_hash \
  --order-by "timestamp, id" --chain session_id --id id
```

`--order-by` should be the order the project's own verifier reads the table in.
That is what makes `reordered` and `walk_breaks` meaningful: they describe what
that verifier will see.

Flags and the file name may come in any order. Other flags: `--chain` to separate chains by tenant or session
(for SQLite and Postgres it takes several columns separated by commas, for
logs where a chain is identified by more than one, such as an organisation and
a project), `--skip-unhashed` to leave out database rows whose hash is NULL
and report how many (logs that predate their own chaining have these; without
the flag such a row stops the scan), `--id` to name
entries in the report, `--genesis VALUE` for a project-specific "first entry"
marker (NULL, empty, all zeros and `genesis` are recognised already), `--json`
for the full report.

Exit status is `0` when nothing was found, `1` when something was found or no
entries were read, and `2` when the scan could not run. An empty scan does not
pass: checking nothing is not the same as finding nothing.

## Example

```
audit.db table audit_log: 100 entries in 1 chain(s)
RESULT: FORKED (chains: 1 forked)

chain (single chain): FORKED, 100 entries
  a verifier walking in stored order fails at 2 entries, first at 48
  fork: 2 entries name the same predecessor (0282bb63707bd5e4…)
    entries: 2, 48
```

## Stress

`scan` tells you what state a log is in. `stress` tells you whether concurrent
writers put it there.

**`stress` writes to the log**, through a command or HTTP request you supply.
Point it at a test instance, never at a log you need to keep.

It runs in three steps and scans the log between them:

1. **Baseline.** Scan the log as it is.
2. **Control.** Send appends one at a time. The log must stay sound. If it does
   not, the problem does not need concurrency (or the scan is configured
   wrongly), and the run stops there.
3. **Concurrent.** Send appends from several writers at once.

Damage is attributed by comparing scans: only chains that were sound before a
step and damaged after it count against that step. A log that already holds
damaged chains can still be tested, as long as the test writes to fresh ones.

With a command, one process per append:

```bash
chaincheck stress sqlite audit.db \
  --table audit_log --hash entry_hash --prev previous_hash --order-by id \
  --exec './append-one-entry.sh audit.db {writer} {n}' \
  --writers 4 --count 10
```

With an HTTP request:

```bash
chaincheck stress postgres \
  --table events --order-by "timestamp, id" --chain session_id \
  --url http://localhost:3400/api/events \
  --header "content-type: application/json" \
  --body '{"sessionId":"test-{run}","n":{n}}' \
  --writers 2 --count 8
```

`{writer}`, `{n}`, `{phase}` (`control` or `concurrent`) and `{run}` (an id
unique to the run) are replaced in the command, URL, headers and body. Use
`{run}` to write to a fresh chain each time.

```
audit.db table audit_log (run b942d15c)
  baseline    0 entries → OK
  control     1 writer(s), 10 of 10 appends succeeded, up to 1 in flight at once, +10 entries → OK
  concurrent  4 writer(s), 40 of 40 appends succeeded, up to 4 in flight at once, +40 entries → FORKED

RESULT: FAIL — the log stayed sound with one writer and came out forked with 4 writers
```

### Outcomes

| Outcome | Exit | Meaning |
|---|---|---|
| `pass` | 0 | Sound with one writer, sound with several, and appends really overlapped. |
| `fail` | 1 | Sound with one writer, damaged with several. |
| `inconclusive` | 3 | The run cannot tell you either way; the reason is printed. |

A run is inconclusive when:

- every append failed;
- appends succeeded but the log did not grow (the scan is reading a different
  log, or writes are buffered: see `--settle`);
- the control itself damaged the log;
- no two successful appends were ever in flight at the same time;
- concurrent appends reported success but fewer entries reached the log than
  the control's rate predicts. Entries may have been lost or overwritten, or
  may still be in a buffer; the tool cannot tell which, so it does not pass.

Bad settings are rejected before anything is written: `stress` checks the scan
flags first and performs no append if they cannot work.

### What stress cannot show

- **A pass is not proof.** It shows no damage at this load. A narrow race can
  need more attempts than you ran.
- **It drives the log from outside**, one process or one request per append.
  It cannot reach a race between threads inside a single process. For that,
  write the entries with the project's own code and run `scan` on the result.
- **"In flight at once" counts successful appends only, and is measured around
  the whole append**, including time spent waiting. It shows the writers overlapped, not that their critical
  sections did.
- **Rejected appends are counted, not judged.** A log that refuses most
  concurrent writes may be protecting itself or may be broken in another way;
  the report shows the numbers and leaves that to you.

## Limits

- The whole log is read into memory. Fine for millions of entries; not built
  for billions.
- A log that deliberately stores unchained entries with an empty predecessor
  will show `multiple_roots`. Filter those entries out with a view, or read the
  finding with that in mind.

## Contributing and security

A log that chaincheck judges wrongly is the most useful thing to report; see
[CONTRIBUTING.md](CONTRIBUTING.md). If you find a way to make `scan` write,
run something it was not given, or print a connection string, report it
privately as [SECURITY.md](SECURITY.md) describes.

## More from Anuclei

[anuclei/chain-logs](https://huggingface.co/datasets/anuclei/chain-logs) is
2,231 hash-chained logs, each labelled with the verdict and findings
chaincheck v0.1.0 gives it: logs with one named fault applied, logs written
by real concurrent writers, and small edge cases. Use it to test a verifier
of your own. Its card also lists five logs where chaincheck's own answer is
open to question.

Anuclei's other datasets and open-source tools are listed at
[huggingface.co/anuclei](https://huggingface.co/anuclei).

## License

MIT
