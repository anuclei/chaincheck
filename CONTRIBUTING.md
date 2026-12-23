# Contributing

## Report a wrong result

The most useful report is a log that chaincheck judges wrongly: a fork,
reordering or broken link it misses, or a finding on a log that is fine.

Open an issue with:

- the command you ran, with any connection string removed;
- what it reported and what you expected;
- the smallest made-up log that shows it. A few JSON lines are usually enough.

Do not paste a real audit log. If the problem only shows on real data, say
what shape the data has (how many chains, which columns, what the genesis
value looks like) and make up entries to match.

For a security problem, see [SECURITY.md](SECURITY.md) instead.

## Change the code

```bash
go vet ./...
go test ./...
```

Both run on every push and pull request, on Linux and macOS. The tests need
no database server: SQLite is built in, and nothing in them connects to
Postgres. Two of the stress tests need a POSIX shell and are skipped without
one.

- Fixtures are made up. Never commit a real log.
- `scan` only reads. A change that makes it write, to the log or anywhere
  else, needs a very good reason.
- chaincheck does not recompute any project's hash formula. That is what
  lets it work on any project's log, and it is not something to add.
- Values that come from a log are escaped before they are printed. Keep it
  that way when you add output.
- An empty or unreadable log must not pass. "Checked nothing" is not "found
  nothing".
- Keep new dependencies out unless there is no reasonable way without one.
