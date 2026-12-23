# Security

## What counts

chaincheck reads logs that may be hostile, connects to databases with
credentials you give it, and in `stress` runs a command or sends requests you
supply. A way to make it do more than that is a security problem:

- `scan` changing anything. It promises to only read: SQLite is opened
  read-only and Postgres is read inside a read-only transaction;
- a value from a log reaching the terminal unescaped, so that control
  characters in it could rewrite the screen or hide the result;
- a log, table name, column name or flag value that makes chaincheck run SQL
  or a command other than the one it was given;
- a Postgres connection string, or the password in it, appearing in output;
- a log that makes `scan` report `ok` when it holds a fork, a reordering or a
  broken link that `scan` claims to detect;
- a vulnerability in a dependency that chaincheck's own code reaches.

These are not security problems:

- `stress --exec` running the command you pass it through a shell, and
  `stress` writing to the log. That is what it is for; the README says to
  point it at a test instance.
- `scan` not noticing an edited entry, entries removed from the end, or a log
  rewritten from scratch. The README lists these under "What it does not do".

## Reporting

Report it privately: on this repository's **Security** tab, choose **Report a
vulnerability**. Please do not open a public issue for it.

Do not attach a real audit log or a connection string. A made-up log that
shows the problem is enough.

This is maintained by one person. Expect an acknowledgement within a week.

## Supported versions

Fixes go into the latest release only.
