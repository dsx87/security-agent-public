# 0016 — Diagnostic logs in rotated per-component text files

- Status: Superseded by 0019 · Date: 2026-10-15 · Spec: §13.1

## Context
Our own components (host app, daemon, NE/ES extensions, `fence`, controller) need logs for debugging and bug reports. Options were one text file per component, or one SQLite database with a reader program. The NE extension is sandboxed to its own container; several processes write logs at once; logs matter most when a component — including the daemon — is failing.

## Decision
- One text log file per component, written only by that component; one line per record with time, level, component, **PID**, call site (`file:line function`) and message.
- Levels `ERROR`, `WARNING`, `INFO`, `DEBUG`; default `INFO`; user activity only at `DEBUG`.
- Rotate at **10 MB** into compressed archives; keep the **10 newest** per component. Never removed on restart, update or crash.
- PID on every line plus an advisory lock per component, so two simultaneous instances of the daemon, host app or an extension are visible (a `WARNING` names the other PID); several `fence` processes are normal and not warned about.
- Rotation by rename; every writer reopens when the file's inode changes, so concurrent writers lose no lines.
- `fence logs` merges the files by timestamp; **Export diagnostics** zips them for bug reports.

## Consequences
- Logs survive the failure of any single component, including the daemon.
- Readable with standard tools (`tail -f`, `grep`, Console.app); easy to attach to issues.
- Cross-component timelines need the merge command rather than a query.
- Disk use is bounded: about 10 MB live + 10 compressed archives per component.
- Files are not redacted like the unified log, hence activity only at `DEBUG` and restrictive file permissions.

## Alternatives rejected
- **One SQLite database + reader program** — the sandboxed extension cannot write to a shared database without routing logs through the daemon over XPC (losing them when the daemon fails); multi-process write contention; one corruption loses every component's logs; needs a dedicated reader to be useful.
- **Unified logging (`os.Logger`) only** — the system controls retention, private values are redacted, and users need admin `log collect` to extract logs for a bug report.
