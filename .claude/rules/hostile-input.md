---
paths:
  - "src/git.rs"
  - "src/main.rs"
  - "src/config.rs"
  - "src/suppress.rs"
  - "src/scan.rs"
  - "src/report.rs"
  - "src/fix.rs"
---

# Input from a scanned repository is hostile

For every input (file content, file name, git config, `.dewtrap.toml`, `.dewtrapignore`, a ref or file name that CI passes as an argument) ask what its author gains, add a test in `tests/hostile.rs` or `tests/cli.rs`, and add a row to `docs/ASSURANCE_CASE.md` (in the PR that merges last when several are open).

Check the siblings. Most bugs of the December 2026 review were a control applied to one input and not to the one next to it:

- What is read from the base in `--diff` and `--history A..B`: the config and the ignore file. Anything new that can weaken a scan goes the same way.
- Every git call goes through `git::command`; diff flags live in `PINNED` and apply to staged, diff and history alike. Blobs come from `git cat-file`, with the stage spelled out (`:0:PATH`).
- Sizes are capped at the read (`take(cap + 1)`), for files from disk and for output from git.
- Work per file is linear in its size: no search over all ranges or the whole file per line or per finding.
- A line a secret rule reports is redacted in every finding on it.
- Paths are matched by their real location, and formatted where they are made (`printable`, URI encoding for SARIF), so every output gets the fix.
- A check that cannot run is an error or a named warning, never a clean result.
