# Usage

## Scan modes

```sh
dewtrap scan                      # the current directory (honors .gitignore and .dewtrapignore)
dewtrap scan src/ app.py          # some files or directories
dewtrap scan --staged             # only what the next commit records, only added lines
dewtrap scan --diff origin/main   # only lines added on this branch since it forked from origin/main
```

`--staged` and `--diff` read file content from git, not from the working tree, and report only the lines you added. Paths are ignored in those modes.

Other commands:

```sh
dewtrap rules                     # list rules
dewtrap explain LLM-001           # why it matters, how to fix, examples
```

## Output formats

| `--format` | For | Notes |
|---|---|---|
| `text` (default) | People | Compiler-style diagnostics, then counts per severity with the top rules |
| `json` | Scripts | `schema_version: 1`; adding fields is not a breaking change. `config_warnings` lists anything that weakened the scan |
| `sarif` | GitHub code scanning and other SARIF tools | SARIF 2.1.0; each rule links to its page on this site |
| `md` | AI coding agents | A checklist fix plan; code from the scanned repo sits in fences it cannot close |

Write a report to a file with `-o`:

```sh
dewtrap scan --format sarif -o dewtrap.sarif
dewtrap scan --format md -o FIXPLAN.md
```

The last line of a text report always keeps the shape `dewtrap: N findings (P0 a, P1 b, P2 c, P3 d)`, so scripts can read it.

**Color.** `--color auto` (default) colors only when stdout is a terminal and [`NO_COLOR`](https://no-color.org) is unset or empty; a non-empty `CLICOLOR_FORCE` forces it, and `NO_COLOR` wins over both. `--color always` and `--color never` override the environment. A report written with `-o` is never colored. Paths and snippets from the scanned repo show control and bidi characters as `\u{..}`, so a file cannot send escape codes to your terminal.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No finding at or above the threshold |
| `1` | A finding at or above `--fail-on` (default `P1`, or `fail_on` in `.dewtrap.toml`) |
| `2` | Tool error, including a bad config |

Severities run from `P0` (critical) to `P3` (low). `--fail-on P2` fails on P0, P1 and P2 findings.

## Configuration

dewtrap reads `.dewtrap.toml` from the scanned directory or the nearest parent, up to the git root (in `--staged` mode, from the git root). In `--diff BASE` mode it reads the version committed where the branch forked from `BASE`, so a pull request cannot turn off the rules that review it; if the branch changes the file, a warning says the base version was used. `--config PATH` uses another file and `--no-config` ignores it.

```toml
[rules]
disable = ["SLOP-001", "LOG"]   # rule IDs or whole families
# enable_only = ["SEC", "INJ"]  # if set, only these run (minus `disable`)

[severity]
"INJ-012" = "P2"                # a rule ID or a family; the rule ID wins

[scan]
exclude = ["vendor/**", "*.min.js"]   # gitignore syntax, relative to the config file, on top of .dewtrapignore
fail_on = "P1"                        # default threshold; --fail-on overrides it
```

Unknown keys, rule IDs or severities stop the scan with exit code `2`. A config that turns off or lowers a P0 rule always prints a warning to stderr, and JSON output lists it in `config_warnings`. A `.dewtrap.toml` that is a symlink is refused.

## Silencing one line

```python
result = eval(expr)  # dewtrap:ignore INJ-005 reason="input is a constant table" expires=2027-06-30
```

`dewtrap:ignore` alone silences every rule on the line; with IDs, only those. `reason="..."` and `expires=YYYY-MM-DD` are optional. After the `expires` date (UTC), or with a malformed date, the comment silences nothing and the finding comes back. With `--require-reason`, comments without a `reason="..."` silence nothing.

## Baselines for existing repos

```sh
dewtrap scan --write-baseline .dewtrap-baseline   # record today's findings
dewtrap scan --baseline .dewtrap-baseline         # report only new ones
```

A baseline lists fingerprints made from the rule, the file and the line's content (not its number), so baselined findings stay baselined when lines move. A baselined secret is still a leaked secret: rotate it.

## Git hooks

```sh
dewtrap hook install --pre-push
```

This installs a `pre-commit` hook running `dewtrap scan --staged` and, with `--pre-push`, a `pre-push` hook running `dewtrap scan --diff @{push}`. `--force` overwrites existing hooks.

The [pre-commit](https://pre-commit.com) framework works too:

```yaml
repos:
  - repo: https://github.com/yairlavy/dewtrap
    rev: main
    hooks:
      - id: dewtrap
```

The hook passes `--` before the file names, so a file named like an option is scanned as a file. If you set your own `args`, end them with `--`.

## GitHub Action

Scan the lines each pull request adds, post the report to the job summary, and show findings in code scanning:

```yaml
name: dewtrap
on: pull_request
permissions:
  contents: read
jobs:
  dewtrap:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # only for the SARIF upload; drop it with sarif: false
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: yairlavy/dewtrap@<commit-sha> # pin to a full commit SHA
        with:
          fail-on: P1
```

| Input | Default | |
|---|---|---|
| `version` | `latest` | Release to install, or a tag like `v0.1.0` |
| `fail-on` | `P1` | Fail the job on a finding at or above this severity, after the reports are written |
| `base` | the PR base SHA | Scan only lines added since this ref; `''` scans the whole directory |
| `sarif` | `true` | Upload SARIF to code scanning (needs `security-events: write`; use `false` on forks or private repos without GitHub Advanced Security) |
| `summary` | `true` | Write the Markdown report to the job summary |
| `working-directory` | `.` | Where to scan from |

Outputs: `exit-code` (`0` or `1`), `markdown-file`, `sarif-file`. Runs on Linux, macOS and Windows runners. Until the first release is published the action builds dewtrap from source with `cargo`, which takes a few minutes and needs Rust on the runner (GitHub-hosted runners have it).
