# Changelog

All notable changes to dewtrap are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-28

First public release: a fast, fully local security and code-quality scanner for code that calls LLMs, runs agents and builds prompts. One Rust binary that never opens a network connection and never runs the code it scans.

### Added

- **185 rules in 19 families**: secrets (SEC), injection (INJ), web (WEB), crypto (CRY), file system (FS), C/C++ memory safety (MEM), shell (SH), system privileges (SYS), LLM output handling (LLM), retrieval, embeddings and caches (RAG), agents, their tools and sandboxes (AGT), hidden Unicode in prompts and rules files (PRM), CI/CD (CICD), AI slop (SLOP), logging (LOG), error handling (ERR), infrastructure as code (IAC), MCP config (MCP) and supply chain (DEP). Every rule has an ID, severity, fix and bad/good examples that tests check; `dewtrap rules` lists them and `dewtrap explain RULE-ID` shows why each matters.
  - Secrets include database URLs with passwords, Stripe, Google and Slack webhook keys, secrets in env-style names, and secrets in public frontend env vars.
  - Tokens of AI, registry and hosting providers (SEC-012), agent permission switches of Claude Code, Codex, Gemini, Copilot, Amazon Q and VS Code (AGT-002), and Python that reads as something other than it runs (PRM-003).
  - Config files (YAML, JSON, TOML, HCL, `.env`) get their own scope, with rules for Dockerfile, Kubernetes, Compose and Terraform, MCP servers (unpinned `npx -y`, shell servers, `enableAllProjectMcpServers`), installs from URLs and registries with TLS turned off.
- **Rules for AI engineering**: caller-supplied system prompts and endpoints, secrets in prompts, tool calls that reach a shell, SQL, a URL or a path, sandboxes with open egress, a Docker socket or the host's environment, vector-store filters and namespaces, chunking and embedding mistakes, unstable or shared cache keys, removed SDK calls and models, loops and retries with no limit, and MCP servers without protection. Sources: `docs/research/ai-engineering-failures.md`.
- **Data flow inside a function** (Python, JavaScript/TypeScript): a value from a request, a model answer or a tool call is followed through variables to the line that uses it, and the parameters of a function decorated as a tool count as chosen by the model. It stops at a check, a conversion or another function.
- **Diff-aware scanning**: `dewtrap scan` for a whole tree (honoring `.gitignore` and `.dewtrapignore`), `--staged` for the next commit and `--diff REF` for a branch, both reporting only added lines. Files are scanned in parallel, each only by the rules for its kind. A script named without an extension gets the rules of its `#!` line (shell, Python, Node), and `.vue` and `.svelte` files get the JavaScript rules.
- **History scanning**: `scan --history [REVSPEC]` scans every line added across git history (default: all commits reachable from HEAD), so a secret committed and later removed is still found; each finding records its commit. For a range, the config comes from the base.
- **Reports**: compiler-style terminal output with a caret under each match and a per-severity summary (`--color auto|always|never`, honoring `NO_COLOR` and `CLICOLOR_FORCE`; files written with `-o` are never colored), JSON (`schema_version: 1`), SARIF 2.1.0 with stable fingerprints and GitHub `security-severity`, a Markdown fix plan to hand to an AI coding agent, and GitHub Actions annotations (`--format github`). `--report FORMAT=PATH` (repeatable) writes more reports from the same scan. Exit codes: 0 clean, 1 findings at or above `--fail-on`, 2 tool error, reported on stderr as `dewtrap: error: cannot <action> <path or ref>: <reason>`.
- **Configuration**: `.dewtrap.toml` to disable rules or families, override severities, exclude paths and set `fail_on`, with a warning when a P0 rule is turned off; `--config` and `--no-config`.
- **Suppressions and baselines**: inline `dewtrap:ignore RULE-ID` with `reason="..."` and `expires=YYYY-MM-DD` (an expired suppression stops hiding the finding), `--require-reason`, and a baseline file (`--write-baseline`, `--baseline`) for adopting dewtrap in an existing repo.
- **Autofix**: `dewtrap scan --fix` previews safe, mechanical fixes as a unified diff and `--fix=apply` writes them atomically, then re-scans; seven rules have fixes (INJ-007, WEB-001, LOG-002, SH-001, DEP-002, MCP-003, WEB-016), and JSON findings carry `"fixable": true`.
- **Documentation** in `site/docs`, with a page for every rule generated from `src/rules.rs` by `cargo run --example rule_docs`; SARIF `helpUri` links to the rule table in the README.
- **VS Code extension** (`editors/vscode/`): findings as editor problems on open and on save, rule IDs linked to their docs pages, a "Suppress with a reason" quick fix in the file's comment syntax, and in untrusted workspaces it never runs a binary path the workspace sets.
- **Git hooks**: `dewtrap hook install` (pre-commit, plus pre-push with `--pre-push`) and a `.pre-commit-hooks.yaml` for the pre-commit framework.
- **GitHub Action** (`uses: yairlavy/dewtrap@<sha>`): scans the lines a pull request adds, writes the report to the job summary, uploads SARIF to code scanning, and fails on findings only after the reports are out. It scans once per run, installs the dewtrap version of the Action ref you pinned (`version: latest` or a tag on request), and reports paths relative to the repository root also with `working-directory`.
- **Install**: release binaries for Linux, macOS and Windows on x86_64 and ARM64, each with a SHA-256 checksum and a signed build-provenance attestation; `install.sh` and `install.ps1` pick the right one and verify it.
- **Packages**: each release also publishes a minimal Docker image (`ghcr.io/yairlavy/dewtrap`, multi-arch, non-root, with provenance and SBOM), Python wheels on PyPI (`pipx install dewtrap`) and the crate on crates.io, all through OIDC Trusted Publishing; a Homebrew formula and its update script are in `packaging/homebrew/`.
- **Triage skill** (`dewtrap-triage`, `/dewtrap:triage` in Gemini CLI): an optional review layer for the coding agent you already use. It tries to disprove each finding against the code, ranks what survives and reports every finding with a verdict and `file:line` evidence; it can confirm, explain or lower a finding, never hide, raise or suppress one. The scanner itself still uses no model and no network.
- **Coding-agent plugins** for Claude Code (`/plugin install dewtrap --marketplace yairlavy/dewtrap`), Codex (`codex plugin marketplace add yairlavy/dewtrap`) and Gemini CLI (`gemini extensions install https://github.com/yairlavy/dewtrap`), sharing one set of skills to scan, fix, set up and review.
- **Benchmarks** (`docs/BENCHMARKS.md`, `bench/`): speed against Semgrep CE, detect-secrets and zizmor on four repositories, and precision with confidence intervals and recall on five intentionally vulnerable apps.
- **Quality gates for dewtrap itself**: CI on Linux, macOS and Windows, property tests, cargo-fuzz targets with a nightly fuzz run, a 95% line-coverage gate, weekly mutation testing, cargo-deny, zizmor, gitleaks and CodeQL (Actions and Rust), OpenSSF Scorecard, and a hostile-repository test suite (`tests/hostile.rs`, `docs/SECURITY_TESTING.md`).

### Fixed

- `dewtrap:ignore` reads rule IDs in any case and with a trailing `.`, `:` or `;`, and takes a hyphenated first word (`well-known reason`) or a comment close (`-->`) as free text; all four used to silence nothing. IDs come first: a rule named in the free text after them is no longer part of the list.
- The reported column points at the code, not at the character before it, for the four patterns that match one (`y = [eval(x)]` is column 6, not 5).
- `.dewtrapignore` files in sub-directories count in `--staged`, `--diff` and `--history`, as they always did in a directory scan.
- UTF-16 without a byte order mark is decoded and scanned; it was skipped as binary, or read as text no rule can match.
- SARIF declares `columnKind: unicodeCodePoints`, the unit its columns are in.
- The pre-push hook says on stderr when it has no upstream and no `origin/HEAD` to compare with, instead of passing in silence.
- CICD-004 flags `${{ github.head_ref }}` in `run:` and `script:` lines and in command-shaped lines of a block (not in `with:` inputs, `env:` or concurrency groups, where it is common and not shell).
- Rules now match common shapes they missed: `.mts`/`.cts`, extensions in any case, composite actions (`action.yml`), `Containerfile`; `subprocess.run("...".format(x), shell=True)` (INJ-003); `yaml.unsafe_load` and `yaml.load_all` (INJ-007); `algorithms: ["none"]` in JavaScript (WEB-005); discussion, commit and page fields of the GitHub event (CICD-004); names with a prefix such as `db_password` and `aws_secret_access_key` (SEC-006).
- `[scan] exclude` applies however the path is spelled (`dewtrap scan ../proj`, a symlinked root, a file named on the command line, which is reported as not scanned).
- SARIF `artifactLocation.uri` is percent-encoded, so a path with a space, `#`, `%` or `:` is a valid URI.
- A staged file whose name starts like a stage number (`1:x.py`) no longer stops the scan.
- `--diff` and `--staged` start one git process for file contents instead of one per changed file (499 files: 1.2 s instead of 48 to 70 s on a machine where starting git is slow), and a directory scan no longer loads the whole tree into memory.
- `--history` reports lines that only a merge commit added, such as those written while resolving a conflict.
- PRM-002 no longer flags Persian spelling and emoji, and placeholder AWS and GitHub tokens (`ghp_xxxx...`) are not P0 findings.
- INJ-003 and INJ-022 match `shell=True` and `shell: true` on a line of their own; CICD-004 matches event text behind a condition or inside `toJSON()` and `format()`.
- The pre-push hook scans the branches and tags that are pushed, not always HEAD. Reinstall it with `dewtrap hook install --pre-push --force`.
- `dewtrap scan . | head` no longer ends in a panic with exit code 101.
- Scans stay linear on a diff with very many hunks and on a file with very many fixable findings (52 s and 6 s before, under half a second now).

### Security

dewtrap treats everything in a scanned repository as hostile. Hardening done before the first release, mostly found by the hostile-repo suite and fuzzing:

- In `--diff` mode and for a `--history` range, `.dewtrapignore` is read from the base commit like the config, so a pull request cannot list its own files as ignored.
- A renamed file is scanned as new content in `--staged` and `--diff` modes; with git's rename detection a file moved out of an ignored directory, or renamed from `.txt` to `.py`, had no added lines and was skipped.
- A line that holds a secret is redacted in every finding on it; a second rule matching the same line used to print the whole line.
- A secret's snippet keeps at most 12 characters of what stands before the match and nothing of the match; it used to keep the first 12 characters of the line, which were the key's own when the key started the line.
- A nested `.dewtrapignore` is read from the base commit in `--diff` mode and for a `--history` range, like the root's.
- One rule reports at most 1,000 findings per file, with a warning that names the file and the rule; a 1 MiB file of one repeated line produced 131,000 findings and a 42 MB report. The cap is per rule, so flooding a file with one finding cannot hide another rule's.
- `reason="` without its closing quote no longer swallows `expires=`: the suppression still ends on its date.
- JSON and SARIF write C1 control characters, DEL, bidi overrides and Unicode line separators as `\uXXXX` escapes (the serializer escapes only C0 controls), so `--format json` in a terminal or CI log cannot be steered by a file name or snippet. The parsed content is unchanged.
- In git modes dewtrap reads at most the size cap of each changed blob and only the headers of the diff, instead of holding a large added file in memory three times over.
- The pre-commit framework hook ends its arguments with `--`, so a file named like an option (`--write-baseline=x`) is scanned as a file. If you set your own `args`, end them with `--` too.

- A file left out of a scan (over 1 MiB, or unreadable) is named on stderr instead of reading as clean, so padding a file past the cap no longer hides a secret without a word; a path that does not exist exits 2 instead of scanning nothing.
- A scanned repo's local git config (`core.fsmonitor`, textconv) can no longer make dewtrap run commands.
- In `--diff` mode the config is read from the base commit, so a pull request cannot add a `.dewtrap.toml` that turns rules off.
- A `--diff` value starting with `-` is refused with exit code 2 instead of reaching git as an option (`--diff=--output=FILE` created a file).
- Findings can no longer be hidden by:
  - one NUL byte making a text file look binary (files are binary by magic number or a high share of control bytes; UTF-16 with a BOM is decoded and scanned, a UTF-8 BOM is stripped);
  - an added line that looks like a diff header (`++ b/x`);
  - `diff.noprefix`, `diff.mnemonicPrefix`, `diff.interHunkContext` or `binary`/`-diff` attributes;
  - file names with spaces or characters git quotes, submodule changes, or a symlink replaced by a file.
- Huge or sparse files are no longer read whole before the 1 MiB cap is checked, and corrupt hunk numbers no longer overflow in diff parsing.
- `hook install` no longer writes through a symlinked hook.
- Paths, snippets and git error messages cannot send terminal escape sequences into the output, file names cannot inject Markdown into the fix plan, and the fix plan's verify command shell-quotes the path.
- git may not use any transport while dewtrap runs it. In a partial clone git fetches missing objects by itself, with the `core.sshCommand` and URL of the scanned repository's config. Fetch the missing objects of a partial clone before the scan.
- `-o`, `--report` and `--write-baseline` refuse to write through a symlink; the scanned repository could hold `plan.md` as a link to `~/.ssh/authorized_keys`.
- The base of a `--history=A..B` range is where B forked from A, not where HEAD did; a range that shares no history with HEAD, such as `gh-pages`, stopped with an error, and the pre-push hook refused the push.
- With `--diff` and for a `--history` range, a baseline that git tracks is read from the base, so a pull request cannot add its own findings to it.
- A file can no longer hide its findings with a bare CR (or, in JavaScript, U+2028) as its line end, NULs inside the words of a shell script, control characters in a comment, a placeholder before the real secret, or a name that is not UTF-8. The parts of such a line are matched on top of the whole line, so no earlier finding or baseline entry changes.
- ripgrep's `.ignore` files are not read; they hid files from a directory scan only. An ignore file, or a config that dewtrap finds, stops the scan unless it is a regular file of at most 1 MiB (a link to `/dev/zero` used all memory).
- Every report escapes the characters that Unicode marks as invisible or that reorder text (tags, variation selectors except U+FE0F, zero-width and bidi characters, Hangul fillers), `##[command]` and a leading `::command::`, which the GitHub runner acts on. The diff that `--fix` prints leaves out every line that a secret rule matches, suppressed or not, and the body of private keys.
- The GitHub Action builds the scanner outside the checkout, where a pull request's `rust-toolchain.toml` could name its own `cargo`, and stops workflow commands while it prints the scan.

[Unreleased]: https://github.com/yairlavy/dewtrap/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/yairlavy/dewtrap/releases/tag/v0.1.0
