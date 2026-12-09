# Changelog

All notable changes to dewtrap are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

First public release: a fast, fully local security and code-quality scanner for code that calls LLMs, runs agents and builds prompts. One Rust binary that never opens a network connection and never runs the code it scans.

### Added

- **137 rules in 18 families**: secrets (SEC), injection (INJ), web (WEB), crypto (CRY), file system (FS), C/C++ memory safety (MEM), shell (SH), system privileges (SYS), LLM output handling (LLM), agent permissions (AGT), hidden Unicode in prompts and rules files (PRM), CI/CD (CICD), AI slop (SLOP), logging (LOG), error handling (ERR), infrastructure as code (IAC), MCP config (MCP) and supply chain (DEP). Every rule has an ID, severity, fix and bad/good examples that tests check; `dewtrap rules` lists them and `dewtrap explain RULE-ID` shows why each matters.
  - Secrets include database URLs with passwords, Stripe, Google and Slack webhook keys, secrets in env-style names, and secrets in public frontend env vars.
  - Config files (YAML, JSON, TOML, HCL, `.env`) get their own scope, with rules for Dockerfile, Kubernetes, Compose and Terraform, MCP servers (unpinned `npx -y`, shell servers, `enableAllProjectMcpServers`), installs from URLs and registries with TLS turned off.
- **Diff-aware scanning**: `dewtrap scan` for a whole tree (honoring `.gitignore` and `.dewtrapignore`), `--staged` for the next commit and `--diff REF` for a branch, both reporting only added lines. Files are scanned in parallel, each only by the rules for its kind.
- **History scanning**: `scan --history [REVSPEC]` scans every line added across git history (default: all commits reachable from HEAD), so a secret committed and later removed is still found; each finding records its commit. For a range, the config comes from the base.
- **Reports**: compiler-style terminal output with a caret under each match and a per-severity summary (`--color auto|always|never`, honoring `NO_COLOR` and `CLICOLOR_FORCE`; files written with `-o` are never colored), JSON (`schema_version: 1`), SARIF 2.1.0 with stable fingerprints and GitHub `security-severity`, a Markdown fix plan to hand to an AI coding agent, and GitHub Actions annotations (`--format github`). Exit codes: 0 clean, 1 findings at or above `--fail-on`, 2 tool error, reported on stderr as `dewtrap: error: cannot <action> <path or ref>: <reason>`.
- **Configuration**: `.dewtrap.toml` to disable rules or families, override severities, exclude paths and set `fail_on`, with a warning when a P0 rule is turned off; `--config` and `--no-config`.
- **Suppressions and baselines**: inline `dewtrap:ignore RULE-ID` with `reason="..."` and `expires=YYYY-MM-DD` (an expired suppression stops hiding the finding), `--require-reason`, and a baseline file (`--write-baseline`, `--baseline`) for adopting dewtrap in an existing repo.
- **Autofix**: `dewtrap scan --fix` previews safe, mechanical fixes as a unified diff and `--fix=apply` writes them atomically, then re-scans; seven rules have fixes (INJ-007, WEB-001, LOG-002, SH-001, DEP-002, MCP-003, WEB-016), and JSON findings carry `"fixable": true`.
- **Documentation site** at https://yairlavy.github.io/dewtrap/ with a page for every rule, generated from `src/rules.rs`; SARIF `helpUri` links each rule to its page.
- **VS Code extension** (`editors/vscode/`): findings as editor problems on open and on save, rule IDs linked to their docs pages, a "Suppress with a reason" quick fix in the file's comment syntax, and in untrusted workspaces it never runs a binary path the workspace sets.
- **Git hooks**: `dewtrap hook install` (pre-commit, plus pre-push with `--pre-push`) and a `.pre-commit-hooks.yaml` for the pre-commit framework.
- **GitHub Action** (`uses: yairlavy/dewtrap@<sha>`): scans the lines a pull request adds, writes the report to the job summary, uploads SARIF to code scanning, and fails on findings only after the reports are out.
- **Install**: release binaries for Linux, macOS and Windows on x86_64 and ARM64, each with a SHA-256 checksum and a signed build-provenance attestation; `install.sh` and `install.ps1` pick the right one and verify it.
- **Packages**: each release also publishes a minimal Docker image (`ghcr.io/yairlavy/dewtrap`, multi-arch, non-root, with provenance and SBOM), Python wheels on PyPI (`pipx install dewtrap`) and the crate on crates.io, all through OIDC Trusted Publishing; a Homebrew formula and its update script are in `packaging/homebrew/`.
- **Coding-agent plugins** for Claude Code (`/plugin install dewtrap --marketplace yairlavy/dewtrap`), Codex (`codex plugin marketplace add yairlavy/dewtrap`) and Gemini CLI (`gemini extensions install https://github.com/yairlavy/dewtrap`), sharing one set of skills to scan, fix, set up and review.
- **Benchmarks** (`docs/BENCHMARKS.md`, `bench/`): speed against Semgrep CE, detect-secrets and zizmor on four repositories, and precision with confidence intervals and recall on five intentionally vulnerable apps.
- **Quality gates for dewtrap itself**: CI on Linux, macOS and Windows, property tests, cargo-fuzz targets with a nightly fuzz run, a 95% line-coverage gate, weekly mutation testing, cargo-deny, zizmor, gitleaks and CodeQL (Actions and Rust), OpenSSF Scorecard, and a hostile-repository test suite (`tests/hostile.rs`, `docs/SECURITY_TESTING.md`).

### Security

dewtrap treats everything in a scanned repository as hostile. Hardening done before the first release, mostly found by the hostile-repo suite and fuzzing:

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

[Unreleased]: https://github.com/yairlavy/dewtrap/commits/main
