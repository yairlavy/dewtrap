# Instructions for coding agents

This file is for AI coding agents (Codex, Claude Code, Cursor and others) working **on the dewtrap repository**. For using dewtrap in your own project, see the README; the agent skills live in `skills/` and are shipped as plugins for Claude Code, Codex and Gemini CLI.

## What this is

dewtrap is a fast, fully local security and code-quality scanner written in Rust: one binary, no network, never runs the code it scans. Single crate (`src/lib.rs` + `src/main.rs`):

| File | Holds |
|---|---|
| `src/rules.rs` | Every rule: ID, severity, scope, regex, optional `unless` and `validate`, message, why, fix, and bad/good examples |
| `src/scan.rs` | The engine: one RegexSet per file kind, then per-line matching, suppression, fingerprints |
| `src/flow.rs` | Follows a value through the variables of one function, so request data, model output and tool arguments reach the rules one line later |
| `src/git.rs` | Staged and diff modes: added line ranges and blob content from git |
| `src/report.rs` | text, JSON, SARIF 2.1.0 and Markdown fix plan |
| `src/main.rs` | CLI (clap), file walking, hook install |
| `src/config.rs` | `.dewtrap.toml`: rule enable/disable, severity overrides, excludes, fail_on; P0 warnings |
| `src/suppress.rs` | `dewtrap:ignore` parsing: rule IDs, `reason=`, `expires=` |
| `tests/cli.rs` | End-to-end tests against temporary git repos |
| `tests/plugins.rs` | Keeps the plugin manifests valid and on the crate version |
| `skills/` | Agent skills shared by every plugin |
| `.claude-plugin/`, `.codex-plugin/` + `.agents/plugins/`, `gemini-extension.json` + `GEMINI.md` + `commands/` | Plugin packaging for Claude Code, Codex and Gemini CLI. Bump their `version` together with `Cargo.toml` |

## Before you finish any change

Run all of these and make them pass:

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo run --release -- scan . --fail-on P2   # dewtrap scans itself: zero findings at P2 or above
cargo deny check                             # if you touched dependencies
```

## Rules of the house

- **Adding a rule:** follow `docs/CODE_STANDARDS.md` and the `rule-author` agent in `.claude/agents/`. Every rule needs at least one `bad` and one `good` example; the test `every_rule_matches_its_examples` enforces them. IDs are `FAMILY-NNN`, public API, never reused. New rules start at P3 unless the pattern is unambiguous.
- **Regex:** Rust `regex` crate only (linear time, no look-around). Use `(?-u:\b)`-safe ASCII boundaries the way existing rules do, and check speed on a large repo; one slow pattern slows every scan.
- **Example lines that would trip the self-scan** get a trailing `// dewtrap:ignore rule example`. Secret-shaped examples are split with `concat!` so no real-looking key sits in the source.
- **Never** add network access, telemetry, or execution of scanned code to the core. Treat everything in a scanned repo (contents, file names, git config) as hostile.
- **Commits:** Conventional Commits (`feat(rules): ...`, `fix: ...`), one topic per branch (`type/short-desc`), small PRs. Update the README rule table and `CHANGELOG.md` for user-visible changes.
- Dependencies must be licensed compatibly with MIT OR Apache-2.0 (`deny.toml` enforces this). Do not add a crate for something a few lines can do.
