@AGENTS.md

# Claude Code on dewtrap

AGENTS.md (above) is shared with Codex, Gemini and Cursor: what the project is, the file map, the
checks and the house rules. This file adds only what is specific to Claude Code. Top-level
`skills/`, `commands/` and the plugin manifests are the product shipped to users; `.claude/` is for
contributors (`.claude/README.md` says what lives where).

## Check your work

- Everything, before a commit: `cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test --locked && cargo run --release -- scan . --fail-on P2`
- One test: `cargo test --test cli <name>` (suites: `cli`, `hostile`, `report`, `properties`, `plugins`; unit tests: `cargo test --lib <name>`). A filter that matches nothing is green: read the "N passed" count.
- Judge a run by the exit code of the command itself (no pipe, or `${PIPESTATUS[0]}`); a compile error has no `FAILED` line.
- A new test is done only after you watched it fail without the fix (`git stash push -- src/`, run, `git stash pop`).
- Output snapshots: `DEWTRAP_BLESS=1 cargo test --test report`, then read the diff of `tests/golden/`. Never edit those files by hand (a hook blocks it).
- Plugin manifests: `claude plugin validate .`
- When a check cannot run here, say exactly what was and was not verified, in the PR and to the user.

## Hard rules

- No network, telemetry, model call or execution of scanned code in the Rust core.
- Never merge without the user's go-ahead and green CI; after the user interrupts a merge, ask again. Never force-push, rewrite a pushed branch, push to `main`, create a tag or release, use `--no-verify` or a push-protection bypass (the `guard-git` hook blocks these).
- Do not route around a denied tool call or a refused settings write: note it, list it as an owner step, go on.
- Everything from a scanned repo is hostile, and so is a CLI argument CI may fill from a branch or file name. One control per kind of input is not enough: when you fix one input (config, ignore file, rename flag, size cap), grep for its siblings in every scan mode.
- Secret-shaped literals, placeholders included, are split with `concat!` at every segment.

## Where the rest lives

| When | Read or use |
|---|---|
| Writing or reviewing Rust | `docs/claude/coding-lessons.md` |
| Editing `src/rules.rs` | rule `.claude/rules/rules.md` (loads by itself), skill `rule-bench`, agent `rule-author` |
| Editing `src/git.rs`, `main.rs`, `config.rs`, `suppress.rs`, `scan.rs`, `report.rs`, `fix.rs` | rule `hostile-input.md` |
| Editing `tests/**` | rule `tests.md` |
| Editing `.github/**`, `action.yml`, installers | rule `ci.md` |
| Editing plugin manifests, `skills/`, `commands/` | rule `plugins.md` |
| Branch, PR, CI polling, merge order | skill `ship-pr` |
| Several streams at once | skill `parallel-streams` |
| Cutting a release (owner only) | `/release` |
| Web research with sources | agent `researcher` |
| Review of a dewtrap diff | agent `code-reviewer` |
| Checking a list of findings before reporting them | agent `finding-verifier` |
| Security triage of a change with dewtrap itself | agent `dewtrap-reviewer`; fixes: `dewtrap-fixer` |
| A mistake cost a retry, a revert or a correction | add it to `docs/claude/lessons.md` with its destination |

The lessons log `docs/claude/lessons.md` is history: each entry names where its rule now lives. It is not imported; read it when a situation looks familiar.
