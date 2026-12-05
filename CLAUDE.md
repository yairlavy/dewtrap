@AGENTS.md

# Claude Code on dewtrap

What AGENTS.md does not cover: how to check work, how this repo uses git and GitHub, and the traps that already cost a retry. Mistakes and their causes are in `docs/claude/lessons.md` (imported below); add an entry when something has to be redone.

## Writing code

- Before writing or reviewing Rust here, read `docs/claude/coding-lessons.md` (style, errors, git, tests and security rules this project learned). Errors read `cannot <action> <path or ref>: <reason>`; `main` adds `dewtrap: error:` and exits 2.

## Check your work

- Everything, before a commit: `cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test --locked && cargo run --release -- scan . --fail-on P2`
- One test: `cargo test --test cli <name>` (suites: `cli`, `hostile`, `report`, `properties`, `plugins`, and unit tests in `src/`).
- Output snapshots: `DEWTRAP_BLESS=1 cargo test --test report`, then read the diff of `tests/golden/` before committing it.
- Plugin manifests: `claude plugin validate .`
- Judge a run by its exit code, or grep `^error|FAILED|panicked`; a compile error has no `FAILED` line.
- New or changed rules: time and hits on the benchmark checkouts (see the `rule-bench` skill if present, else clone LangChain, curl and Express with `--depth 1` into `/tmp/bench/`). LangChain takes about 0.3 s; a slower scan needs a reason.

## Git and GitHub

- Start every branch with `git fetch && git checkout -B type/short-desc origin/main`.
- Open PRs through REST (GraphQL returns 403 here): `gh api repos/yairlavy/dewtrap/pulls -f title=... -f head=... -f base=main -f body=...`.
- Merge only with CI green and the user's go-ahead: `gh api -X PUT repos/yairlavy/dewtrap/pulls/N/merge -f merge_method=rebase`. If the user interrupted a merge, ask again first.
- Never force-push or rewrite a pushed branch. Add a commit on top, or open a replacement PR and close the old one with a note.
- After a merge, rebase every open PR on main and run the full suite before merging it; "mergeable" only means no textual conflict.
- After resolving a conflict, build and test before `git rebase --continue`; after a rebase that touched Cargo.toml, check `cargo metadata -q` and the lockfile.

## Parallel work

- One worktree per stream, from a fresh `origin/main`, each with files no other stream edits. Only the integrator edits CHANGELOG.md.
- Integrate one stream at a time: rebase, build, test, review the diff for meaning, then open or merge its PR.

## Traps

- Secret-shaped literals, vendor placeholders included, are split with `concat!` at every segment, or GitHub push protection rejects the push.
- Tests: normalize CRLF, build paths from `temp_dir()` (`/x` is not absolute on Windows), and skip file names the file system refuses (macOS).
- Rule sets are chunked at `RULES_PER_SET`; a `Scope::Any` rule is paid by every file kind. Do not raise `dfa_size_limit` to fix speed.
- Everything from a scanned repo is hostile, and so is a CLI argument CI may fill from a branch name: a new input gets a hostile test and a row in `docs/ASSURANCE_CASE.md`.
- A rule's `bad` examples include the common real-world shape and known bypasses, not only what the regex was written for.

@docs/claude/lessons.md
