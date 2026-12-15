# .claude/: Claude Code setup for working ON dewtrap

Not part of the product. What dewtrap ships to its users is in the top-level `skills/`, `commands/`
and the plugin manifests; the three agents the plugin lists (`dewtrap-reviewer`, `dewtrap-fixer`,
`rule-author`) live in `agents/` here because the marketplace file points at them.

| Path | What | Loads |
|---|---|---|
| `../CLAUDE.md` (+ `AGENTS.md`) | checks, hard rules, the task table | every session |
| `rules/*.md` | guidance for one part of the tree (`paths:` in the front matter) | when a matching file is opened |
| `skills/<name>/SKILL.md` | procedures: `rule-bench`, `ship-pr`, `parallel-streams`, `release` (manual only) | on use |
| `agents/*.md` | workers with their own context and fewer tools | when delegated to |
| `settings.json` + `hooks/` | the few rules with no exceptions | enforced by Claude Code |
| `../docs/claude/lessons.md` | the log of mistakes and where each rule went | on demand |

## Hooks

They run on your machine once you trust this folder, so they are short shell scripts you can read
in a minute. They need a POSIX `sh` with `grep` and `sed` (Git Bash on Windows) and, for the format
hook, `rustfmt`. No network, no `jq`.

| Script | When | Does |
|---|---|---|
| `protect-files.sh` | before Edit/Write | blocks hand edits under `tests/golden/` (regenerate with `DEWTRAP_BLESS=1 cargo test --test report`); blocks if it cannot read its input |
| `guard-git.sh` | before Bash | blocks force-push, push to `main`, `--no-verify`, tag or release creation, the push-protection bypass |
| `format-rust.sh` | after Edit/Write | `rustfmt` on the edited `.rs` file, edition read from `Cargo.toml` |
| `stop-fmt-check.sh` | when Claude stops | `cargo fmt --check` if the tree has changes (about a second) |
| `after-compact.sh` | after a compaction | prints the lines that must survive |

`guard-git.sh` matches the text of the command, so a commit message that quotes one of those
commands is blocked too: put the message in a file and use `git commit -F`.

Test them: `sh .claude/hooks/test-hooks.sh` (pipes sample input, checks exit codes). To change or
turn one off for yourself, use `.claude/settings.local.json` (not committed). `settings.json` grants
no permissions: it only denies.
