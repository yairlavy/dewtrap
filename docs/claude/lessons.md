# Lessons

Mistakes made while building dewtrap with Claude Code, each with its cause and the rule that prevents it. Loaded by `CLAUDE.md`. Keep entries short; when a rule moves into `CLAUDE.md`, a skill or a test, delete the entry and say where it went.

## Git and GitHub

**L1. PR #3 carried a stale copy of an already merged commit (Dec 3).**
I branched from a local `origin/main` that was not fetched after a rebase-merge, and rebase-merge rewrites SHAs. *Why:* no `git fetch` before branching. *Rule:* every branch starts with `git fetch && git checkout -B type/desc origin/main`; never build on a branch whose PR was rebase-merged.

**L2. Force-push was denied (PR #3, PR #17).**
*Why:* rewriting a pushed branch is blocked here, and it hides history from reviewers. *Rule:* never rewrite a pushed branch. Put the fix on top (`git fetch origin B && git reset --hard FETCH_HEAD && git cherry-pick <fix>`), or push a new branch, open a replacement PR and close the old one with a note.

**L3. `gh pr create` failed with GraphQL 403.**
*Rule:* use REST: `gh api repos/yairlavy/dewtrap/pulls -f title=... -f head=... -f base=main -f body=...`; merge with `gh api -X PUT repos/yairlavy/dewtrap/pulls/N/merge -f merge_method=rebase`.

**L4. A merge was denied by the auto-mode classifier (PR #1 at first; PR #26 right after the user interrupted the command that was about to merge it).**
*Why:* merging is the user's call; an interruption withdraws the go-ahead for that action. *Rule:* merge only under the user's standing approval and with CI green; after the user interrupts a merge, ask before merging that PR.

**L5. GitHub push protection blocked a push: Slack's own placeholder webhook URL in a rule example (PR #19).**
*Rule:* split every secret-shaped literal with `concat!`, each path segment separately, placeholders included. Never use the bypass link; rewrite only unpushed history.

**L6. A conflict resolved with a regex dropped a closing brace, and `git rebase --continue` ran before anything compiled (PR #24).**
*Rule:* after resolving a conflict, build and test (`cargo test --locked --no-run` at least) before `git rebase --continue`.

**L7. A textual auto-merge left two `[dev-dependencies]` tables in Cargo.toml (PR #21).**
*Rule:* after a rebase that touches Cargo.toml, check `cargo metadata -q > /dev/null`; rebuild Cargo.lock from main's lock plus `cargo update -w`, and diff the package names.

**L8. One PR added `Scope::Config`; another PR's test had an exhaustive match over `Scope`, so main would have broken (PRs #19 and #21).**
*Why:* GitHub's "mergeable: clean" only means no textual conflict. *Rule:* after every merge, rebase each open PR on main and run the full suite before merging it.

**L9. Two parallel agents fixed the same `parse_diff` bug in two different ways (PRs #18 and #21).**
*Rule:* give each parallel stream exclusive files. When two streams touch the same function, merge one and port the other's tests onto it.

**L26. Two PRs both inserted rows before the same line of docs/ASSURANCE_CASE.md, so the second could not merge and needed a replacement PR (#33 → #35, Dec 6).**
*Why:* I pushed each stream's CHANGELOG and assurance rows as soon as its code was ready, and a pushed branch cannot be rebased here. *Rule:* push a stream's branch only after the previous stream merged and it is rebased on that main; or keep shared-file edits (CHANGELOG, ASSURANCE_CASE, README) in the stream that merges last.

## Verifying work

**L10. A compile error went unnoticed because I filtered test output for `FAILED|panicked` only (PR #21); again on Dec 9, `cmd | tail -1; echo $?` printed the exit code of `tail`, not of dewtrap.**
*Rule:* check the exit code of the command itself (no pipe, or `${PIPESTATUS[0]}`), or grep for `^error|FAILED|panicked`.

**L11. The first rule set produced 122 P1 findings on LangChain, mostly false positives.**
*Rule:* every new or changed rule is run on the benchmark repos (LangChain, curl, Express) for time and hits before its PR, and a sample of hits is read by hand.

**L12. Rules matched their own examples but missed or over-matched real code: CICD-004's exception also exempted `run:` and `prompt:` (PR #2), INJ-001/002 missed SQL containing a quote (PR #4), ERR-001 flagged plain `return str(e)` in libraries (PR #14).**
*Why:* examples were written to fit the pattern. *Rule:* `bad` examples include the most common real shape and known bypasses; `good` examples include the nearest safe look-alike.

**L13. The Codex and Gemini plugin manifests were never loaded in the real CLIs (installing them was blocked).**
*Rule:* when a check cannot run, say exactly what was and was not verified ("follows the docs, not loaded"), in the PR and to the user.

**L14. A subagent mapped SARIF `precision` to severity; review caught it, CI did not (PR #15).**
*Rule:* review subagent diffs like outside PRs: check meaning, not only green checks.

## Performance

**L15. Unicode `\b` made scans 35x slower.**
*Rule:* word boundaries are ASCII (`(?-u:\b)`, applied by `ascii_boundaries`); never add a Unicode `\b`.

**L16. The RegexSet's lazy DFA cache overflowed as rules grew: LangChain went to 12.7 s (PR #4), later to 1.9 s (PR #14).**
*Rule:* do not raise `dfa_size_limit`; sets are chunked by `RULES_PER_SET`. Rules with `Scope::Any` are paid by every file kind, so prefer a narrow scope. Time `scan` on LangChain before and after (baseline about 0.3 s).

## Cross-platform

**L17. A test assumed LF; Windows checkouts have CRLF (PR #13).**
*Rule:* tests that read files from the repo normalize `\r\n`.

**L18. `/repo` is not an absolute path on Windows and made the `ignore` crate panic; `canonicalize` returns `\\?\C:\...` there (PR #17).**
*Rule:* build test paths from `std::env::temp_dir()`; when comparing paths, try both the raw and the canonical form.

**L19. macOS (APFS) refuses invalid UTF-8 file names and paths over 1024 bytes (PR #18).**
*Rule:* a test that creates hostile files skips the cases the file system refuses instead of unwrapping.

## Security of dewtrap itself

**L20. Inputs were trusted that an attacker controls: a scanned repo's git config ran commands (PR #8), a `--diff` value reached git as an option (PR #22), a pull request could edit `.dewtrap.toml` to switch rules off (PR #22).**
*Rule:* for every new input (file content, file name, git config, config file, a CLI argument CI fills from a branch name), ask what an attacker could do with it, add a hostile test, and add the control to `docs/ASSURANCE_CASE.md`.

**L21. dewtrap flagged its own files: rule examples, and the `curl | sh` line in install.sh.**
*Rule:* that is the self-scan working. Suppress only with `dewtrap:ignore ID <reason>`, and build secret-shaped test strings at runtime.

## Tools and environment

**L27. Repository settings writes (topics, Discussions, Pages) are refused by the GitHub proxy in this environment (Dec 6).**
*Rule:* do not retry or route around it; list each setting as an owner step in the PR and the plan.

**L28. Seven background agents all stopped at the same moment on the account's usage limit (Dec 5).**
*Why:* parallel agents share one limit. *Rule:* their work stays in the worktrees; resume each with SendMessage after the reset, and integrate the ones that finished first.

**L22. Claude Docs `update` was rejected with `"as"` at the top level.**
*Rule:* `{"with": {"as": "markdown", "from": {"kind": "inline", "content": ...}}}` with `ifHash` and `ifRev`; type real characters, not `\u` escapes.

**L23. Python edit scripts asserting `s.count(old) == 1` failed after rustfmt reflowed the code.**
*Rule:* read the formatted text before scripting an edit, or use the Edit tool.

**L24. CI polling loops ran past 600 s, moved to the background and printed nothing.**
*Rule:* poll `[.check_runs[] | select(.status != "completed")] | length` in loops bounded well under 600 s, then print the conclusions.

**L25. The classifier blocked installing the Codex and Gemini CLIs.**
*Rule:* do not route around a denial. Verify another way if one exists, and tell the user what is still unverified.
