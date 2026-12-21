# Lessons

Mistakes made while building dewtrap with Claude Code, each with its cause and the rule that prevents it. This file is the log: it is not loaded into sessions any more. Each rule now lives where it is applied (the table below), and `CLAUDE.md` links here. Add an entry when something has to be redone, and give it a destination in the same change.

## Where each rule lives

| Lesson | Destination |
|---|---|
| L1 fetch before branching | skill `ship-pr` step 1; `after-compact` hook reminder |
| L2 no force-push | hook `guard-git`; skill `ship-pr` step 8 |
| L3 PRs through REST | skill `ship-pr` step 6 |
| L4 merge only with go-ahead | `CLAUDE.md` hard rules; skill `ship-pr` step 9 |
| L5 push protection, `concat!` | `CLAUDE.md` hard rules; hook `guard-git` (bypass link); rule `rules.md` |
| L6 build before `rebase --continue` | skill `ship-pr` step 10 |
| L7 Cargo.toml after a rebase | skill `ship-pr` step 10 |
| L8 re-test every PR after a merge | skill `ship-pr` step 10 |
| L9 exclusive files per stream | skill `parallel-streams` step 1 |
| L10 judge by exit code | `CLAUDE.md` "Check your work" |
| L11 benchmark rule changes | skill `rule-bench`; rule `rules.md` |
| L12 real-world shapes in examples | rule `rules.md` |
| L13 say what was not verified | `CLAUDE.md` "Check your work"; rule `plugins.md` |
| L14 review agent diffs for meaning | agent `code-reviewer`; skill `parallel-streams` step 4 |
| L15 ASCII word boundaries | rule `rules.md` |
| L16 set size and scope cost | rule `rules.md`; skill `rule-bench` step 6 |
| L17 CRLF in tests | rule `tests.md` |
| L18 Windows paths in tests | rule `tests.md` |
| L19 names the file system refuses | rule `tests.md` |
| L20 hostile inputs | rule `hostile-input.md`; `CLAUDE.md` hard rules |
| L21 self-scan flags own examples | rule `rules.md` |
| L22 Claude Docs `update` shape | log only (a tool quirk, not about this repo) |
| L23 scripted edits after rustfmt | log only; the `format-rust` hook keeps files formatted as they are edited |
| L24 bounded CI polling | skill `ship-pr` step 7; rule `ci.md` |
| L25 do not route around a denial | `CLAUDE.md` hard rules |
| L26 shared files in the last stream | skill `ship-pr` step 2; skill `parallel-streams` step 3; `after-compact` hook reminder |
| L27 settings writes are refused | `CLAUDE.md` hard rules; rule `ci.md` |
| L28 shared usage limit | skill `parallel-streams` step 5 |
| L29 sibling inputs | rule `hostile-input.md`; `CLAUDE.md` hard rules |
| L30 quadratic paths | rule `hostile-input.md`; rule `tests.md` |
| L31 redaction per line | rule `hostile-input.md` |
| L32 CRLF and colon names again | rule `tests.md` |
| L33 pins on rebuilt branches | rule `ci.md` |
| L34 widening a rule | rule `rules.md`; skill `rule-bench` step 6 |
| L35 whose memory was measured | agent `finding-verifier` step 3; log |
| L36 option-like file names | rule `hostile-input.md` |
| L37 mirror the walk before re-implementing it | rule `hostile-input.md`; test `every_mode_reports_the_same_findings_for_new_files` |
| L38 a second workspace's build is checked too | `ci.yml` job `fuzz targets build` |
| L39 state an invariant as a property before trusting it | `tests/properties.rs` (the three properties that mirror the fuzz targets) |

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

## December 2026 review (PRs #43 to #52)

**L29. A control covered one input and not its sibling: the config was read from the base in `--diff`, `.dewtrapignore` was not (#43); `--no-renames` was pinned for `--history`, not for `--staged` and `--diff` (#44); the size cap held for files on disk, not for blobs and diff output from git (#44); excludes worked for `scan .`, not for `scan ../proj` or a named file (#47).**
*Why:* each fix was made at the place the bug was reported, and the same decision lived in a second place. *Rule:* when fixing one input or one scan mode, list every other mode and every sibling input of the same kind and test each.

**L30. Two paths were quadratic on input a pull request controls: every line against every hunk (52 s for a 0.8 MiB file), and a whole-file autofix guard per finding (6 s) (#45).**
*Why:* the time tests grew one dimension (file size), never two together. *Rule:* per-file work is linear; a hostile time test grows two dimensions at once (lines and hunks, findings and size).

**L31. A secret was redacted in the secret rule's finding and printed in full by a second rule on the same line (#46).**
*Why:* redaction was decided per finding; the secret belongs to the line. *Rule:* decide redaction per line, where the snippet is made.

**L32. Two of my new tests failed on windows-latest only: one read a checked-in YAML file without normalizing CRLF (L17 again), one wrote `0:x.py`, which on NTFS succeeds as an alternate data stream (#47, #44).**
*Why:* L17 and L19 were in the log, not at the place tests are written. *Rule:* now in `.claude/rules/tests.md`, which loads when a test file is opened.

**L33. zizmor failed every open pull request with `impostor-commit`, though none touched a workflow (#48).**
*Why:* `dtolnay/rust-toolchain` was pinned to SHAs on its `stable` and `nightly` branches, which are rebuilt on each Rust release, so the commits left every ref. *Rule:* pin to a commit on a long-lived branch or a release tag; when a check fails on a PR that did not touch its subject, look upstream first.

**L34. Widening SEC-006 to any name prefix added three false positives on Juice Shop (i18n keys, a constant holding a UUID) before the benchmark caught it (#50).**
*Rule:* run the benchmark on the vulnerable apps too, read every new hit, and narrow until they are mostly real; record the forms still missed in the PR.

**L35. I first measured memory with `RUSAGE_CHILDREN`, which includes the `git` child: after the fix it still showed 577 MB although dewtrap itself used 19 MB.**
*Rule:* say whose memory a number is; read the process's own `VmHWM`, and report the child's separately.

**L36. The pre-commit framework appends file names to the command, so a tracked file named `--write-baseline=x` was read as an option and the hook passed (#47).**
*Rule:* wherever another tool appends file names to a dewtrap command, the arguments end with `--`.

## December 2026 follow-up (PRs #56 to #67)

**L37. My first nested `.dewtrapignore` for git modes let a deeper file re-include a path under an ignored directory, and read each directory's file with its own `git cat-file` (#62).**
*Why:* I wrote the semantics from memory of gitignore instead of from what the directory walk does, and did not time a real diff. The test that compares the modes showed the first; `--diff HEAD~200` on LangChain showed the second (11.1 s against 9.2 s). *Rule:* when a second code path must agree with an existing one, write the test that compares their output first, and time the git modes on a diff of a few hundred files, not only directory scans.

**L38. `fuzz/Cargo.lock` had been stale for days: `cargo check --locked` in `fuzz/` failed on main and nothing reported it (#65).**
*Why:* the fuzz crate is its own workspace, built only by the nightly `cargo fuzz run`, which rewrites the lock without a word. *Rule:* everything that is built at night is at least compiled on pull requests.

**L39. Two invariants I wrote down for the new fuzz targets were false on main: an unclosed `reason="` swallowed `expires=`, and JSON output carried raw C1 and bidi characters (#65).**
*Why:* both were "obviously true" from reading the code. *Rule:* an invariant goes into a property test and runs (here 30,000 cases) before it is written into a doc or an assurance row.

## 21 December 2026 review (PRs #68 to #74)

**L40. The weekly mutants job died with "the runner has received a shutdown signal", which reads like GitHub's fault.**
*Why:* the seventh mutant made a reader return "more input" for ever, and a unit test pushed into a `Vec` until the machine had no memory. *Rule:* a job that runs broken code on purpose gets a memory limit as well as a timeout; reproduce the step that was running before blaming the runner.

**L41. A new test placed "next to the related one" took the `#[cfg(unix)]` of the test below it, and the suite no longer compiled on Windows.**
*Why:* I inserted before `#[test]`, not before the attributes and comments above it. *Rule:* insert a test above the doc comment of the next one, and look at the lines before and after it in the diff.

**L42. A corpus file named `nul.sh` broke the tests on Windows, where NUL is a device whatever the extension.**
*Rule:* no test file is named like a device (`nul`, `con`, `aux`, `prn`, `com1`).

**L43. Two worktrees with one `CARGO_TARGET_DIR` overwrote each other's `target/debug/dewtrap`, so a running suite tested the other branch's binary.**
*Rule:* one target directory per worktree while both build; copy an existing one to save the first build.

**L44. The test for a missing git object asserted the words of git 2.43; git 2.56 says something else.**
*Rule:* match on what dewtrap says, and list every wording of git it relies on; CI runs a newer git than this container.

**L45. My first version of "a bare CR ends a line" replaced the old reading of a line and lost findings that main reported: a call with U+2028 in a string, C code with a NUL, Chinese UTF-16 (#69).**
*Why:* I checked that new inputs were found and that four repositories gave the same output, and none of them holds such characters. *Rule:* a change to how text is read is additive, or it is compared with main on inputs made for it: every rule's `bad` example with the new separator put inside it.
