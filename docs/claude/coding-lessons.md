# Coding lessons for dewtrap

Rules for writing code in this repo, each learned from a bug, a review or a measurement in its history. Format: the rule, then why, then where it came from. Read `AGENTS.md` and `docs/CODE_STANDARDS.md` first; this file only adds what bit this project.

## Rust style

1. **Clap doc comments are `--help` text: don't add backticks to them for clippy. Add the name to `doc-valid-idents` in `clippy.toml` instead.**
   Why: clap copies `///` on `ScanArgs` fields into `--help` word for word, so a lint fix would change the CLI's output.
   From: 9089cd1 (strict lints).
2. **When you add a `Scope` variant, update every exhaustive list of scopes in the same PR: the per-kind groups in `Engine::new`, the `match` in `tests/properties.rs` and the paths in the fuzz targets.**
   Why: `Scope::Config` landed without the property-test arm, and main stopped compiling.
   From: 3b94bac (#21), after 0a8d2b5 (#19).
3. **Print a `serde_json::Value` with `format!("{v:#}")`, not `to_string_pretty(..).expect(..)`.**
   Why: the bytes are the same (2-space indent, golden files unchanged), and a `Value` can't fail to print, so the `expect` goes away.
   From: 9089cd1.
4. **Keep `Finding` fields stable. Data that only the text report needs gets `#[serde(skip)]`.**
   Why: `Finding` is serialized as is into JSON `schema_version: 1`, which tools parse. Adding a field is fine; renaming or removing one breaks them.
   From: c505cfd (#15), #26 (caret span).

## Error handling

5. **Write user-facing errors as `cannot <do what> <path or ref>: <why>`. `main` adds the `dewtrap: error:` prefix and exit code 2.**
   Why: bare `?` on io calls printed `Permission denied (os error 13)` with no file, and git failures printed the whole hardened argument list.
   From: 9089cd1.
6. **Escape any text from the scanned repo with `report::printable` before it goes into an error or a warning, the same as in reports.**
   Why: `ConfigError` echoes config content and paths, and an escape sequence in them would reach the terminal raw.
   From: b3e892b (#8), 49b7d46 (#17).
7. **Return only the message and line number from a TOML parse error, never the error's source excerpt.**
   Why: the excerpt echoes the content of a hostile file into the terminal and CI logs.
   From: 49b7d46 (#17).
8. **A bad file in the scanned repo is skipped (`None` from `scan::load`/`from_bytes`), with `scan::warn_not_scanned` on stderr when it was unreadable or over the cap (binary files are skipped by design, without a word). A path that does not exist, and a broken tool setup (bad config, git failure, an unwritable `-o`), return an error.**
   Why: one unreadable file must not stop a scan of 3,000 files, but a skip must never read as a clean file: padding a file past 1 MiB hid a secret, and a mistyped path scanned nothing and exited 0.
   From: d07e3f9 (#1), 49b7d46 (#17), the review against rust-anything's pitfalls (Dec 9).

## git and subprocesses

9. **Run every git command through `git::git()`, which passes `-c core.fsmonitor=false -c core.quotePath=true`. Never call `Command::new("git")` directly for a scanned repo.**
   Why: a repo's own `core.fsmonitor` ran a command on every git call dewtrap made.
   From: b3e892b (#8).
10. **Read file content with `git cat-file blob`. Never use `git show` or `git diff` output as content.**
    Why: a textconv driver in the repo's `.gitattributes` runs on `show` and `diff`. `cat-file` is plumbing and never runs filters.
    From: b3e892b (#8).
11. **Pin every diff setting a repo can override: `--no-ext-diff --no-textconv --text --src-prefix=a/ --dst-prefix=b/ --inter-hunk-context=0 --ignore-submodules=all --diff-filter=ACMRT`.**
    Why: `diff.noprefix`, `diff.mnemonicPrefix`, `binary`/`-diff` attributes and `diff.interHunkContext` each hid added lines or reported unchanged ones; a gitlink aborted the scan; a symlink turned into a file (T) went unscanned.
    From: 52db5e6 (#18).
12. **Pass every ref from the user or CI through `checked_ref`, which refuses anything that starts with `-`.**
    Why: `--diff=--output=FILE` reached `git diff` as an option, and git wrote the file.
    From: 54cc185 (#22).
13. **In `parse_diff`, a `+++` line is a file header only between `diff --git` and the first `@@`.**
    Why: an added line `++ b/x` prints as `+++ b/x`. It started a fake file, and later hunks were checked against the wrong file.
    From: 52db5e6 (#18), regression test in c8fff81 (#21).
14. **Unquote diff paths (C-style octal escapes, the tab git adds after a name with a space). Skip a name that is not UTF-8; never abort on it.**
    Why: a name with a space aborted the scan, and names git quotes (`"`, `\`, control characters) were skipped.
    From: 52db5e6 (#18).
15. **In `--diff` mode, read config from the merge base, never from the working tree.**
    Why: otherwise a pull request could add a `.dewtrap.toml` that turns off the rules that scan it.
    From: 54cc185 (#22).

## Cross-platform

16. **Build test paths from `std::env::temp_dir()`. Never write `"/repo"`.**
    Why: `/repo` is not absolute on Windows, so the code under test took a different branch there.
    From: e88dfb2 (#17).
17. **Keep paths with a root, a prefix or `..` away from the `ignore` crate's matcher. Check `Component::Normal | CurDir` first.**
    Why: `ignore` panics on a rooted relative path such as `/x` on Windows.
    From: e88dfb2 (#17).
18. **To make a path relative, strip both `current_dir()` and its `canonicalize()` form.**
    Why: on Windows, `canonicalize()` returns `\\?\C:\...` and `current_dir()` does not, so errors showed the full path.
    From: 0fece28 (#17).
19. **Normalize CRLF to LF in tests that read checked-in text files.**
    Why: Windows checkouts can turn LF into CRLF, and the plugin manifest test failed there. Scanning already handles it because `str::lines()` strips `\r`; a property test checks that CRLF finds the same as LF.
    From: 2fd208d (#13), 7c5663e (#21).
20. **Convert only `MAIN_SEPARATOR` to `/` in shown paths, never `\` on every OS.**
    Why: on Unix a backslash is part of the file name, and it was reported as `/`.
    From: 52db5e6 (#18).
21. **In tests that create hostile file names or deep trees, skip the case when the file system refuses it.**
    Why: macOS APFS rejects names that are not UTF-8 and caps paths at 1024 bytes, so test setup failed there.
    From: 3e832e3 (#18).

## Performance

22. **Keep each `RegexSet` at `RULES_PER_SET` (24) patterns or fewer, with `dfa_size_limit(64 << 20)`.**
    Why: about 100 patterns overflowed the lazy DFA cache (LangChain went from 0.27s to 12.7s). Later, about 60 patterns in one set went from 0.3s to 1.9s.
    From: 0d903c8 (#4), 63fcf76 (#14).
23. **Give config-only rules a narrow scope (`Scope::Config`), not `Any`.**
    Why: every `Any` rule joins every file kind's sets. Scoping kept the all-files set in one chunk and the scan as fast as before.
    From: 0a8d2b5 (#19).
24. **Write `\b` in rule patterns. The engine rewrites it to `(?-u:\b)`, so don't hand-write Unicode-aware boundaries.**
    Why: Unicode `\b` pushes the regex crate off its fast DFA for any non-ASCII text.
    From: d07e3f9 (#1), the comment on `scan::ascii_boundaries`.
25. **Cap the read itself (`take(MAX_FILE_BYTES + 1)`), not the size you check after reading.**
    Why: a sparse 4 GiB file used 4 GiB of RAM before the 1 MiB cap was checked.
    From: 52db5e6 (#18).
26. **For an engine change, show that findings stay byte-identical on LangChain, curl and Express, and give the before and after timings.**
    Why: every perf change here (#4, #5, #14) was accepted on that evidence.
    From: 3cfe7a3 (#5), 63fcf76 (#14).

## Tests

27. **Each `unless` exception needs a `bad` example for the most dangerous case it must not hide.**
    Why: the CICD-004 exception for env assignments also matched `run: ${{ ... }}`, the worst case.
    From: 975d1f4 (#2).
28. **A pattern that matches inside a quoted string needs one alternative per quote type, and a `bad` example for each.**
    Why: INJ-001/002 missed `WHERE name = '{name}'` because the inner quote ended the match.
    From: 0d903c8 (#4).
29. **Run a new rule over real repos before merging. Narrow it to the sink (HTTP response helpers) if it flags library code.**
    Why: ERR-001 flagged plain `return str(e)` in libraries.
    From: 63fcf76 (#14).
30. **Re-bless golden files only for a change you meant to make (`DEWTRAP_BLESS=1 cargo test --test report`), and say so in the commit.**
    Why: the snapshots are how output changes get reviewed. A silent re-bless hides a format break for tools.
    From: c505cfd (#15), 7c4de61 (#15).
31. **Keep every regression test that property tests or fuzzing find as a plain unit test.**
    Why: `@@ -1 +<huge>,<huge> @@` overflowed `start + count - 1` (a panic in debug and fuzz builds). The fix (`checked_add`) has a named test so it can't come back.
    From: c8fff81 (#21).

## Security

32. **Treat binary detection as a way to hide a file: only magic numbers that no source file can start with count, plus a control-byte share. Never a single NUL.**
    Why: one NUL in a JS comment hid the whole file, and UTF-16 files (PowerShell, `.reg`) were skipped along with their secrets.
    From: 7d125c5 (#25).
33. **In the Markdown fix plan, keep repo text inside code spans and fences it cannot close, and shell-quote paths in the verify command.**
    Why: AI agents read the plan. A file name with newlines injected instructions, and `x;rm -rf ~.py` chained a command.
    From: e84cc3a (#18).
34. **Before writing a hook, check `symlink_metadata()`. Remove an existing file (even a dangling symlink) and never write through it.**
    Why: `hook install` wrote through a symlinked hook to wherever it pointed.
    From: 52db5e6 (#18).
35. **Turning off or lowering a P0 rule must always warn, on stderr and in JSON `config_warnings`. Refuse a discovered config that is a symlink.**
    Why: the config comes from the scanned repo, so it's hostile input and can't be allowed to weaken a scan silently.
    From: 49b7d46 (#17).

## Checks that fail closed

Distilled from [rust-anything](https://github.com/erkamyaman/rust-anything)'s `docs/pitfalls.md` and its 16-auditor review (`docs/audit/`), a Rust tool whose mistakes were mostly checks that said "pass" when they could not run. Each rule below was checked against dewtrap on Dec 9.

36. **A check that cannot run must not read as a pass.** A missing input (path, baseline, config) is an error; a file left out is a warning that names it; "nothing to compare" is printed as such. Test the negative case: a test for "0 findings" also asserts there was something to scan.
    Why: rust-anything's `gate` passed after its recording was deleted, and dewtrap scanned a mistyped path as clean.
37. **A guard is finished only when you have watched its test fail without it.** Stash the fix (`git stash push -- src/`), run the new test, see it red, then restore.
    Why: tests written after the fix often pass for another reason (rust-anything: "a planted bug can be refused for the wrong reason").
38. **One decision, one function.** When two places decide the same thing (what is binary, what a rule ID looks like, how a path is shown), both call one function; never a copy of its rules.
    Why: rust-anything's `analyze` kept its own copy of `bridge`'s rules and suggested units `bridge` refused.
39. **Fix a bug where the value is made, not in one reader of it.** An unescaped path is fixed where paths are formatted for output, so every format gets it.
40. **A detector built from a list of known forms is silent on the next form.** For each new rule, write in the PR which forms it does not cover, and give a `bad` example for the nearest variant (another quote type, another spelling of the call, the call split over two lines).
    Why: five reviews in a row each found the next form; the benchmark found the same in INJ-026, WEB-008 and MEM-007.
41. **Judge a run by its exit status, never by filtered output.** `cmd | tail` and `cmd | grep` report the pipe's last exit code; use `${PIPESTATUS[0]}` or run without the pipe. A `cargo test <filter>` that matches nothing is green: check the "N passed" count.
    Why: L10 happened again on Dec 9 (`| tail -1; echo $?` printed 0 for runs that exited 2).
42. **Assert on structure and on absence.** Parse JSON instead of matching substrings, and assert that the bad thing is missing (no ESC byte, no second workflow command), not only that the good thing is present. A test pinned by a substring passes after a rename.
43. **Escape hatches are bounded and visible.** Suppressions need a reason and may expire, baselines are explicit files, and nothing that weakens a scan (a P0 turned off, a file skipped) is silent.
44. **Every number in the docs is measured**, with what was run, on what machine, and the date; time on a quiet machine or say it was loaded.

