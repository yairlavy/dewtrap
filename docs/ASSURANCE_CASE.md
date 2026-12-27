# Assurance case

This document argues why it is reasonable to run dewtrap on code you do not trust, in a pre-commit hook or in CI on a pull request from a stranger. It names each threat, the control that answers it, and the test that keeps the control in place. OpenSSF Best Practices asks for this argument; it is also the checklist reviewers use for changes to `src/git.rs`, `src/scan.rs`, `src/report.rs` and `src/config.rs`.

## Claim

Scanning a repository with dewtrap does not run code from that repository, does not read or write outside the paths it was given, does not use the network, and produces output that cannot mislead its reader, whatever the repository contains.

## Trust boundaries

| Input | Trusted? | Why |
|---|---|---|
| File contents, file names, symlinks | No | Written by whoever authored the change |
| The repository's git config, `.gitattributes`, hooks | No | Can be shipped in an archive or set in a shared checkout |
| `.dewtrap.toml` on the branch under review | No | A pull request can edit it |
| `.dewtrap.toml` at the base of a `--diff` scan, `--config PATH` | Yes | Chosen by the reviewer or the CI owner |
| Command-line arguments | Mostly | May carry a ref from CI (a branch name), so refs are checked |
| The rules (`src/rules.rs`) | Yes | Reviewed code shipped in the binary |

## Threats and controls

| Threat | Control | Kept in place by |
|---|---|---|
| Running code from the repo | dewtrap never executes scanned files. git is called with `-c core.fsmonitor=false`, `--no-ext-diff`, `--no-textconv`, and blobs are read with `git cat-file blob` | `hostile_git_config_runs_nothing` (tests/cli.rs) |
| Options injected into git | A `--diff` ref starting with `-` is refused | `diff_ref_that_looks_like_an_option_is_rejected` |
| Reading outside the repo | No symlink is followed when walking; in git modes a symlink is only its target path | Symlink cases in `tests/hostile.rs` |
| Writing outside the repo | dewtrap writes only `-o FILE`, `--write-baseline FILE` and hooks; hook install replaces a symlinked hook instead of writing through it | Hook cases in `tests/hostile.rs` |
| Network access | The binary has no network code and no network dependency; `cargo deny` checks the dependency tree | strace test in `tests/hostile.rs` (run with `--ignored`) |
| Hiding changes from the scan | Diff parsing ignores git config that renames prefixes or merges hunks, treats `+++` as a header only after `diff --git`, scans type changes, and unquotes file names git quotes | Diff cases in `tests/hostile.rs`, `tests/properties.rs`, nightly fuzzing |
| Turning the scan off from the change | In `--diff` mode the config comes from the base; disabling or lowering a P0 rule always prints a warning | `diff_mode_uses_the_config_from_the_base`, `config_file_and_expiring_suppressions` |
| Silencing findings forever | Suppressions can carry `expires=`; an expired suppression stops working; `--require-reason` refuses bare ones | Suppression tests in `src/suppress.rs` |
| Denial of service | At most 1 MiB is read per file; regexes run in the linear-time `regex` crate; rule sets are split so the fast engine stays in use | Size and shape cases in `tests/hostile.rs`, benchmark in the PR checklist |
| Misleading the terminal | Control and bidi characters from the repo are printed as `\u{..}` | `text_output_escapes_terminal_control_characters` |
| Escapes through error messages | A ref with control characters is refused; git's stderr is escaped like repo text | `git_errors_cannot_carry_terminal_escapes` |
| Misleading an AI agent reading the fix plan | Snippets and names sit inside fences and code spans they cannot close; the plan says its content is data; the verify command shell-quotes the path | Report cases in `tests/hostile.rs`, `tests/golden/findings.md` |
| Leaking secrets through reports or logs | A secret's snippet keeps at most 12 characters of the text before the match and nothing of the match; config errors print no file content | `redaction_cuts_at_the_secret_wherever_it_sits`, golden snapshots in `tests/golden/` |
| `--fix=apply` writes outside the repo through a symlinked file or directory | Only regular files are rewritten; no directory between the file and its scan root (root included) may be a symlink; the canonical target must lie inside the canonical roots; the write is a rename, never a write through a link | `fix_never_writes_through_a_symlink_to_outside`, `fix_never_writes_under_a_symlinked_directory` |
| A fix clobbers content changed since the scan, or corrupts encodings | Flagged lines must still match their fingerprints and the bytes must equal what was read (checked again right before the rename); only edited lines' bytes change; UTF-16, invalid UTF-8, binary and over-cap files are skipped; temp file opened `create_new` with the original's permissions | `fix_skips_a_file_changed_between_scan_and_write`, `fix_keeps_crlf_bom_and_untouched_bytes`, `fix_skips_utf16_invalid_utf8_and_oversized_files`, `fix_keeps_file_permissions` |
| A fix overrides a reviewer's suppression or baseline, or a diff drives working-tree writes | Suppressed and baselined findings are never fixed; `--fix` with `--staged`, `--diff` or `--history` exits 2 | `fix_previews_applies_and_leaves_suppressed_and_baselined_lines`, `fix_refuses_git_modes` |
| A `--history` value from CI or a branch name reaches `git log` as an option | `checked_ref` refuses a leading `-` and control characters; the spec is followed by `--` | `history_rev_that_looks_like_an_option_is_rejected` |
| The scanned repo's `log.showSignature` + `gpg.program` (or fsmonitor) runs a command during `git log` | `--no-show-signature`, plus `core.fsmonitor=false` through the shared git command | `history_runs_no_command_from_git_config` |
| Repo config or attributes hide lines from `git log -p` (`log.showRoot=false`, `diff.noprefix`, `binary`/`-diff`, renames), or a UTF-16 file escapes as binary | `--root`, the diff flags pinned as in `--diff`, `--no-renames`; a patch that looks binary defers to the blob decoder | `history_config_and_attributes_cannot_hide_added_lines` |
| Commits under review add a `.dewtrap.toml` that turns off the rules for `--history base..HEAD` | For a range, the config is read from the base | `history_range_uses_the_config_from_the_base` |
| A file name or message injects a GitHub workflow command (`::add-mask::`, `::set-env`, `::stop-commands::`) or extra properties | `%`, CR and LF escaped per GitHub's rules (and `:` `,` in properties); every other control, bidi and line-separator character printed as `\u{..}` | `file_name_cannot_inject_workflow_commands` |
| A huge history exhausts memory | `git log -p` is streamed, removed lines are dropped, each file's buffer is capped at 16 MiB | Measured on Express (6,186 commits, 2.5 s) |
| A pull request hides a committed secret or allowlists its own leak | gitleaks scans the PR's commits with the base branch's `.gitleaks.toml`; main gets a full-history scan | `security.yml` job `gitleaks` |
| A workflow or the Action is exploitable (template injection, persisted credentials, excessive permissions) | zizmor 1.33.1 (pinned) fails CI on findings; CodeQL analyzes `actions` and `rust` | `security.yml` jobs `zizmor`, `codeql` |
| Release channels are hijacked through a long-lived token | PyPI and crates.io publish through OIDC Trusted Publishing scoped to `release.yml` and the `pypi` / `crates-io` environments; ghcr uses the job token; the image digest and PyPI files are attested | `release.yml` jobs `docker`, `pypi`, `crates-io` |
| A secret is hidden by padding its file past the 1 MiB cap, or a file is unreadable, and the scan reads as clean | Every file left out for size or a read error is named on stderr (`dewtrap: warning: not scanned: ...`), in directory, staged, diff and history modes; the name goes through `printable` | `files_left_out_are_reported_not_silently_clean`, `a_skipped_file_name_cannot_carry_terminal_escapes` |
| A mistyped path in CI scans nothing and passes | A path given on the command line that does not exist exits 2 | `a_missing_path_is_an_error_not_a_clean_scan` |
| A pull request lists its own files in `.dewtrapignore` | In `--diff` mode and for a `--history` range the ignore file is read from the base, like the config; a differing working-tree copy prints a warning | `diff_and_history_use_the_ignore_file_from_the_base` |
| A rename hides a file: moved out of an ignored directory, or from a name no rule covers to `.py`, it has no added lines | `--no-renames` is pinned for `--staged`, `--diff` and `--history`, whatever `diff.renames` says | `a_renamed_file_is_scanned_at_its_new_name` |
| A staged file name that starts like a stage number (`0:x.py`) makes the scan read another file's content | The index stage is spelled out (`:0:PATH`) | `a_staged_name_that_starts_like_a_stage_number` |
| A large blob in a change, or a file with very many hunks or findings, exhausts memory or time | The diff is streamed and only headers are kept; a blob is read up to the cap plus one byte; history lines are cut at the cap; line-to-hunk lookup and autofix guards are linear. git itself still loads a blob to diff it as text | `a_large_blob_in_a_change_is_not_read_into_memory`, `many_hunks_are_not_quadratic`, `many_fixable_findings_are_not_quadratic` |
| A secret leaks through another rule's finding on the same line | Every finding on a line that a secret rule reports gets the redacted snippet and no caret | `a_secret_is_redacted_in_every_finding_on_its_line` |
| A file named like an option (`--write-baseline=x`, `--fail-on=P0`) switches off the pre-commit framework hook, which appends file names to the command | The hook's `args` end with `--`; a user who sets `args` must keep it | `a_file_named_like_an_option_is_a_path_after_the_separator` |
| A path in SARIF is read as another file (`C#/x.py` as `C` plus a fragment) | `artifactLocation.uri` is percent-encoded | `sarif_uris_are_percent_encoded`, `hostile_file_names_in_directory_mode` |
| A model that triages findings is talked into hiding one by text in the repository | The triage skill may only confirm, explain or lower; every finding stays in its report; scanned text is data; the scan's exit code is unchanged by it | `skills/dewtrap-triage/SKILL.md` (instructions for an agent, not enforced by code) |
| A sub-directory's `.dewtrapignore` added by the change under review hides its files, or the git modes and the directory walk disagree on what is ignored | Git modes read the ignore file of every directory above a changed file with the walk's semantics; with a base each is read from the base, and a differing one is named in a warning | `nested_ignore_files_count_in_git_modes`, `every_mode_reports_the_same_findings_for_new_files` |
| A generated or hostile file floods the report (131,000 findings from 1 MiB), or a flood of one finding pushes another out | At most 1,000 findings per rule per file, counted per rule; the cut is announced on stderr with file and rule | `findings_are_capped_per_rule_so_one_rule_cannot_hide_another`, `findings_past_the_per_rule_cap_are_announced` |
| A file is hidden by its encoding: UTF-16 without a BOM | Recognized by where its NULs sit and decoded; autofix refuses it | `scans_text_with_a_stray_nul_bom_or_utf16`, `fix_skips_utf16_invalid_utf8_and_oversized_files` |
| A suppression outlives its date because `reason="` was never closed | The rest of the comment is still read for `expires=` | `an_unclosed_reason_does_not_swallow_the_expiry`, property test `suppression_needs_the_marker_and_a_reason_only_narrows_it` |
| `--format json` carries a C1 control, DEL or bidi character from a file name or snippet into a terminal or CI log | JSON and SARIF output writes them as `\uXXXX` escapes; `printable` and `json_safe` share one definition | `json_and_sarif_escape_what_the_serializer_leaves_raw`, property test `reports_never_carry_raw_control_characters` |
| A `#!` line is used to change which rules run | It can only add a language's rules to a file named without an extension, never remove one | `a_script_without_an_extension_gets_the_rules_of_its_shebang` |
| A workflow pins the Action to a commit but runs a newer scanner | The Action installs the version of its own checkout and builds that checkout when no release matches; `latest` only on request | `action-test.yml` (sub-directory job checks the installed version) |
| A check that did not run reads as a pass: the pre-push hook without an upstream | The hook prints a warning that nothing was scanned (it still lets the push through) | `pre_push_hook_says_when_it_has_nothing_to_compare_with` |
| A partial clone's config makes git fetch, and so run its `core.sshCommand`, while dewtrap reads an object | `GIT_ALLOW_PROTOCOL=none` and `GIT_NO_LAZY_FETCH=1` on every git call; a missing object is an error | `a_partial_clone_makes_no_network_call_and_runs_no_ssh_command` |
| The repository holds the report's file name as a symlink to a file outside it | `-o`, `--report` and `--write-baseline` refuse a symlink (`/dev` aside) | `reports_are_never_written_through_a_symlink` |
| A pull request adds its own findings to the baseline file | With a base, a baseline that git tracks is read where HEAD forked from it; a file that only the change adds counts as empty | `diff_and_history_use_the_baseline_from_the_base` |
| A file hides its findings through line ends, encoding or control characters that an interpreter accepts and dewtrap read differently | Besides the whole line, its parts between bare CRs (in JavaScript also U+2028 and U+2029) and, for a shell, the line without its NULs are matched, each with its own suppressions; a source name or `#!` line beats the binary heuristic | `a_bare_cr_and_the_javascript_separators_end_a_line`, `a_line_end_inside_a_string_hides_nothing`, `a_shell_reads_a_line_without_its_nuls`, `a_file_named_like_code_is_scanned_whatever_its_bytes_look_like`, `every_mode_reports_the_same_findings_for_new_files` |
| A placeholder in front of a live secret on one line decides for the line | Every match of a rule on the line is validated until one is real | `a_placeholder_does_not_hide_the_real_secret_after_it` |
| An ignore or config file that never ends (a link to `/dev/zero`) exhausts memory | Settings files must be regular files of at most 1 MiB; the walk opens an ignore file only on entering its directory | `endless_ignore_and_config_files_are_not_read` |
| A tree or a change with many files exhausts memory | Files are read, scanned and dropped one by one; in git modes 16 MiB at a time | `memory_does_not_grow_with_the_number_of_files` |
| A line that only a merge commit added is in no diff | `--history` reads git's dense combined diff of merges | `history_finds_lines_that_only_a_merge_added` |
| Text that only a model sees (tag characters, variation selectors) reaches an AI agent through a report | `printable` and `json_safe` escape Unicode's `Default_Ignorable_Code_Point`, the interlinear marks and the blank Braille cell (U+FE0F, which emoji end with, may pass) | `hidden_text_and_runner_commands_never_reach_the_reader_raw` |
| A snippet in a CI log is a workflow command (`##[stop-commands]x` anywhere in a line, `::cmd::` at its start) | Both are broken up in every format; the Action also prints the scan between `::stop-commands::` and a random token | `hidden_text_and_runner_commands_never_reach_the_reader_raw`, `a_snippet_cannot_start_a_line_with_a_workflow_command` |
| The diff printed by `--fix` leaks a secret | Every line it shows is checked against the secret rules, whatever the findings say; the body of a private key is left out | `fix_diff_shows_no_secret_and_starts_no_workflow_command` |
| The Action's source build runs a program from the pull request (`rust-toolchain.toml` with `path`) | The build runs in `RUNNER_TEMP` | `action-test.yml` (hostile checkout step) |
| A push of another branch than the checked-out one is not scanned | The pre-push hook reads the refs that git gives it | `pre_push_hook_says_when_it_has_nothing_to_compare_with` |
| A file with very many variables or one huge line makes data flow slow | At most 64 variables are followed; lines over 2,000 bytes are left out of it and still get every plain rule | `many_variables_and_long_lines_stay_cheap` |
| Unsafe Rust | `#![forbid(unsafe_code)]` in the crate | The compiler |
| Supply chain of dewtrap itself | All Actions pinned to commit SHAs, Dependabot, cargo-deny, OpenSSF Scorecard, release archives with SHA-256 and signed build provenance | `.github/workflows/`, `deny.toml` |

## Known gaps

These are tracked in the roadmap and in `docs/SECURITY_TESTING.md`:

- Rules are regular expressions over single lines: they miss data flow across lines and files, and an attacker who knows the rules can write code that avoids them. dewtrap is one layer, not a proof that code is safe.
- `-o DIR/report.md` still follows a symlink that stands for a *directory* on the way.
- In a directory scan, a file that git tracks but `.gitignore` lists is not scanned; the git modes scan it.
- The staged (pre-commit) mode trusts the working tree's `.dewtrap.toml` and `.dewtrapignore`, because it runs on the developer's own machine. So does a directory scan (`dewtrap scan .`): in CI on a pull request, use `--diff`.
- A file named on the command line is still scanned when only `.gitignore` or `.dewtrapignore` lists it.
- git's own memory use for the text diff of a very large blob is outside dewtrap's control.
- The redacted form of a secret line keeps up to 12 characters of the text before the match. A second secret that no rule recognizes, standing in those 12 characters, would be shown.
- The cap of 1,000 findings per rule per file is applied before the baseline: in a file with more than 1,000 baselined findings of one rule, a new one past the first 1,000 is not reported (the warning is printed on every run).
- A shell also runs an ASCII script that starts with a UTF-16 byte order mark, or whose first 8 KiB look like UTF-16; dewtrap decodes it as UTF-16 and finds nothing.
- UTF-16 without a BOM is recognized only when most of its text is Latin-1; in other scripts it is still skipped as binary, without a warning, unless its name is that of a source file.
- In `--history`, a script named without an extension is scoped by its `#!` line only in the commit that added line 1.
- The pre-push hook lets a push through when it has no upstream and no `origin/HEAD`; it warns, it does not scan.
- The new fuzz targets (`config`, `suppress`, `report`) are built on every pull request but run only in the nightly workflow.

## Changing a control

A pull request that weakens any control above must say so in its description and add or update the test named in the table. Reviewers check this file when a change touches the files listed at the top.
