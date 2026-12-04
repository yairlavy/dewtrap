# Security testing: the hostile-repo suite

dewtrap scans repositories it must not trust. `tests/hostile.rs` builds repositories designed to
attack it and runs the real binary against each one, in its own temp directory. Every run must
finish within 20 seconds and exit 0 or 1. A panic (exit 101) or a git error (exit 2) fails the test.

```sh
cargo test --test hostile                 # the suite
cargo test --test hostile -- --ignored    # plus the strace check and the known issues
```

| Area | What the repository does | Expected |
|---|---|---|
| Symlinks | `link.py` points at a secret file outside the repo and `linkdir` at an outside directory, in directory, `--staged` and `--diff` modes | Nothing outside is read. In git modes, dewtrap sees only the link's target path, which is what git stores |
| Type change | A committed symlink is replaced by a regular file | The new file is scanned |
| Size | A 50 MB single-line file, files of exactly 1 MiB and 1 MiB + 1 byte, a sparse 4 GiB file | Over the cap is skipped. At most 1 MiB per file is read (peak RSS is checked) |
| Shape | 100k lines of nested brackets, one 800k-bracket line, 5000 files, a 255-byte name, 1000 nested directories | Finishes in time, finds what it should |
| Names | Newline, ESC/BEL, quotes, backslash, space, tab, RTL override, leading dashes, non-ASCII, invalid UTF-8 | Text output has no raw control or bidi characters, and each finding stays on its own lines. JSON and SARIF parse and carry the exact name. Git modes unquote git's C-style paths |
| Diff parsing | An added line `++ b/clean.py` (shown as `+++ b/clean.py`), `diff.mnemonicPrefix`, `diff.noprefix`, `core.quotePath=false`, `diff.interHunkContext`, `binary`/`-diff` attributes, a staged gitlink | Added lines are attributed to the right file, nothing is hidden, unchanged lines are not reported, and the scan does not abort |
| Encodings | Invalid UTF-8, a UTF-8 BOM, CRLF, mixed endings, CR-only, UTF-16 LE/BE with BOM | No crash. UTF-16 is skipped as binary. A CR-only file counts as a single line |
| Reports | Backtick runs, HTML and Markdown in a flagged line | The snippet stays inside its fence. SARIF messages carry only rule text |
| Hooks | `core.hooksPath` relative, containing a space, and not yet created, installed from a subdirectory; an existing hook; a dangling or live symlink as the hook | The hook lands where git looks. Existing hooks are refused without `--force`. A symlink is replaced, never written through |
| Network | Scans run under `strace -f -e trace=network` (Linux, ignored by default) | No socket other than AF_UNIX |

Known issues are kept as `#[ignore = "known issue: ..."]` tests so that they stay visible:

- A file name containing a newline is written raw into the Markdown fix plan, outside any fence. This can inject headings or instructions into a plan meant for an AI agent.
- One NUL byte in the first 8 KiB marks a file as binary, so it is skipped. JavaScript allows a raw NUL in a comment.

Also known and not covered by a failing test: in git modes, a path that is not valid UTF-8 is skipped.
