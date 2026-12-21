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
| Encodings | Invalid UTF-8, a UTF-8 BOM, CRLF, mixed endings, CR-only, UTF-16 LE/BE with BOM, a raw NUL in a JavaScript comment | No crash. UTF-16 with a BOM is decoded and scanned. One NUL does not make a file binary. The parts between bare CRs are matched as well as the whole line; line numbers count LF only, as git does |
| Reports | Backtick runs, HTML and Markdown in a flagged line | The snippet stays inside its fence. SARIF messages carry only rule text |
| Hooks | `core.hooksPath` relative, containing a space, and not yet created, installed from a subdirectory; an existing hook; a dangling or live symlink as the hook | The hook lands where git looks. Existing hooks are refused without `--force`. A symlink is replaced, never written through |
| Network | Scans run under `strace -f -e trace=network` (Linux, ignored by default) | No socket other than AF_UNIX |

Known issues are kept as `#[ignore = "known issue: ..."]` tests so that they stay visible. There are none right now: the Markdown fix-plan injection through file names was fixed in #18, and the NUL-byte and UTF-16 issues by the encoding change.

Also known and not covered by a failing test:

- A file is binary, and skipped, when it starts with a known binary magic number (ELF, PE, Mach-O, PNG, JPEG, ZIP, gzip, wasm, SQLite) or when more than 1/16 of its first 8 KiB (and more than 64 bytes) are control bytes other than tab, newline, form feed, carriage return and ESC. Compressed data has about 11% of those, text almost none. A file with the name or the `#!` line of a script is scanned in any case, unless it starts with such a magic number, and then a warning names it. Another file padded with hundreds of NULs is still skipped; like the 1 MiB cap, that is a deliberate trade-off.
- UTF-32, and UTF-16 without a BOM in a script other than Latin, are skipped as binary unless the name is that of a source file.
