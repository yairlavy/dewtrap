---
paths:
  - "tests/**"
---

# Tests

- A test that reads a checked-in file normalizes CRLF first: `.replace("\r\n", "\n")`. Windows checkouts convert line endings (this failed CI again in December 2026).
- Build paths from `std::env::temp_dir()`; `/repo` is not absolute on Windows. When comparing paths try the raw and the canonical form.
- Hostile file names: skip a case the file system refuses instead of unwrapping. On Windows a colon in a name writes an alternate data stream and succeeds, so gate such a test with `#[cfg(not(windows))]`; APFS refuses invalid UTF-8 and paths over 1024 bytes.
- Insert a new test next to the related ones, not at the end of the file: two branches that both append at the end conflict. Insert it above the attributes and doc comment of the next test, not between them and its `#[test]`.
- Never name a test file like a Windows device (`nul.sh`, `con.py`, `aux.js`).
- Watch a new test fail without the fix before trusting it.
- Assert on structure and on absence: parse JSON, and assert the bad thing is missing.
- A scan that must stay fast gets a test under the suite's `LIMIT`; grow two dimensions at once (lines and hunks, findings and file size).
- `tests/golden/` is regenerated with `DEWTRAP_BLESS=1 cargo test --test report`, only for a change you meant, and the commit says so.
