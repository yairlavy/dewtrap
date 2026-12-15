#!/bin/sh
# SessionStart (compact): what must survive a compaction.
cat <<'NOTE'
dewtrap reminders after compaction:
- Full check before a commit: cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test --locked && cargo run --release -- scan . --fail-on P2 (judge by exit code).
- Branch from a fresh origin/main (git fetch first). PRs through gh api (REST). Never merge without the user's go-ahead, never force-push, never push to main, no tags.
- Shared files (CHANGELOG, ASSURANCE_CASE, README) change only in the stream that merges last.
- No network, telemetry, model call or execution of scanned code in the Rust core; scanned input is hostile.
- Rule changes: bad examples with the common real shape, then the rule-bench skill.
- Run git branch --show-current and git status before the next edit.
NOTE
