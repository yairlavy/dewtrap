---
name: parallel-streams
description: Run several dewtrap changes at once without collisions - one worktree per stream from a fresh origin/main, exclusive files, one integrator for shared files, one merge at a time. Use before starting parallel agents or more than one open PR.
---

# Parallel streams

1. **Split by file before starting.** Each stream gets files no other stream edits. Two streams that need the same function become one stream; if that was missed, merge one and port the other's tests onto it.
2. **One worktree per stream**: `git fetch && git worktree add -B type/desc ../dewtrap-desc origin/main`. Agents never share a checkout.
3. **Shared files have one owner.** CHANGELOG.md, `docs/ASSURANCE_CASE.md`, README and ROADMAP are edited only by the integrator, in the stream that merges last. Streams hand over their lines in the PR body.
4. **Integrate one at a time**: rebase on the new main, build, run the full check, read the diff for meaning (review an agent's diff like an outside PR), then open or merge. Push a stream's branch only when it will not need a rebase, because pushed branches are never rewritten here.
5. **Usage limits are shared.** If all agents stop at the same moment, their work is still in the worktrees: resume each one after the reset, and integrate the finished ones first.
6. **Report** what each stream verified and what it could not.
