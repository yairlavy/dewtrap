---
name: ship-pr
description: Ship a dewtrap change as a pull request - branch from a fresh origin/main, full check, push, open the PR through the REST API, poll CI, and what to do after a merge. Use for every change that leaves the machine, and when a push, a PR or a merge fails.
---

# Ship a pull request

1. **Branch first**: `git fetch && git checkout -B type/short-desc origin/main`. Never build on a branch whose PR was rebase-merged (its SHAs changed). One topic per branch.
2. **Files**: if other PRs are open, list their files (`gh api repos/yairlavy/dewtrap/pulls/N/files --jq '.[].filename'`). Do not touch the same lines; put new tests next to related ones, not at the end of a file. CHANGELOG, `docs/ASSURANCE_CASE.md` and README change only in the PR that merges last.
3. **Check**: the full command in CLAUDE.md, judged by exit code. For rules, the `rule-bench` skill. Watch each new test fail without the fix.
4. **Commit**: Conventional Commits; the body says why.
5. **Push**: `git -c push.negotiate=true push -u origin BRANCH`. Never force. If push protection rejects a secret-shaped literal, split it with `concat!` and rewrite only unpushed commits; never use the bypass link.
6. **Open the PR** (GraphQL is blocked here, so no `gh pr create`):
   `gh api repos/yairlavy/dewtrap/pulls -f title="..." -f head=BRANCH -f base=main -F body=@body.md`
   Body: what, why (the reproduction), how verified (commands and exit codes), what was not verified.
7. **CI**: poll in a loop bounded under 600 s:
   `gh api repos/yairlavy/dewtrap/commits/SHA/check-runs --jq '[.check_runs[] | select(.status != "completed")] | length'`, then print each name and conclusion. A red check gets its log read before any guess (Windows and macOS run only in CI).
8. **Fixing a pushed branch**: a new commit on top. If history must change, push a new branch, open a replacement PR and close the old one with a note.
9. **Merge** only with green CI and the user's go-ahead for that PR: `gh api -X PUT repos/yairlavy/dewtrap/pulls/N/merge -f merge_method=rebase`. If the user interrupted a merge or a tool call was denied, stop and ask.
10. **After each merge**: every other open PR is rebuilt on the new main and the full check runs again before it merges; "mergeable" only means no textual conflict. After resolving a conflict, build and test before `git rebase --continue`; after a rebase that touched Cargo.toml run `cargo metadata -q` and compare the lockfile's package names with main's.
