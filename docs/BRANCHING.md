# Branching and Release Model

dewtrap uses **trunk-based development** with short-lived branches, which is GitHub flow in practice. `main` is the trunk. It's always releasable, and every change reaches it through a reviewed pull request.

---

## 1. The flow

```
main ──●────────●──────────●───────●── (tag v0.4.0)
        \      /  \        /
         feat/sarif-output   fix/symlink-loop
         (1-2 days, 1 author, squash-merged, deleted)
```

1. Branch from the latest `main`: `git switch -c feat/sarif-output origin/main`.
2. Commit small, focused changes and push early. CI runs on every push.
3. Open a PR (a draft is fine). Fill in the template.
4. Stay current by rebasing on, or merging, `main`. Never merge your branch into another feature branch.
5. When review and CI pass, **squash-merge**. The PR title becomes the Conventional Commit on `main`.
6. Delete the branch, and any worktree tied to it.

## 2. Branch rules

| Rule | Value |
|------|-------|
| Trunk | `main`, the only long-lived branch |
| Name | `type/short-desc`, such as `feat/sarif-output`, `fix/symlink-loop`, `docs/branching` (see [CONTRIBUTING](../CONTRIBUTING.md#2-branch-naming)) |
| Lifetime | **1 to 2 days**, including review time. If a branch lives longer, split the work. |
| Authors | One author per branch: a developer (or a pair) plus their AI agents |
| Unfinished features | Merge behind a disabled flag or an unregistered rule, not on a long-lived branch |
| After merge | Delete the branch. GitHub keeps the PR and its history. |

---

## 3. Branch protection for `main`

Configure under **Settings → Rules → Rulesets** (preferred; branch protection rules are equivalent). Target: default branch. The two rulesets are kept as files: **New ruleset → Import a ruleset**, then pick [`.github/rulesets/main.json`](../.github/rulesets/main.json) and [`.github/rulesets/release-tags.json`](../.github/rulesets/release-tags.json). The bypass actor is the repository Admin role (role id 5): with one maintainer, GitHub does not let you approve your own pull request, so the admin merges a reviewed PR through the bypass, never by pushing to `main`.

How outside contributions work, as in most open-source projects: anyone can fork and open a pull request (read access is enough); only collaborators with write access can push branches here; nothing reaches `main` without a pull request that the code owner approved and whose checks pass. Under **Settings → Actions → General → Approval for running fork pull request workflows from contributors**, choose **Require approval for all external contributors**, so a maintainer reads a fork's changes (above all `.github/workflows/`) before any workflow runs on them.

| Setting | Value | Why |
|---------|-------|-----|
| Require a pull request before merging | on | No direct pushes to `main` |
| Required approvals | **1** (raise to 2 once there are several maintainers) | Human review on every change |
| Dismiss stale approvals when new commits are pushed | on | An approval covers the code as reviewed |
| Require review from Code Owners | on | Uses `.github/CODEOWNERS` |
| Require approval of the most recent push | on | Nobody self-approves their last push |
| Require conversation resolution | on | No unanswered review comments |
| Require status checks to pass | on, **strict** (branch up to date) | See the table below |
| Require linear history | on | Squash or rebase only, so `main` reads as one commit per PR |
| Require signed commits | optional | Turn it on once all maintainers sign. Release tags are always signed. |
| Block force pushes | on | History on `main` is never rewritten |
| Restrict deletions | on | `main` can't be deleted |
| Bypass list | empty, or admins only for emergencies | Rules apply to admins too |
| Allowed merge method (repo settings) | squash only, with "auto-delete head branches" on | Matches the flow above |

**Required status checks.** The job names must match the CI workflow in `.github/workflows/`.

| Check | Command |
|-------|---------|
| `fmt` | `cargo fmt --all -- --check` |
| `clippy` | `cargo clippy --all-targets -- -D warnings` |
| `test` | `cargo test` |
| `dewtrap self-scan` | dewtrap scanning its own repository; must report no findings above the configured threshold |

**Tag protection.** Add a second ruleset targeting tags `v*`. It restricts creation to maintainers and blocks updates and deletions, so a published version can never move.

These settings also cover the OpenSSF Scorecard **Branch-Protection** and **Code-Review** checks. Related Scorecard checks to keep green: CI-Tests, SAST, Pinned-Dependencies, Token-Permissions, Dangerous-Workflow, Security-Policy, Signed-Releases.

---

## 4. CODEOWNERS

`.github/CODEOWNERS` currently assigns the whole repository to one maintainer:

```
* @yairlavy
```

As the team grows, add narrower lines **below** the catch-all, because the last matching pattern wins:

```
*                     @yairlavy
/src/walker/          @yairlavy @<security-reviewer>
/src/rules/           @yairlavy @<rules-maintainer>
/.github/workflows/   @yairlavy
```

Every owner needs write access to the repository. Approval from any one listed owner satisfies "Require review from Code Owners".

---

## 5. Releases

- Releases are cut **from `main`** by tagging. No release branches by default.
- Tags are `vX.Y.Z` (for example `v0.4.0`, `v1.0.0-rc.1`). The `v` is a tag prefix. The SemVer version is `X.Y.Z`.
- Tags are annotated and signed: `git tag -s vX.Y.Z -m "vX.Y.Z"`.
- The tag points at the squash commit of the `chore(release): vX.Y.Z` PR, which bumps `Cargo.toml` and moves `Unreleased` into a dated section of `CHANGELOG.md`.
- The release workflow builds binaries from the tag on hosted CI, never on a laptop. It publishes checksums and build provenance (SLSA Build L2 target: a hosted build platform signs the provenance).
- Never move or reuse a tag. If a release is broken, ship the next PATCH.

---

## 6. Hotfixes

**Default: roll forward.** Fix the bug on `main` and release a new PATCH.

1. Branch `fix/<short-desc>` from `main`, add a failing test that reproduces the bug, then fix it.
2. Review and merge as usual. There's no skipping CI or review, though reviewers should prioritize hotfixes.
3. Release `vX.Y.(Z+1)` from `main`.

**If `main` already contains unreleased changes that must not ship:**

1. Fix on `main` first (steps 1 and 2 above).
2. Create `release/vX.Y` from the last release tag `vX.Y.Z` (only if it doesn't exist yet).
3. Cherry-pick the fix commit: `git cherry-pick -x <sha>`. CI must pass on the release branch.
4. Tag `vX.Y.(Z+1)` on the release branch and release.
5. Release branches are **never merged back** into `main`. Keep the branch until that line is no longer supported. Tags keep the commits alive after it's deleted.

Never fix a bug only on a release branch. If it isn't fixed on `main`, the bug comes back in the next release.

---

## Sources

- Trunk-based development, short-lived feature branches: https://trunkbaseddevelopment.com/short-lived-feature-branches/
- Trunk-based development, branch for release: https://trunkbaseddevelopment.com/branch-for-release/
- GitHub flow: https://docs.github.com/en/get-started/using-github/github-flow
- GitHub, about protected branches: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches
- GitHub, about rulesets: https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets
- GitHub, about code owners: https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners
- OpenSSF Scorecard checks: https://github.com/ossf/scorecard/blob/main/docs/checks.md
- OpenSSF Best Practices badge criteria: https://www.bestpractices.dev/en/criteria/0
- SLSA v1.0 build levels: https://slsa.dev/spec/v1.0/levels
- Semantic Versioning 2.0.0: https://semver.org/
