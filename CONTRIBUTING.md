# Contributing to dewtrap

Thanks for helping. dewtrap is a fast, fully local code scanner, so every change has to keep it **deterministic, offline and fast**. This guide covers how to build, how to name branches and commits, what a good pull request looks like, and how releases work.

Related documents:

- [docs/CODE_STANDARDS.md](docs/CODE_STANDARDS.md): Rust code standards for this repo
- [docs/BRANCHING.md](docs/BRANCHING.md): branch model, branch protection, releases and hotfixes

---

## 1. Build and test

You need a stable Rust toolchain from [rustup](https://rustup.rs) with the `rustfmt` and `clippy` components (`rustup component add rustfmt clippy`).

| Step | Command | CI blocks the merge on failure |
|------|---------|:------------------------------:|
| Build | `cargo build` | yes |
| Unit and integration tests | `cargo test` | yes |
| Formatting | `cargo fmt --all -- --check` | yes |
| Lints | `cargo clippy --all-targets -- -D warnings` | yes |
| Self-scan | `cargo run --release -- scan .` | yes |

Run all of them before you push. The local loop:

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

Notes:

- `cargo fmt` uses the default Rust Style Guide (4-space indent, 100-column lines). Don't add `rustfmt.toml` options without discussing it in an issue first.
- `-D warnings` turns every warning into an error. Fix the cause. Don't silence it with `#[allow(...)]` unless you add a one-line comment explaining why.
- The self-scan runs dewtrap on its own source, so a new rule that flags dewtrap itself must be fixed or justified in the same PR. The CI workflow in `.github/workflows/` has the exact self-scan command. If it differs from the table above, the workflow is correct.

---

## 2. Branch naming

Branches are short-lived (see [BRANCHING.md](docs/BRANCHING.md)). Name them `type/short-desc`:

- `type` is one of the Conventional Commit types below.
- `short-desc` is 2 to 5 lowercase words joined by hyphens.

| Branch | Use for |
|--------|---------|
| `feat/sarif-output` | new feature |
| `fix/symlink-loop` | bug fix |
| `docs/branching-guide` | documentation only |
| `refactor/rule-registry` | code restructure, no behaviour change |
| `perf/parallel-walk` | performance |
| `test/secret-rule-fixtures` | tests only |
| `ci/cache-cargo` | CI configuration |
| `chore/bump-deps` | maintenance |

Use one branch per concern. Delete it after merge.

---

## 3. Commit messages: Conventional Commits 1.0

Format:

```
<type>[optional scope][!]: <description>

[optional body]

[optional footer(s)]
```

| Type | Meaning | Release effect (SemVer) |
|------|---------|-------------------------|
| `feat` | new user-visible feature or rule | MINOR |
| `fix` | bug fix | PATCH |
| `perf` | faster, same behaviour | PATCH |
| `refactor` | restructure, no behaviour change | none |
| `docs` | documentation only | none |
| `test` | tests or fixtures only | none |
| `build` | build system, dependencies | none |
| `ci` | CI configuration | none |
| `chore` | anything else that does not touch `src/` | none |
| `revert` | reverts an earlier commit | depends |
| any type with `!` or a `BREAKING CHANGE:` footer | incompatible change | MAJOR |

Scopes are optional nouns for a part of the code, for example `rules`, `sarif`, `hooks`, `cli`, `walker`, `skills`.

Rules:

- Write the description in the imperative mood, lowercase, with no trailing period, in 72 characters or fewer.
- Use the body to explain *why*. The diff already shows *what*.
- Reference issues in a footer: `Refs: #42` or `Closes: #42`.

Examples:

```
feat(sarif): emit SARIF 2.1.0 results with rule metadata
```

```
fix(walker): skip symlinks instead of following them

Following symlinks let a crafted repo point the scanner at /etc
or loop forever. Symlinks are now reported as skipped.

Closes: #87
```

```
feat(cli)!: rename --format json to --format sarif

BREAKING CHANGE: `--format json` is removed; use `--format sarif`.
```

```
test(rules): add bad/good fixtures for prompt-injection rule
```

Pull requests are squash-merged, so the **PR title** becomes the commit on `main` and must follow this format too.

---

## 4. Pull requests

### Rules

1. **Keep it small.** Aim for about 100 changed lines. Around 1,000 is too large to review well. Split big features into a series of PRs that each build and pass tests.
2. **One concern per PR.** Keep refactors apart from features and fixes. Renaming a local variable in passing is fine.
3. **Tests come with the code.** Any logic change adds or updates tests in the same PR.
4. **Every new rule ships with fixtures.** Fill the rule's `bad` array with at least one line that must trigger it, and its `good` array with the safe version plus the nearest look-alike that must not. `cargo test` checks both for every rule, so a rule without them fails the build.
5. **No new dependency for something small.** If the standard library or an existing dependency does the job, use it. Justify any new crate in the PR description: why it's needed, its license, its maintenance state.
   New dependencies must be licensed compatibly with `MIT OR Apache-2.0` (MIT, Apache-2.0, BSD, ISC, Unlicense, Zlib, Unicode-3.0). No GPL, LGPL, AGPL or SSPL in the dependency tree. CI enforces this with `cargo deny check` (policy in [deny.toml](deny.toml)), which also fails on RustSec advisories.
6. **No network, no code execution.** See the security rules in [CODE_STANDARDS.md](docs/CODE_STANDARDS.md#7-security-rules-for-a-scanner).
7. **User-visible change means a CHANGELOG entry** under `## [Unreleased]`.
8. **Green CI before review.** Open a draft PR if you want early feedback.

### Description

The [pull request template](.github/pull_request_template.md) is filled in automatically. It asks for:

- **What and why**: the problem, and how this change solves it
- **How it was tested**: commands and fixtures
- **Linked issue**
- **Checklist**: fmt, clippy, tests, fixtures, docs, CHANGELOG, no new deps or network

---

## 5. Review expectations

| For | Expectation |
|-----|-------------|
| Reviewers | Give a first response within **one business day**. If you can't do a full review, say when you will. |
| Reviewers | Approve once the change **clearly improves the code base**, even if it's not perfect. Request changes only if it would make things worse. |
| Reviewers | Prefix optional polish with `Nit:` so the author knows it isn't blocking. |
| Reviewers | Argue from facts, data and these standards, not taste. Where the standards say nothing, the author's choice stands. Ask for consistency with nearby code. |
| Authors | Reply to every comment by changing the code, or by explaining why not. Resolve threads only when they're addressed. |
| Authors | Push follow-up commits during review (no force-push while review is open), so reviewers can see what changed. The PR is squashed on merge. |
| Everyone | If author and reviewer disagree, look for consensus first, then ask a maintainer. Don't let a PR stall. |

A PR needs at least one approving review from a code owner (see [`.github/CODEOWNERS`](.github/CODEOWNERS)) and all required checks green.

What reviewers check, in order: correctness and tests, security (section 7 of the code standards), design and simplicity, performance on large repos, naming and docs, style (mostly handled by rustfmt and clippy).

---

## 6. Releasing

dewtrap follows [Semantic Versioning 2.0.0](https://semver.org).

- `MAJOR.MINOR.PATCH`: MAJOR for incompatible changes, MINOR for backward-compatible features, PATCH for backward-compatible fixes.
- **Public API** for SemVer purposes: CLI commands and flags, exit codes, config file format, SARIF and JSON output shape, rule IDs, and the git hook interface. Renaming or removing a rule ID is a breaking change.
- While the version is `0.y.z`, anything may change. We still bump MINOR for breaking changes and PATCH for everything else.

The changelog follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/):

- `CHANGELOG.md` keeps an `## [Unreleased]` section at the top.
- Entries are grouped under `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`.
- Entries are written for users, not as a copy of `git log`.
- Each release heading is `## [X.Y.Z] - YYYY-MM-DD` (ISO 8601 date), newest first.

Release steps (maintainers):

1. Make sure `main` is green.
2. Open a PR titled `chore(release): vX.Y.Z` that bumps the version in `Cargo.toml` and moves `Unreleased` entries into a new `## [X.Y.Z] - YYYY-MM-DD` section.
3. After merge, tag the merge commit: `git tag -s vX.Y.Z -m "vX.Y.Z"` and push the tag.
4. The release workflow builds the binaries from the tag. Check the release notes match the CHANGELOG.

The hotfix process is in [BRANCHING.md](docs/BRANCHING.md#6-hotfixes).

---

## Sources

- Rust Style Guide: https://doc.rust-lang.org/style-guide/
- rustfmt: https://github.com/rust-lang/rustfmt
- Clippy lint groups: https://doc.rust-lang.org/clippy/
- Google Engineering Practices, small CLs: https://google.github.io/eng-practices/review/developer/small-cls.html
- Google Engineering Practices, the standard of code review: https://google.github.io/eng-practices/review/reviewer/standard.html
- Google Engineering Practices, speed of code reviews: https://google.github.io/eng-practices/review/reviewer/speed.html
- Conventional Commits 1.0.0: https://www.conventionalcommits.org/en/v1.0.0/
- Semantic Versioning 2.0.0: https://semver.org/
- Keep a Changelog 1.1.0: https://keepachangelog.com/en/1.1.0/
- GitHub flow: https://docs.github.com/en/get-started/using-github/github-flow

## License of contributions

dewtrap is dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at the user's option. Opening a pull request means you agree that, unless you explicitly state otherwise, your contribution is licensed under both, as defined in section 5 of the Apache-2.0 license, with no additional terms. There is no CLA to sign.
