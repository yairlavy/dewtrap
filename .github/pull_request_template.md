<!--
PR title must be a Conventional Commit, for example:
  feat(sarif): emit rule help text
  fix(walker)!: stop following symlinks
It becomes the squash commit on main.
-->

## What and why

<!-- What problem does this solve, and how? One concern per PR. -->

## How it was tested

<!-- Commands run, fixtures added, repos scanned. Include before/after numbers for perf changes. -->

## Linked issue

Closes #

## Checklist

- [ ] One concern, small diff (about 100 lines; split if much larger)
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes
- [ ] `cargo test` passes
- [ ] New or changed logic has tests
- [ ] New rule: `bad` and `good` examples in its entry in `src/rules.rs`, plus `message`, `why` and `fix`
- [ ] No new dependency, or it's justified above (why, license, maintenance)
- [ ] No network access, no execution of scanned code, no symlink following, no `unsafe`
- [ ] No `unwrap()`/`expect()` in library code without a reason it can't fail
- [ ] Public items documented. README and docs updated if behaviour changed.
- [ ] `CHANGELOG.md` updated under `## [Unreleased]` (if user-visible)
- [ ] Breaking change marked with `!` or a `BREAKING CHANGE:` footer
