---
name: release
description: Cut a dewtrap release, following RELEASING.md step by step. Owner only; it prepares the release PR and stops before anything that publishes.
disable-model-invocation: true
argument-hint: "X.Y.Z"
---

# Release $ARGUMENTS

`RELEASING.md` is the source of truth; read it first and follow its sections in order. This skill only fixes who does what.

Claude does:

1. Pre-flight (section 1): main is green, the working tree is clean, the full check passes.
2. The release PR (section 2), titled `chore(release): vX.Y.Z`: the version in `Cargo.toml` and the three plugin manifests (`tests/plugins.rs` checks they agree), `Cargo.lock`, and the dated CHANGELOG heading. Open it with the `ship-pr` skill.
3. After the owner has tagged: follow the workflow run and go through "Verify the release" (section 5) and the installer tests (section 6), reporting each result.

The owner does, and Claude never does (the `guard-git` hook blocks them): merging the release PR, creating or pushing the tag (section 3), creating, editing or deleting a release, the one-time setup (section 9), anything in repository settings, crates.io and Homebrew publishing (section 7), and a rollback.

Stop and hand over at each owner step with the exact command from RELEASING.md.
