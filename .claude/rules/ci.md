---
paths:
  - ".github/**"
  - "action.yml"
  - "install.sh"
  - "install.ps1"
  - "Dockerfile"
---

# Workflows, the Action and the installers

- Pin every action to a full commit SHA that sits on a long-lived ref, with the ref in a comment. `dtolnay/rust-toolchain` is pinned to a commit on `master` with a `toolchain:` input: its `stable` and `nightly` branches are rebuilt on each Rust release, and a SHA pinned there turns into an "impostor commit" for zizmor.
- `permissions:` at the top is read-only or empty; grant writes per job. `persist-credentials: false` on checkout. Event text reaches `run:` only through `env:`.
- zizmor (online audits), gitleaks and CodeQL run on every PR; a red zizmor on a PR that touches no workflow means an upstream ref moved.
- Poll CI in loops bounded well under 600 s: `gh api repos/yairlavy/dewtrap/commits/SHA/check-runs --jq '[.check_runs[] | select(.status != "completed")] | length'`, then print the conclusions. Job logs: `gh api repos/yairlavy/dewtrap/actions/jobs/ID/logs`.
- Repository settings (rulesets, topics, Pages, environments) cannot be written from here: list each as an owner step.
- `action-test.yml` runs only when `action.yml` or an installer changes; a change to them is verified by that run, not locally.
