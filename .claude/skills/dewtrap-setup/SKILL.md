---
name: dewtrap-setup
description: Install dewtrap in this repository - install the binary, add git pre-commit and pre-push hooks, add a GitHub Actions workflow that uploads SARIF, and create a baseline for existing findings. Use when the user asks to set up, install or adopt dewtrap.
disable-model-invocation: true
allowed-tools: Bash(dewtrap *) Bash(curl -fsSL -o /tmp/dewtrap-install.sh *) Bash(sh /tmp/dewtrap-install.sh) Bash(cargo install *) Bash(command -v *) Bash(git rev-parse *) Bash(git config --get *) Bash(ls *) Read Glob
---

# Set up dewtrap in this repository

Do the steps in order. Stop and report if a step fails.

## 1. Install the binary

If `command -v dewtrap` finds it, skip to step 2. Otherwise download the install script, show the user what it does in one line (downloads the release binary for this platform over HTTPS, checks its SHA-256, installs to `~/.local/bin`), then run it:

```bash
curl -fsSL -o /tmp/dewtrap-install.sh https://raw.githubusercontent.com/yairlavy/dewtrap/main/install.sh
sh /tmp/dewtrap-install.sh
dewtrap rules | head -5
```

If there is no release for this platform yet, or the download fails, fall back to building from source: `cargo install --git https://github.com/yairlavy/dewtrap dewtrap --locked`. If `cargo` is also missing, tell the user to install Rust from https://rustup.rs and stop. If `dewtrap` is installed but not found, the install directory (`~/.local/bin` or `~/.cargo/bin`) is not on `PATH`; tell the user.

## 2. Install the git hooks

Check for an existing hook manager first, because installing over it breaks the team's hooks:

```bash
git config --get core.hooksPath; ls .git/hooks/pre-commit .git/hooks/pre-push .husky .pre-commit-config.yaml lefthook.yml 2>/dev/null
```

- Nothing found: run `dewtrap hook install --pre-push`.
- A hook manager or existing hook is found: do not overwrite it. Show the user the line to add instead:
  - pre-commit: `dewtrap scan --staged`
  - pre-push: `dewtrap scan --diff @{push}`

  and ask which file to put it in.

The pre-commit hook scans staged content; the pre-push hook scans everything you are about to push. Both fail at P1 by default. Emergency bypass is `git commit --no-verify`; tell the user, do not use it yourself.

## 3. Create a baseline (existing repos only)

Skip this for a new or clean repo. Check first:

```bash
dewtrap scan . --fail-on P1; echo "exit=$?"
```

If exit is 1 and the user agrees to adopt dewtrap gradually:

```bash
dewtrap scan . --write-baseline .dewtrap-baseline
```

Then:

- List the baselined P0 findings to the user. A baselined **SEC** finding is still a leaked secret: it must be rotated, the baseline only stops it from blocking builds.
- Tell the user to commit `.dewtrap-baseline`. New findings will still fail; old ones are ignored until fixed.

## 4. Add the CI workflow

Create `.github/workflows/dewtrap.yml` (skip if a dewtrap workflow already exists). This workflow is itself dewtrap-clean: actions pinned to SHAs, minimal permissions, no `pull_request_target`.

```yaml
name: dewtrap
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # upload SARIF to code scanning
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Install dewtrap
        run: cargo install --git https://github.com/yairlavy/dewtrap dewtrap --locked
      - name: Scan
        run: |
          baseline=""
          if [ -f .dewtrap-baseline ]; then baseline="--baseline .dewtrap-baseline"; fi
          dewtrap scan . $baseline --format sarif --output dewtrap.sarif --fail-on P1
      - name: Upload SARIF
        if: always() && hashFiles('dewtrap.sarif') != ''
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: dewtrap.sarif
          category: dewtrap
```

Notes for the user:

- The SHAs above were current when this skill was written. Refresh them with `git ls-remote --tags https://github.com/actions/checkout` and `https://github.com/github/codeql-action` (use the `^{}` line for annotated tags), or let Dependabot update them.
- SARIF upload to code scanning needs GitHub code scanning enabled (free for public repos; GitHub Advanced Security for private ones). Without it, the scan step still fails the build.
- Pull requests from forks get a read-only token, so the upload step may be skipped there; the scan still runs.

## 5. Verify and report

```bash
dewtrap scan --staged; echo "exit=$?"
ls .git/hooks/pre-commit .git/hooks/pre-push
```

Report: installed version path, hooks installed (or the lines the user must add), baseline created (with count of P0/P1 baselined), workflow file path, and anything skipped.
