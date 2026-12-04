# Security policy

dewtrap reads untrusted code, so a bug in dewtrap can be a vulnerability in every pipeline that runs it. Reports are welcome and taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
[Report a vulnerability](https://github.com/yairlavy/dewtrap/security/advisories/new).

Include what you ran, the input (a minimal repo or file is ideal), what happened and what you expected. You will get an acknowledgement within 3 working days and a fix or a plan within 30 days. Credit goes in the advisory and the changelog unless you prefer otherwise.

## Supported versions

Only the latest release gets security fixes. dewtrap is pre-1.0, so upgrading is the fix.

## What counts

In scope, for example:

- dewtrap running a command, opening a network connection or writing outside the paths it was asked to write, because of something in the scanned repository (file contents, file names, symlinks, git config, gitattributes).
- Output that can mislead the reader: terminal escape sequences, SARIF or Markdown that renders injected content, a FIXPLAN that carries instructions to an AI agent.
- A crafted file that hangs or crashes the scanner (denial of service in CI).
- Secrets from the scanned code appearing unredacted in reports.

Out of scope: a rule that misses a vulnerability or flags safe code. Please open a normal issue with the "False positive / false negative" template.

## Hardening already in place

See [docs/CODE_STANDARDS.md](docs/CODE_STANDARDS.md) and the roadmap. In short: no network access, no execution of scanned code, git invoked with fsmonitor, external diff and textconv disabled, no symlink following, a size cap per file, linear-time regex only, control characters escaped in terminal output, and secrets redacted in snippets.
