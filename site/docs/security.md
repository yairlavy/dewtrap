# Security model

dewtrap reads code you may not trust: a pull request from a stranger, a dependency, a downloaded archive. So dewtrap itself is built to be safe to point at hostile input.

## The claim

Scanning a repository with dewtrap does not run code from that repository, does not read or write outside the paths it was given, does not use the network, and produces output that cannot mislead its reader, whatever the repository contains.

## What is trusted

| Input | Trusted? |
|---|---|
| File contents, file names, symlinks | No |
| The repository's git config, `.gitattributes`, hooks | No |
| `.dewtrap.toml` on the branch under review | No: in `--diff` mode the base's copy is used |
| `--config PATH`, `.dewtrap.toml` at the base of a `--diff` scan | Yes |
| Command-line arguments | Mostly: a ref from CI may carry a branch name, so refs that look like options are refused |
| The rules | Yes: reviewed code compiled into the binary |

## Main controls

- **No code execution.** dewtrap never runs scanned files. git is called with `core.fsmonitor` off, no external diff and no textconv, and file content is read with `git cat-file blob`.
- **No network.** The binary has no network code or network dependency.
- **No escape from the repo.** Symlinks are not followed. dewtrap writes only the report (`-o`), a baseline (`--write-baseline`) and git hooks, and never writes through a symlinked hook.
- **Bounded work.** At most 1 MiB is read per file, and every regex runs in the linear-time `regex` crate.
- **Output that cannot mislead.** Control and bidi characters from the repo are escaped in terminal output. In the Markdown fix plan, repo text sits inside code blocks it cannot close. Secret snippets are redacted in every format.
- **A pull request cannot switch the scan off.** In `--diff` mode the config comes from the base, and disabling or lowering a P0 rule always prints a warning.
- **No unsafe Rust.** The crate has `#![forbid(unsafe_code)]`.
- **Supply chain.** Actions are pinned to commit SHAs, dependencies are checked by `cargo-deny`, and releases ship SHA-256 checksums and signed build provenance.

The full argument, threat by threat, with the test that keeps each control in place, is the [assurance case](https://github.com/yairlavy/dewtrap/blob/main/docs/ASSURANCE_CASE.md). The hostile-repo test suite is described in [SECURITY_TESTING.md](https://github.com/yairlavy/dewtrap/blob/main/docs/SECURITY_TESTING.md).

## Known limits

Rules are regular expressions over single lines. They miss data flow across lines and files, and an attacker who knows the rules can write code that avoids them. dewtrap is one layer of review, not proof that code is safe.

## Reporting a vulnerability

Please do not open a public issue. Use [GitHub's private reporting](https://github.com/yairlavy/dewtrap/security/advisories/new). The [security policy](https://github.com/yairlavy/dewtrap/blob/main/SECURITY.md) says what is in scope and how fast you will hear back.
