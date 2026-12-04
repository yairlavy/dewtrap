# Changelog

All notable changes to dewtrap are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Secrets (database URLs with passwords, Stripe, Google, Slack webhooks, secrets in env-style names), public frontend env vars holding secrets, Dockerfile/Kubernetes/Compose/Terraform rules (IAC), MCP config rules (unpinned `npx -y`, shell servers, `enableAllProjectMcpServers`), and supply-chain rules (installs from URLs, disabled TLS for registries). New `Config` scope for YAML, JSON, TOML, HCL and `.env` files.
- Core scanner: one Rust binary, parallel scan, staged (`--staged`) and diff (`--diff REF`) modes that report only added lines.
- 137 rules across SEC, INJ, WEB, CRY, FS, MEM, SH, SYS, LLM, AGT, PRM, CICD, SLOP, LOG, ERR, IAC, MCP and DEP, each with bad and good examples checked by tests.
- Output as text, JSON, SARIF 2.1.0 (with stable fingerprints) and a Markdown fix plan for AI agents.
- `.dewtrap.toml` project config (disable rules or families, severity overrides, excludes, `fail_on`), with a warning when a P0 rule is turned off; `--config`, `--no-config`.
- Suppressions take `reason="..."` and `expires=YYYY-MM-DD`; an expired one stops hiding the finding; `--require-reason`.
- Baseline file, inline `dewtrap:ignore` suppression, `--fail-on` threshold, exit codes 0/1/2.
- `dewtrap hook install` for pre-commit and pre-push; `.pre-commit-hooks.yaml`.
- Claude Code skills and agents (scan, fix, setup, review, rule authoring).
- CI on Linux, macOS and Windows; cargo-deny; OpenSSF Scorecard.
- SECURITY.md, code of conduct, issue templates, Dependabot, AGENTS.md.
- Release binaries for 6 targets with checksums and build provenance; `install.sh` and `install.ps1`.
- GitHub Action (`uses: yairlavy/dewtrap@<sha>`): scans the pull request diff, writes the job summary, uploads SARIF, fails on findings after the reports are out.
- Plugins for Claude Code (`/plugin install dewtrap --marketplace yairlavy/dewtrap`), Codex (`codex plugin marketplace add yairlavy/dewtrap`) and Gemini CLI (`gemini extensions install https://github.com/yairlavy/dewtrap`), sharing one `skills/` folder.

### Changed

- JSON output has `schema_version: 1`. SARIF rules carry `helpUri`, `tags` (security or quality), `problem.severity` and GitHub `security-severity`, so code scanning shows Critical/High/Medium/Low.
- Rule sets are split into chunks of 24 patterns so the regex engine stays on its fast path as rules grow (19 new rules would otherwise have made LangChain 6x slower).
- Each file runs only the rules for its kind, with sets built on first use (LangChain: 0.50s to 0.31s).

### Fixed

- A scanned repo's local git config (core.fsmonitor, textconv) could make dewtrap run commands.
- Paths and snippets could carry terminal escape sequences into the text report.
- CICD-004 skipped `run: ${{ github.event.* }}` and `prompt:` lines.
- INJ-001 and INJ-002 missed SQL strings that contain a quote.

[Unreleased]: https://github.com/yairlavy/dewtrap/commits/main
