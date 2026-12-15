# Integrations

The same five skills ship as a plugin for each coding agent:

- `dewtrap-scan`: scan staged files or the diff against main, summarize by severity, explain P0 and P1 findings.
- `dewtrap-triage`: try to disprove each finding against the code, rank what survives and report all of them with evidence; it can confirm, explain or lower a finding, never hide one.
- `dewtrap-fix`: fix findings one by one and re-scan; never suppresses without asking.
- `dewtrap-setup`: install the binary, git hooks, a CI workflow with SARIF upload, and a baseline.
- `secure-code-review`: a manual checklist for what static rules miss (LLM output, prompt injection, agent permissions, CI).

Every plugin needs the `dewtrap` binary on `PATH` (see [Installation](installation.md)).

| Agent | Install |
|---|---|
| Claude Code (2.1.275+) | `/plugin install dewtrap --marketplace yairlavy/dewtrap` |
| Codex | `codex plugin marketplace add yairlavy/dewtrap`, then install **dewtrap** from `/plugins` |
| Gemini CLI | `gemini extensions install https://github.com/yairlavy/dewtrap` |

## Claude Code

The plugin adds the skills as `/dewtrap-scan`, `/dewtrap-fix`, `/dewtrap-setup` and `/secure-code-review`, plus three subagents:

- `dewtrap-reviewer`: a read-only review of a diff, ordered by severity.
- `dewtrap-fixer`: applies fixes for a list of findings and verifies them with a re-scan.
- `rule-author`: for dewtrap contributors; writes a new rule with its examples and runs the tests.

You can also copy the skills and agents into a repository, and add hooks that rescan every file Claude edits. See [Using dewtrap with Claude Code](https://github.com/yairlavy/dewtrap/blob/main/docs/claude-code-integration.md).

## Codex

Add the marketplace, then install **dewtrap** from `/plugins`. The plugin bundles the same skills.

## Gemini CLI

The extension adds the commands `/dewtrap:scan`, `/dewtrap:fix`, `/dewtrap:setup` and `/dewtrap:review`.

## Other tools

- **GitHub code scanning:** upload `--format sarif` output, or use the [GitHub Action](usage.md#github-action).
- **Any agent:** `dewtrap scan --format md -o FIXPLAN.md` writes a checklist an agent can work through. Text from the scanned repo sits in code blocks, and the plan tells the agent to treat it as data.
- **Scripts:** `--format json` and the [exit codes](usage.md#exit-codes).
