---
name: dewtrap-scan
description: Scan the current change (staged files, or the diff against main or a given ref) with the dewtrap security scanner, summarize findings by severity, and explain every P0/P1 finding. Use before committing, before opening a PR, or when the user asks "is this change safe", "scan my changes", or "run dewtrap".
argument-hint: "[git-ref]"
allowed-tools: Bash(dewtrap *) Bash(git diff *) Bash(git rev-parse *) Bash(jq *) Read Grep
---

# Scan the current change with dewtrap

`$ARGUMENTS` is an optional git ref to diff against (for example `origin/main`). It can be empty.

## 1. Check the tool

```bash
command -v dewtrap || echo "dewtrap not installed"
```

If it is missing, stop and tell the user to run `/dewtrap-setup` (or `cargo install --git https://github.com/yairlavy/dewtrap dewtrap`).

## 2. Pick the scope

Use the first rule that applies:

1. `$ARGUMENTS` is set: scope is `--diff $ARGUMENTS`.
2. Something is staged (`git diff --cached --quiet` exits 1): scope is `--staged`.
3. `git rev-parse --verify -q origin/main` succeeds: scope is `--diff origin/main`.
4. `git rev-parse --verify -q main` succeeds: scope is `--diff main`.
5. Otherwise scan the whole tree: scope is `.`.

Tell the user in one line which scope you picked.

## 3. Run the scan

```bash
dewtrap scan <SCOPE> --format json --fail-on P3 --output "${TMPDIR:-/tmp}/dewtrap-scan.json"; echo "exit=$?"
```

- `--fail-on P3` makes exit 1 mean "any finding at all". Exit 1 is expected, not an error.
- Exit 2 is a tool error: show the stderr to the user and stop. Do not guess results.
- If the repo has a baseline file (`.dewtrap-baseline`), add `--baseline .dewtrap-baseline`.

## 4. Summarize

Counts by severity:

```bash
jq -r '(.findings? // .) | group_by(.severity) | map("\(.[0].severity): \(length)") | .[]' "${TMPDIR:-/tmp}/dewtrap-scan.json"
```

One line per finding, most severe first:

```bash
jq -r '(.findings? // .) | sort_by(.severity, .file, .line) | .[] | "\(.severity) \(.rule_id) \(.file):\(.line):\(.column) \(.message)"' "${TMPDIR:-/tmp}/dewtrap-scan.json"
```

## 5. Explain every P0 and P1

For each distinct `rule_id` with severity P0 or P1:

```bash
dewtrap explain <RULE_ID>
```

Then `Read` the file around `line` (about 15 lines of context) and decide:

- **Real issue**: say what an attacker or failure could do here, in one or two sentences, using the actual variable and function names.
- **Likely false positive**: say why (test fixture, dead code, value is a constant, input already validated). Do not hide it; mark it.

## 6. Report

Use this shape:

```
dewtrap: <scope> -- P0: n, P1: n, P2: n, P3: n

P0/P1
- [P0] <rule_id> src/config.ts:12 -- <message>
  Why: <one line from explain, applied to this code>
  Fix: <the `fix` field, made concrete for this code>
  Verdict: real | likely false positive (<reason>)

P2/P3 (one line each)
- [P2] <rule_id> src/util.py:40 -- <message>
```

End with the next step: "Run `/dewtrap-fix` to fix these" when there are real P0/P1 findings, or "Clean at P1" when there are none.

## Rules

- Never print a secret. Use only the redacted `snippet` from the JSON; do not quote the raw source line of a SEC finding.
- Do not edit files in this skill. Fixing is `/dewtrap-fix`.
- Do not add findings to a baseline or suppress them.
- A clean dewtrap run is not a full review. For code that calls LLMs, runs agents or touches CI, suggest `/secure-code-review` as well.
