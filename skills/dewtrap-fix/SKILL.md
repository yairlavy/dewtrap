---
name: dewtrap-fix
description: Fix dewtrap findings one at a time with the smallest correct change, re-scan to verify each fix, and never suppress a finding without asking. Use after /dewtrap-scan, when the user pastes dewtrap JSON, or asks to "fix the dewtrap findings".
argument-hint: "[findings.json | git-ref]"
allowed-tools: Bash(dewtrap *) Bash(git diff *) Bash(git rev-parse *) Bash(jq *) Read Grep Glob
---

# Fix dewtrap findings

`$ARGUMENTS` is one of: a path to a dewtrap JSON file, a git ref, or empty.

## 1. Get the findings

- A JSON file was given: use it.
- A ref was given: `dewtrap scan --diff <REF> --format json --fail-on P3 --output "${TMPDIR:-/tmp}/dewtrap-fix.json"`.
- Empty and `${TMPDIR:-/tmp}/dewtrap-scan.json` exists from `/dewtrap-scan` in this session: use it.
- Otherwise: `dewtrap scan --staged --format json --fail-on P3 --output "${TMPDIR:-/tmp}/dewtrap-fix.json"` (or `--diff origin/main` if nothing is staged).

Exit 1 means findings exist. Exit 2 is a tool error: show stderr and stop.

List the work queue, most severe first:

```bash
jq -r '(.findings? // .) | sort_by(.severity, .file, .line) | .[] | "\(.fingerprint) \(.severity) \(.rule_id) \(.file):\(.line)"' <FILE>
```

Fix P0 and P1. Fix P2 and P3 only if the user asked for them or the fix is trivial and in a file you are already touching.

## 2. Fix one finding at a time

For each finding:

1. Run `dewtrap explain <RULE_ID>` and `Read` the file around `line`.
2. Confirm it is real. If you think it is a false positive, do not change code; put it on the "needs decision" list with your reason.
3. Make the smallest change that removes the root cause. Keep behavior, names and structure. No drive-by refactors.
4. Verify:

   ```bash
   dewtrap scan <file> --format json --fail-on P3 | jq -r '(.findings? // .)[] | "\(.rule_id) \(.line) \(.fingerprint)"'
   ```

   The finding must be gone and no new finding may appear in that file. If a new one appears, fix it or revert your change.
5. If the project has a fast test command for that area, run it.

## 3. Fix patterns by family

- **SEC** (secret): replace the literal with an environment variable or the project's existing config/secret loader. Add the variable name (no value) to `.env.example` if the project has one. Tell the user the secret must be **rotated**; deleting it from the code does not un-leak it if it was ever committed or pushed. Never print the secret.
- **INJ**: use parameterized queries, argument arrays instead of shell strings, path normalization plus an allowlisted root, output encoding for HTML, URL allowlists for SSRF, safe loaders for deserialization.
- **LLM**: treat model output as untrusted input. Validate it against a schema before use; never pass it to `eval`, a shell, SQL, or raw HTML. Pin the model to a dated version. Set `max_tokens` and a timeout.
- **RAG**: take the tenant from the session, pass filter values as parameters, build stored IDs and cache keys from a stable hash that includes tenant and model, and never store a failed embedding.
- **AGT**: narrow the tool's scope (allowlisted commands, paths, hosts), require human confirmation for destructive actions, drop permissions the agent does not use.
- **PRM**: remove hidden or bidirectional Unicode; keep user content in its own message or delimited block, never concatenated into the system prompt.
- **CICD**: pin actions to a full commit SHA with a `# vX.Y.Z` comment; replace `pull_request_target` with `pull_request` unless the workflow truly needs secrets for forks; set `permissions:` to the minimum per job; move `${{ github.event.* }}` out of `run:` into `env:`.
- **SLOP**: implement the stub or delete it; delete commented-out code (git has history); replace placeholder values with real ones or a clear error. Do not leave a new TODO in place of a fix.

## 4. Never suppress without asking

Do not, unless the user explicitly says yes for that specific finding:

- add it to a baseline file (`--write-baseline`, editing `.dewtrap-baseline`),
- add an ignore comment or rule exclusion,
- raise `--fail-on`, or
- delete or rename code just so the rule stops matching.

Ask once, listing every finding you want to suppress with the reason.

## 5. Final check and report

Re-run the original scope:

```bash
dewtrap scan <SCOPE> --fail-on P1; echo "exit=$?"
```

Report:

```
Fixed (n)
- [P0] <rule_id> src/config.ts:12 -- moved key to OPENAI_API_KEY env var. ROTATE THIS KEY.
Needs decision (n)
- [P1] <rule_id> src/db.py:88 -- looks like a false positive: <reason>. Baseline it?
Left (n)
- [P3] <rule_id> ... -- not requested
Final scan: exit 0 at --fail-on P1
```
