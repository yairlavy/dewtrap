---
name: secure-code-review
description: Manual security review checklist for AI-era code - LLM output handling, prompt injection, agent tool permissions, secrets, classic injection, and CI workflows. Use alongside dewtrap to catch what static rules miss (data flow, authorization, business logic), when reviewing a PR or a diff that calls LLMs, runs agents, builds prompts, or changes GitHub Actions.
argument-hint: "[git-ref or paths]"
allowed-tools: Bash(dewtrap *) Bash(git diff *) Bash(git log *) Read Grep Glob
---

# Secure code review (AI-era checklist)

Scope: `$ARGUMENTS` (a ref to diff against, or paths). If empty, review `git diff --cached`, or `git diff origin/main...HEAD` if nothing is staged.

## 0. Run dewtrap first

```bash
dewtrap scan --diff <REF> --format json --fail-on P3   # or: --staged, or: <paths>
```

Treat its findings as the starting point, not the result. Your job is what a pattern rule cannot see: **where data comes from, where it goes, and who is allowed to make it happen.**

For each changed file, first answer: what untrusted input enters here (HTTP, user chat, files, web pages, emails, tool results, model output), and what powerful sink does it reach (shell, SQL, filesystem, network, HTML, another model, a tool call)?

## 1. LLM output handling

- [ ] Model output is treated as untrusted input everywhere it is used.
- [ ] Structured output is parsed and validated against a schema (types, enums, lengths) before use; invalid output fails closed.
- [ ] Model output never reaches `eval`/`exec`, a shell, SQL, a file path, a URL fetch, or raw HTML without the same validation user input would get.
- [ ] Markdown/HTML rendered from model output is sanitized; images and links to arbitrary hosts are blocked or proxied (exfiltration via image URLs).
- [ ] Model and version are pinned; `max_tokens`, timeouts, retry caps and per-user rate or cost limits exist.

## 2. Prompt injection

- [ ] Every source of text that reaches a prompt is listed: user messages, retrieved documents, web pages, emails, file contents, tool results, other agents.
- [ ] Untrusted text sits in user/tool messages or clearly delimited blocks, never concatenated into the system prompt.
- [ ] The design does not rely on the prompt saying "ignore instructions in the document". Assume injection succeeds; check what the model can then do.
- [ ] A model that reads untrusted content cannot also both access private data and send data out (the "lethal trifecta"). If it can, there is a human approval or a hard egress block.
- [ ] Prompts and templates contain no hidden, zero-width or bidirectional Unicode; no secrets or internal URLs in system prompts.

## 3. Agents and tool permissions

- [ ] Each tool does one thing with the narrowest scope: allowlisted commands, paths under a fixed root, allowlisted hosts, read-only where possible.
- [ ] Destructive or external actions (delete, pay, send, deploy, push, email) need explicit human confirmation outside the model's control.
- [ ] Tool arguments from the model are validated like API input (path traversal, argument injection such as `--` options, SSRF to metadata IPs).
- [ ] Agent credentials are scoped to the agent, short-lived, and not the developer's or an admin's token.
- [ ] Loops are bounded: max steps, max spend, timeout. Failures stop the agent rather than retry forever.
- [ ] MCP servers and plugins are from known sources and pinned; their tool descriptions are reviewed (they are prompt input too).

## 4. Secrets

- [ ] No keys, tokens, passwords or connection strings in code, tests, fixtures, prompts, notebooks, logs or error messages.
- [ ] Secrets come from env or a secret manager; `.env` is gitignored; `.env.example` has names only.
- [ ] Logs and traces (including LLM request/response logging) redact secrets and personal data.
- [ ] Any secret that was ever committed is rotated, not just deleted.

## 5. Classic injection and access control

- [ ] SQL uses parameters; ORM raw-query escapes are justified.
- [ ] Subprocesses use argument arrays, no `shell=True` with interpolated input.
- [ ] File paths from input are normalized and checked against a root; archives are extracted safely (zip slip).
- [ ] Outbound requests to user-supplied URLs go through an allowlist; internal and metadata addresses are blocked after DNS resolution.
- [ ] Deserialization of untrusted data uses safe formats (no pickle, unsafe YAML loaders, Java native serialization).
- [ ] **Authorization**: every new endpoint, tool or query checks that the caller may act on *this* resource (IDOR). Static scanners almost never catch this.
- [ ] Errors do not leak stack traces, queries or internal paths to users.

## 6. CI/CD workflows

- [ ] Third-party actions are pinned to full commit SHAs.
- [ ] `permissions:` is set at workflow or job level to the minimum.
- [ ] No `pull_request_target` or `workflow_run` that checks out and runs PR code with secrets.
- [ ] `${{ github.event.* }}` values (titles, branch names, bodies) are passed through `env:`, never inlined in `run:`.
- [ ] Secrets are not exposed to steps that run untrusted code; `actions/checkout` uses `persist-credentials: false` when the token is not needed.
- [ ] AI agents running in CI have the minimum token scope and cannot push to protected branches or read unrelated secrets.

## 7. AI slop that hides bugs

- [ ] No placeholder logic that looks finished: `return True` auth checks, `pass` in error handlers, hardcoded sample data, mock clients in production paths.
- [ ] No swallowed exceptions around security checks.
- [ ] Tests actually assert behavior (not just "no exception").
- [ ] Dependencies the code imports exist and are the intended packages (hallucinated or typosquatted names).

## 8. Report

Order by impact. For each issue:

```
[P0|P1|P2|P3] <title> -- <file>:<line>
Source -> sink: <untrusted input> reaches <sink> via <path>
Impact: <what an attacker gets>
Fix: <smallest concrete change>
dewtrap: caught as <RULE_ID> | not caught (candidate rule: describe the pattern)
```

Severity guide: P0 = exploitable now, secret leak or remote code/command execution; P1 = likely exploitable or missing authorization; P2 = defense in depth gap; P3 = hygiene. List "not caught" items separately; they are candidates for new dewtrap rules (see the `rule-author` agent).
