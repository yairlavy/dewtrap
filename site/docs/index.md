# dewtrap

**Catch the bugs AI-era code ships with, before they land.** dewtrap finds prompt injection, unsafe LLM output handling, over-privileged agents, leaked secrets, AI slop and dead code.
One Rust binary: offline, deterministic, and fast enough to run on every commit.
Findings go to your terminal, to GitHub code scanning as SARIF, or into a fix plan an AI coding agent can turn into a PR.

- **Local.** One static binary. It never opens a network connection and never runs the code it scans.
- **Diff-aware.** In a hook it reads only what you are committing or pushing, and reports only the lines you added.
- **Fast.** One regex-set pass per file, all files in parallel. A full scan of [LangChain](https://github.com/langchain-ai/langchain) (3,314 files, 438K lines of Python) takes about 0.13 s on 2 cores.
- **Built for AI code.** Rules for LLM output reaching `eval`/SQL/HTML, user text in system prompts, agents with shell tools or disabled permission checks, hidden Unicode in prompt and rules files, and GitHub Actions script injection.

## Quickstart

```sh
curl -fsSL https://raw.githubusercontent.com/yairlavy/dewtrap/main/install.sh | sh   # Linux, macOS
dewtrap scan .              # scan this repo
dewtrap hook install        # from now on, scan what you commit (add --pre-push for pushes too)
```

On Windows, and for other ways to install, see [Installation](installation.md).

The report reads like a compiler diagnostic:

```text
P1 INJ-005  eval/exec on a non-literal
 --> app/views.py:3:9
3 | result = eval(user_input)
  = fix: Parse instead of evaluating: json.loads or ast.literal_eval.

P1      1  INJ-005 1
dewtrap: 1 findings (P0 0, P1 1, P2 0, P3 0)
```

## Next steps

- Scan every pull request with the [GitHub Action](usage.md#github-action).
- Let your coding agent run scans and fix findings with a [plugin](integrations.md).
- Browse the [rules](rules/index.md): each page says why the pattern matters, how to fix it, and shows lines it flags and lines it leaves alone.
- Read why it is safe to run dewtrap on untrusted code in the [security model](security.md).
