# dewtrap
Fast, fully local code scanner for AI-era codebases. Catches prompt injection, unsafe LLM output handling, over-privileged agents, leaked secrets, AI slop and dead code. One Rust binary, no network. Outputs SARIF and a fix plan an AI agent can turn into a PR.


Sundew catches bugs before they land: a deterministic, offline scanner for code that calls LLMs, runs agents and builds prompts.
