# How AI application code fails, and what dewtrap checks

Researched on 2026-12-28 for the LLM, RAG, AGT, MCP and PRM rules. "Not caught" is listed on purpose.

## Sources

- OWASP Top 10 for LLM Applications 2026, and OWASP Top 10 for Agentic Applications 2026 (ASI01 to ASI10).
- Shao et al., *Are LLMs Correctly Integrated into Software Systems?* (ICSE 2025, [arXiv 2407.05138](https://arxiv.org/abs/2407.05138)): 18 defect patterns in 100 applications.
- *LLM Code Smells* ([arXiv 2605.22976](https://arxiv.org/abs/2605.22976)): nine smells at model call sites.
- *Configuring RAG Systems* ([arXiv 2610.18567](https://arxiv.org/abs/2610.18567)): 654 configuration issues in 10 RAG systems.
- *Key Collision Attack on LLM Semantic Caching* ([arXiv 2601.23088](https://arxiv.org/abs/2601.23088)).
- Anthropic, [How we contain Claude](https://www.anthropic.com/engineering/how-we-contain-claude); [Claude Code sandbox setup](https://code.claude.com/docs/en/sandbox-setup); [Codex approvals and security](https://developers.openai.com/codex/agent-approvals-security).
- Agent sandbox escapes disclosed in 2026: [summary](https://www.cybedefend.com/en/blog/ai-coding-agent-sandbox-escape) (CVE-2026-48124, CVE-2026-73218, CVE-2026-73217); smolagents CVE-2025-5120 and CVE-2025-9959; LangChain CVE-2025-68664; MCP CVE-2025-49596 and CVE-2025-66414.

## Taking over the agent's goal or its system prompt

| How it happens | Check |
|---|---|
| The API accepts `messages`, `system` or a role from the client | LLM-011 |
| Variable text is formatted into the system prompt | LLM-004 |
| A README, issue, tool description or comment holds instructions | PRM-001, PRM-002, PRM-004 |
| The caller chooses the model endpoint | LLM-010 |
| A secret in the prompt is repeated or sent out | LLM-012 |
| Retrieved text or tool output changes the goal at run time | Not caught: there is no trace of it in the code. Limit what the agent can do instead. |

## From a tool call to an attack

The model fills in tool arguments, so whoever can put text in front of the model can choose them.

| Sink | Check |
|---|---|
| Shell or eval | AGT-005, LLM-001 |
| URL: internal services, cloud metadata, data in a query string | AGT-006 |
| File path: secrets, or a config that another program runs later | AGT-007 |
| SQL | AGT-008, LLM-002 |
| Any function, by name | AGT-004 |

## Holes in the sandbox

| Hole | Check |
|---|---|
| Egress open to every host. One allowed host can be enough: files were uploaded to an attacker's account through `api.anthropic.com` | AGT-012 for `*`; a single broad host is not caught |
| Docker socket or all Unix sockets reachable | AGT-013, SYS-008 |
| Host environment, with its keys, copied inside | AGT-014 |
| Local interpreter used as a sandbox, or dangerous imports allowed | AGT-009, AGT-010 |
| Files that the host runs later: editor tasks | AGT-015. Git hooks, `core.fsmonitor`, virtualenv interpreters and `.claude` hooks are not caught |
| Permission checks off, or every shell command allowed | AGT-002, AGT-016 |

## Retrieval, embeddings, indexing and caches

| Failure | Effect | Check |
|---|---|---|
| Tenant or namespace from the request | One customer reads another's documents | RAG-002 |
| Filter built from a string | The tenant filter can be closed with a quote | RAG-003 |
| Anonymous access to the database | Documents read or poisoned | RAG-006 |
| Overlap not smaller than the chunk | Error or endless loop | RAG-001 |
| `hash()` as key or ID | Cache never hits, duplicates after re-indexing | RAG-004 |
| Random chunk IDs | Duplicates and stale versions | RAG-007 |
| Collection dropped on start | Lost or empty index | RAG-005 |
| Text cut before embedding | Content that search cannot find | RAG-008 |
| Zero vector on error | Lost or random results | RAG-009 |
| Cache key without tenant, model or prompt version | Leaks and stale answers | RAG-010, RAG-011 |
| Query and index use different embedding models; wrong metric or dimension | Poor results or an error | Not caught: the two sides are in different places |

## Calls to the model

| Failure | Check |
|---|---|
| No limit on steps, retries or time | AGT-011, LLM-018, LLM-020 |
| Tokens guessed from characters (far off for Hebrew) | LLM-015 |
| SDK call or model that no longer exists | LLM-016, LLM-017 |
| Moving alias; temperature with top_p | LLM-005, LLM-013 |
| Output parsed with no schema | LLM-006 |
| A parameter that is missing (`max_tokens`, `timeout`), a synchronous call inside `async def`, ignored `finish_reason` | Not caught: this needs a syntax tree |

## Left out after measuring

A rule for `{"role": message.role}` gave 86 hits in nine repositories, nearly all on the application's own
message objects. General MD5 and SHA-1 use was left out for the same reason.
