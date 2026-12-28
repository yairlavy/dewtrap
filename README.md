# dewtrap

<p align="center">
  <a href="https://github.com/yairlavy/dewtrap/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/yairlavy/dewtrap/actions/workflows/ci.yml/badge.svg"></a>
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue"></a>
  <img alt="Rust 1.85+" src="https://img.shields.io/badge/rust-1.85%2B-orange?logo=rust">
  <a href="https://scorecard.dev/viewer/?uri=github.com/yairlavy/dewtrap"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/yairlavy/dewtrap/badge"></a>
  <a href="https://deepwiki.com/yairlavy/dewtrap"><img alt="Ask DeepWiki" src="https://deepwiki.com/badge.svg"></a>
</p>
<p align="center">
  <a href="#coding-agents"><img alt="Claude Code supported" src="https://img.shields.io/badge/Claude%20Code-supported-8A2BE2"></a>
  <a href="#coding-agents"><img alt="Codex supported" src="https://img.shields.io/badge/Codex-supported-8A2BE2"></a>
  <a href="#coding-agents"><img alt="Gemini CLI supported" src="https://img.shields.io/badge/Gemini%20CLI-supported-8A2BE2"></a>
  <a href="#rules"><img alt="185 rules" src="https://img.shields.io/badge/rules-185-informational"></a>
</p>

**Catch the bugs AI-era code ships with, before they land.** dewtrap finds prompt injection, unsafe LLM output handling, over-privileged agents, leaked secrets, AI slop and dead code.
One Rust binary: offline, deterministic, and fast enough to run on every commit.
Findings go to your terminal, to GitHub code scanning as SARIF, or into a fix plan an AI coding agent can turn into a PR.

- **Local.** One static binary for Linux, macOS and Windows. It never opens a network connection and never runs the code it scans.
- **Diff-aware.** In a hook it reads only what you are committing or pushing, and reports only the lines you added.
- **Fast.** One regex-set pass per file, all files in parallel. A full scan of [LangChain](https://github.com/langchain-ai/langchain) (3,314 files, 438K lines of Python) takes about 0.13 s on 2 cores.
- **Built for AI code.** Rules for LLM output reaching `eval`/SQL/HTML, user text in system prompts, agents with shell tools or disabled permission checks, hidden Unicode in prompt and rules files, and GitHub Actions script injection.

<p align="center">
  <img alt="Terminal recording: dewtrap scan finds model output passed to eval and a shell command built from data, then dewtrap explain shows why it matters" src="https://raw.githubusercontent.com/yairlavy/dewtrap/main/docs/assets/demo.gif" width="800">
</p>

## Quickstart

```sh
curl -fsSL https://raw.githubusercontent.com/yairlavy/dewtrap/main/install.sh | sh   # Linux, macOS; Windows: see Install
dewtrap scan .              # scan this repo
dewtrap hook install        # from now on, scan what you commit (add --pre-push for pushes too)
```

To scan every pull request, add the [GitHub Action](#github-action). To have your coding agent run and fix scans, install a [plugin](#coding-agents).

## Install

Prebuilt binaries for Linux, macOS and Windows (x86_64 and ARM64) are on the [releases page](https://github.com/yairlavy/dewtrap/releases), each with a SHA-256 checksum and a signed build-provenance attestation. The install scripts pick the right one, verify the checksum, and install to your user directory without root:

```sh
# Linux and macOS
curl -fsSL https://raw.githubusercontent.com/yairlavy/dewtrap/main/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/yairlavy/dewtrap/main/install.ps1 | iex
```

Prefer to read a script before running it? Download it, look, then run `sh install.sh`. To check provenance: `gh attestation verify dewtrap-*.tar.gz --repo yairlavy/dewtrap`.

From source (needs Rust 1.85+):

```sh
cargo install --git https://github.com/yairlavy/dewtrap dewtrap
```

## Use

```sh
dewtrap scan                      # the current directory (honors .gitignore and .dewtrapignore, in any directory)
dewtrap scan --staged             # only what the next commit records, only added lines
dewtrap scan --diff origin/main   # only lines added on this branch
dewtrap scan --history            # every line ever added on HEAD, even if deleted later
dewtrap scan --history=origin/main..HEAD   # only the commits in a range
dewtrap scan --format sarif -o dewtrap.sarif
dewtrap scan --format md -o FIXPLAN.md   # a checklist to paste into an AI coding agent
dewtrap scan --format github      # GitHub Actions annotations on the pull request
dewtrap scan --report md=FIXPLAN.md --report sarif=dewtrap.sarif   # more reports from the same scan
dewtrap rules                     # list rules
dewtrap explain LLM-001           # why it matters, how to fix, examples
```

The text report reads like a compiler diagnostic, then counts findings per severity with the top rules:

```text
P1 INJ-005  eval/exec on a non-literal
 --> app/views.py:3:9
3 | result = eval(user_input)
  = fix: Parse instead of evaluating: json.loads or ast.literal_eval.

P1      1  INJ-005 1
dewtrap: 1 findings (P0 0, P1 1, P2 0, P3 0)
```

The last line keeps this exact shape for scripts. Color: `--color auto` (default) colors only when stdout is a terminal and [`NO_COLOR`](https://no-color.org) is unset or empty; a non-empty `CLICOLOR_FORCE` forces it, and `NO_COLOR` wins over both. `--color always` and `--color never` override the environment. A report written with `-o` is never colored. Paths and snippets from the scanned repo show control and bidi characters as `\u{..}`, so a file cannot send escape codes to your terminal.

`--history` scans what each commit added, so a secret committed and removed later is still found. Each finding names its commit (`commit` in JSON, `properties.commit` in SARIF). For a range, `.dewtrap.toml` is read from the base, as with `--diff`. Write the range with `=` before any paths (`--history=REV path/`). `--format github` prints workflow commands (P0/P1 error, P2 warning, P3 notice); it works in private repos without GitHub Advanced Security, where SARIF upload is unavailable.

Exit codes: `0` clean, `1` a finding at or above `--fail-on` (default `P1`, or `fail_on` in `.dewtrap.toml`), `2` tool error, including a bad config.

### Before every commit and push

```sh
dewtrap hook install --pre-push
```

This installs a `pre-commit` hook running `dewtrap scan --staged` and a `pre-push` hook that scans what the push adds, for every branch or tag in it. On a branch with no upstream and no `origin/HEAD` the pre-push hook has nothing to compare with: it lets the push through and says so on stderr. The [pre-commit](https://pre-commit.com) framework works too:

```yaml
repos:
  - repo: https://github.com/yairlavy/dewtrap
    rev: v0.1.0
    hooks:
      - id: dewtrap
```

The hook passes `--` before the file names, so a file named like an option is scanned as a file. If you set your own `args`, end them with `--`.

### GitHub Action

Scan the lines each pull request adds, post the report to the job summary, and show findings in code scanning:

```yaml
name: dewtrap
on: pull_request
permissions:
  contents: read
jobs:
  dewtrap:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # only for the SARIF upload; drop it with sarif: false
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: yairlavy/dewtrap@<commit-sha> # pin to a full commit SHA
        with:
          fail-on: P1
```

| Input | Default | |
|---|---|---|
| `version` | the Action's own version | Release to install: a tag like `v0.1.0`, or `latest`. By default the version of the Action ref you pinned |
| `fail-on` | `P1` | Fail the job on a finding at or above this severity, after the reports are written |
| `base` | the PR base SHA | Scan only lines added since this ref; `''` scans the whole directory |
| `sarif` | `true` | Upload SARIF to code scanning (needs `security-events: write`; use `false` on forks or private repos without GitHub Advanced Security) |
| `summary` | `true` | Write the Markdown report to the job summary |
| `working-directory` | `.` | Directory to scan; report paths stay relative to the repository root |

Outputs: `exit-code` (`0` or `1`), `markdown-file`, `sarif-file`. Runs on Linux, macOS and Windows runners. If you pin a commit whose version has no release, the action builds dewtrap from source with `cargo`, which takes a few minutes and needs Rust on the runner (GitHub-hosted runners have it).

### Existing repos: baseline

```sh
dewtrap scan --write-baseline .dewtrap-baseline   # record today's findings
dewtrap scan --baseline .dewtrap-baseline         # report only new ones
```

A baselined secret is still a leaked secret: rotate it.

### Autofix

Some findings have a safe, mechanical fix. Preview it, then apply it:

```sh
dewtrap scan --fix          # print the fixes as a unified diff; nothing is written
dewtrap scan --fix=apply    # write them, re-scan the changed files, report what is left
```

Fixes run only in a scan of the working tree (not with `--staged` or `--diff`), never on suppressed or baselined findings, and only on regular UTF-8 files under the size cap inside the scanned paths, never through a symlink. Writes are atomic and keep permissions, line endings and a UTF-8 BOM. In JSON, fixable findings carry `"fixable": true`.

| Rule | Fix |
|---|---|
| INJ-007 | `yaml.load(x)` (one argument, no Loader) → `yaml.safe_load(x)` |
| WEB-001 | `verify=False` → `verify=True`, `rejectUnauthorized: false` → `true`, `NODE_TLS_REJECT_UNAUTHORIZED=0` → `1` (not on `jwt` lines) |
| LOG-002 | `logger.error(e)` / `logger.error(str(e))` → `logger.error(e, exc_info=True)` |
| SH-001 | drops curl `-k` / `--insecure` and wget `--no-check-certificate`; `http.sslVerify false` → `true` |
| DEP-002 | `strict-ssl false` → `true`, `enableStrictSsl: false` → `true` <!-- dewtrap:ignore DEP-002 reason="rule example" --> |
| MCP-003 | `"enableAllProjectMcpServers": true` → `false` |
| WEB-016 | minimum TLS version `TLSv1`/`TLSv1.1`/`SSLv3` → TLS 1.2 |

### Silencing one line

```python
result = eval(expr)  # dewtrap:ignore INJ-005 reason="input is a constant table" expires=2027-06-30
```

`dewtrap:ignore` alone silences every rule on the line; with IDs, only those. IDs come first, in any case (`inj-005`), and may end with `.`, `:` or `;`; what follows them is free text. A first word shaped like an ID that names no rule (`INJ-999`, `UTF-8`) silences nothing. `reason="..."` and `expires=YYYY-MM-DD` are optional. After the `expires` date (UTC), or with a malformed date, the comment silences nothing and the finding comes back. With `--require-reason`, comments without a `reason="..."` silence nothing.

### Configuration

dewtrap reads `.dewtrap.toml` from the scanned directory or the nearest parent, up to the git root (in `--staged` mode, from the git root). In `--diff BASE` mode it reads the version committed where the branch forked from `BASE`, so a pull request cannot turn off the rules that review it; if the branch changes the file, a warning says the base version was used. `--config PATH` uses another file and `--no-config` ignores it.

```toml
[rules]
disable = ["SLOP-001", "LOG"]   # rule IDs or whole families
# enable_only = ["SEC", "INJ"]  # if set, only these run (minus `disable`)

[severity]
"INJ-012" = "P2"                # a rule ID or a family; the rule ID wins

[scan]
exclude = ["vendor/**", "*.min.js"]   # gitignore syntax, relative to the config file, on top of .dewtrapignore
fail_on = "P1"                        # default threshold; --fail-on overrides it
```

Unknown keys, rule IDs or severities stop the scan with exit code `2`. A config that turns off or lowers a P0 rule always prints a warning to stderr, and JSON output lists it in `config_warnings`. A `.dewtrap.toml` that is a symlink is refused.

## Coding agents

The same five skills (`dewtrap-scan`, `dewtrap-triage`, `dewtrap-fix`, `dewtrap-setup`, `secure-code-review`, in `skills/`) ship as a plugin for each agent. `dewtrap-triage` is the optional review layer: the agent tries to disprove each finding against the code and ranks what survives; it can confirm, explain or lower a finding, never hide one, and the scanner itself still uses no model.

| Agent | Install |
|---|---|
| Claude Code (2.1.275+) | `/plugin install dewtrap --marketplace yairlavy/dewtrap` (also adds the `dewtrap-reviewer`, `dewtrap-fixer` and `rule-author` subagents) |
| Codex | `codex plugin marketplace add yairlavy/dewtrap`, then install **dewtrap** from `/plugins` |
| Gemini CLI | `gemini extensions install https://github.com/yairlavy/dewtrap` (adds `/dewtrap:scan`, `/dewtrap:triage`, `/dewtrap:fix`, `/dewtrap:setup`, `/dewtrap:review`) |

### Claude Code details

The plugin bundles the skills in `skills/` and the subagents in `.claude/agents/`, which you can also copy into any repo: `/dewtrap-scan`, `/dewtrap-fix`, `/dewtrap-setup`, `/secure-code-review`, plus `dewtrap-reviewer` (read-only), `dewtrap-fixer` and `rule-author`. See [docs/claude-code-integration.md](docs/claude-code-integration.md), including hooks that rescan every file Claude edits.

### VS Code

The extension in [`editors/vscode/`](editors/vscode/) shows findings in the Problems panel. It scans each workspace folder when it opens and after every save, links each rule ID to its docs page, and offers a quick fix that adds `dewtrap:ignore RULE-ID reason="..."` in the file's comment syntax. It runs the `dewtrap` binary you installed (setting `dewtrap.path`); in an untrusted workspace it never uses a path the workspace sets. Until it is on the Marketplace, download the `.vsix` from the `vscode` workflow's artifacts and run `code --install-extension dewtrap-<version>.vsix`.

## Rules

| ID | Severity | Finds |
|---|---|---|
| `SEC-001` | P0 | AWS access key ID in source |
| `SEC-002` | P0 | Private key in source |
| `SEC-003` | P0 | LLM provider API key (OpenAI/Anthropic style) in source |
| `SEC-004` | P0 | GitHub token in source |
| `SEC-005` | P0 | Slack token in source |
| `SEC-006` | P1 | Hard-coded credential (entropy-checked) |
| `SEC-007` | P1 | Database connection string with an inline password |
| `SEC-008` | P0 | Stripe live secret key in source |
| `SEC-009` | P1 | Google API key in source |
| `SEC-010` | P1 | Slack incoming webhook URL in source |
| `SEC-011` | P1 | Secret assigned to an environment-style variable (JWT_SECRET, *_API_KEY, MCP env) |
| `SEC-012` | P0 | Access token of an AI, package-registry or hosting provider in source |
| `INJ-001` | P1 | SQL built with string formatting (Python) |
| `INJ-002` | P1 | SQL built with template string or concatenation (JS/TS) |
| `INJ-003` | P1 | Shell command built from data (Python) |
| `INJ-004` | P1 | Shell command built from data (JS/TS) |
| `INJ-005` | P1 | eval/exec on a non-literal (Python) |
| `INJ-006` | P1 | eval or new Function on data (JS/TS) |
| `INJ-007` | P1 | Unsafe deserialization |
| `INJ-008` | P2 | torch.load without weights_only=True |
| `INJ-009` | P2 | HTML sink without sanitizing |
| `INJ-010` | P1 | File path or URL taken straight from the request (Python) |
| `INJ-011` | P1 | File path or URL taken straight from the request (JS/TS) |
| `INJ-012` | P1 | Request data echoed into the response |
| `INJ-013` | P2 | Redirect target taken from the request |
| `INJ-014` | P1 | XML parser resolves external entities (XXE) |
| `INJ-015` | P2 | Regular expression built from request data (ReDoS) |
| `INJ-016` | P2 | Request data merged into an object (prototype pollution) |
| `INJ-017` | P1 | Request value joined into a file path |
| `INJ-018` | P1 | Request value joined into a file path |
| `INJ-019` | P2 | One-pass replace used as a security filter |
| `INJ-020` | P1 | Shell eval of a variable |
| `INJ-021` | P2 | Variable expanded inside a sh -c string |
| `INJ-022` | P2 | spawn/execFile with shell: true |
| `INJ-023` | P1 | Python API that always runs a shell |
| `INJ-024` | P1 | Request value in an HTML f-string (reflected XSS) |
| `INJ-025` | P1 | render_template_string with a built template (SSTI) |
| `INJ-026` | P2 | Template autoescaping turned off or bypassed |
| `INJ-027` | P1 | SQL string built into a variable |
| `INJ-028` | P2 | User string used as a format template |
| `INJ-029` | P3 | Standard-library XML parser on possibly untrusted input |
| `INJ-030` | P1 | XPath query built with string formatting |
| `INJ-031` | P1 | LDAP filter built with string formatting |
| `INJ-032` | P1 | Request value sent back as HTML (reflected XSS) |
| `WEB-001` | P2 | TLS certificate check disabled |
| `WEB-002` | P3 | Debug mode enabled |
| `WEB-003` | P1 | Password hashed with a fast hash |
| `WEB-004` | P2 | CORS allows every origin |
| `WEB-005` | P1 | JWT signature not verified |
| `WEB-006` | P2 | Token or secret from a non-cryptographic random generator |
| `WEB-007` | P1 | Broken cipher or mode (ECB, DES, RC4, createCipher) |
| `WEB-008` | P3 | Cookie set without Secure and HttpOnly |
| `WEB-009` | P2 | Model filled straight from the request body (mass assignment) |
| `WEB-010` | P2 | CSRF protection disabled |
| `WEB-011` | P2 | postMessage to any origin |
| `WEB-012` | P3 | Cleartext protocol client (http, ws, FTP, Telnet) |
| `WEB-013` | P1 | Python TLS certificate or hostname check disabled |
| `WEB-014` | P2 | ALLOWED_HOSTS accepts any host |
| `WEB-015` | P2 | Framework secret key left at a default value |
| `WEB-016` | P2 | Obsolete TLS or SSL version allowed |
| `WEB-017` | P3 | Third-party script without Subresource Integrity |
| `WEB-018` | P3 | Clickjacking protection turned off |
| `WEB-019` | P3 | HTTPS hardening turned off |
| `WEB-020` | P2 | Uploaded file saved under the client's file name |
| `WEB-021` | P2 | Secret-named variable with a public frontend prefix (NEXT_PUBLIC_, VITE_, REACT_APP_) |
| `FS-001` | P2 | Predictable temporary file name |
| `FS-002` | P2 | File made world-writable (Python/JS) |
| `FS-003` | P2 | chmod world-writable in shell scripts and Dockerfiles |
| `FS-004` | P3 | Check-then-use on a file (TOCTOU) |
| `FS-005` | P2 | Archive extracted without a path filter (zip slip) |
| `SH-001` | P2 | TLS certificate check disabled in a shell command |
| `SH-002` | P2 | Remote script piped straight into a shell or interpreter |
| `SH-003` | P2 | Download over plain HTTP |
| `SH-004` | P2 | Current directory or empty entry in PATH |
| `SH-005` | P2 | rm -rf on a variable that may be empty |
| `SH-006` | P3 | Variable used as a printf format in shell |
| `CRY-001` | P1 | Fixed or zero IV/nonce |
| `CRY-002` | P2 | XOR with a repeating key used as encryption |
| `CRY-003` | P2 | Padding error reported to the caller (padding oracle) |
| `CRY-004` | P2 | Digest truncated or compared with == |
| `CRY-005` | P2 | Textbook RSA with raw pow() |
| `CRY-006` | P1 | RSA/DH key of 1024 bits or less, or e=3 |
| `CRY-007` | P2 | Password hashed with a fixed salt |
| `SYS-001` | P1 | setuid/setgid bit set with chmod |
| `SYS-002` | P1 | setuid/setgid bit set with os.chmod |
| `SYS-003` | P2 | Passwordless sudo for every command |
| `SYS-004` | P1 | Memory mapped writable and executable |
| `SYS-005` | P2 | Build flag that disables exploit mitigations |
| `SYS-006` | P2 | ASLR disabled |
| `SYS-007` | P2 | seccomp filter allows by default |
| `SYS-008` | P1 | Container sandbox weakened (privileged, caps, docker.sock, host mounts) |
| `SYS-009` | P1 | Node vm/vm2 used as a sandbox |
| `MEM-001` | P1 | Unbounded string function (C/C++) |
| `MEM-002` | P1 | Format string from a variable (C/C++) |
| `MEM-003` | P1 | Shell command from a variable (C/C++) |
| `MEM-004` | P1 | setuid/setresuid return value not checked |
| `MEM-005` | P2 | access() check before open (TOCTOU) |
| `MEM-006` | P1 | scanf %s or %[ with no width |
| `MEM-007` | P2 | Copy bound taken from the source, not the destination |
| `MEM-008` | P2 | alloca or VLA with a variable size |
| `MEM-009` | P1 | free() of a stack address |
| `LLM-001` | P0 | LLM output executed as code or shell |
| `LLM-002` | P0 | LLM output used as a SQL query |
| `LLM-003` | P1 | LLM output rendered as HTML |
| `LLM-004` | P2 | Variable data interpolated into the system prompt |
| `LLM-005` | P3 | Model pinned to a moving alias |
| `LLM-006` | P3 | Model output parsed as JSON without a schema |
| `LLM-007` | P2 | Model loaded with trust_remote_code=True |
| `LLM-008` | P2 | LLM client created in the browser with an API key |
| `LLM-009` | P2 | Model endpoint reached over plain HTTP |
| `LLM-010` | P1 | Model endpoint taken from the request |
| `LLM-011` | P2 | Caller supplies the system prompt, the message list or a message role |
| `LLM-012` | P2 | Secret placed in a prompt |
| `LLM-013` | P3 | temperature and top_p set together |
| `LLM-014` | P3 | Model safety filter turned off |
| `LLM-015` | P3 | Token count guessed from the character count |
| `LLM-016` | P2 | Call removed from the OpenAI SDK in version 1.0 |
| `LLM-017` | P3 | Model that the provider has shut down |
| `LLM-018` | P3 | Retry with no limit |
| `LLM-019` | P2 | LangChain option that lets a template or stored object reach code or secrets |
| `LLM-020` | P3 | Model client with its timeout turned off |
| `RAG-001` | P2 | Chunk overlap is not smaller than the chunk size |
| `RAG-002` | P1 | Tenant, namespace or collection taken from the request |
| `RAG-003` | P2 | Vector-store filter built from a string |
| `RAG-004` | P2 | Python's hash() used as a stored key or document ID |
| `RAG-005` | P3 | Vector collection deleted and rebuilt on load |
| `RAG-006` | P2 | Vector database open to anonymous access |
| `RAG-007` | P3 | Random IDs given to indexed chunks |
| `RAG-008` | P3 | Text cut before it is embedded |
| `RAG-009` | P3 | Zero vector returned in place of an embedding |
| `RAG-010` | P3 | Model answer cached by the prompt alone |
| `RAG-011` | P3 | One semantic cache for the whole process |
| `AGT-001` | P1 | Agent given a shell or code-execution tool |
| `AGT-002` | P1 | Agent runs with permission checks turned off |
| `AGT-003` | P2 | Agent or tool flag that allows dangerous actions |
| `AGT-004` | P1 | Model picks which function runs by name lookup |
| `AGT-005` | P1 | Tool-call argument run as code or as a command |
| `AGT-006` | P2 | Tool fetches a URL that the model chose |
| `AGT-007` | P2 | Tool opens a path that the model chose |
| `AGT-008` | P1 | Tool runs SQL that the model wrote |
| `AGT-009` | P2 | Model-written code runs on the host |
| `AGT-010` | P1 | Agent sandbox allows imports that defeat it |
| `AGT-011` | P3 | Agent loop with no real step limit |
| `AGT-012` | P2 | Agent sandbox open to every host |
| `AGT-013` | P1 | Agent sandbox can reach a daemon outside it |
| `AGT-014` | P1 | All of the host's environment secrets passed into the sandbox |
| `AGT-015` | P2 | Editor task that runs when the folder is opened |
| `AGT-016` | P2 | Coding agent may run any shell command without asking |
| `PRM-001` | P0 | Hidden bidirectional, tag or variation-selector Unicode character |
| `PRM-002` | P2 | Zero-width or invisible character |
| `PRM-003` | P1 | Python source written so that it reads as something else |
| `PRM-004` | P2 | Text that tells an AI agent to drop its instructions or hide what it does |
| `CICD-001` | P2 | Action not pinned to a commit SHA |
| `CICD-002` | P2 | pull_request_target trigger |
| `CICD-003` | P1 | Workflow token has write-all permissions |
| `CICD-004` | P1 | Untrusted event text expanded in the workflow |
| `SLOP-001` | P3 | TODO without a ticket |
| `SLOP-002` | P2 | Placeholder text left in code |
| `SLOP-003` | P2 | Debugger statement left in code |
| `SLOP-004` | P3 | Bare except |
| `SLOP-005` | P3 | Empty catch block |
| `LOG-001` | P3 | f-string inside a logging call |
| `LOG-002` | P3 | Exception logged without its traceback |
| `LOG-003` | P3 | Secret value written to a log |
| `LOG-004` | P3 | Request data written straight to a log (log injection) |
| `ERR-001` | P3 | Exception text returned to the client |
| `ERR-002` | P3 | String thrown instead of an Error |
| `ERR-003` | P3 | Promise error swallowed |
| `ERR-004` | P3 | Stack trace sent in the HTTP response |
| `IAC-001` | P3 | Base image without a version tag or on :latest |
| `IAC-002` | P3 | Dockerfile ADD fetches a remote URL without a checksum |
| `IAC-003` | P2 | Pod or service shares host namespaces or mounts a host path |
| `IAC-004` | P2 | Container explicitly runs as root |
| `IAC-005` | P3 | Firewall ingress open to the whole internet (0.0.0.0/0) |
| `IAC-006` | P2 | Storage bucket or object made public |
| `IAC-007` | P2 | Database instance reachable from the internet |
| `MCP-001` | P3 | Unpinned package started with npx -y |
| `MCP-002` | P3 | MCP server started through a shell |
| `MCP-003` | P2 | Every MCP server in a project's .mcp.json is trusted automatically |
| `MCP-004` | P3 | Remote MCP server called without approval |
| `MCP-005` | P2 | MCP server listens on every network interface |
| `MCP-006` | P1 | MCP protection against web pages turned off |
| `MCP-007` | P3 | Caller's token forwarded to another service |
| `DEP-001` | P3 | Package installed from a URL or git ref without a pinned commit or hash |
| `DEP-002` | P2 | Package registry used without TLS verification |

Every rule carries its own flagged and fine examples, and `cargo test` fails if a rule misses one or flags the other.

## How it works

```
paths / git diff ──> walk (ignore crate, no symlinks, ≤1 MiB, no binaries)
                 ──> RegexSet: which rules can match this file at all (one pass)
                 ──> candidate rules line by line (+ unless / validate / added-lines filter)
                 ──> findings sorted ──> text | JSON | SARIF 2.1.0 | Markdown fix plan
```

Rules are line-level regexes today. The [design doc](https://claude.ai/artifact/BZZZCkEtRqtmSALdM6hsLh) plans tree-sitter parsing, intra-file taint, cross-file summaries, an LSP server and an MCP server on the same core.

## Benchmarks

[docs/BENCHMARKS.md](docs/BENCHMARKS.md), reproducible with `bench/` (measured 2026-12-06 on 2 cores):

- 0.07–1.0 s per repository, from Express to Grafana (25k files): about 500–1,200× faster than Semgrep CE on the same languages. Semgrep does deeper analysis, so this is not like for like.
- On five intentionally vulnerable apps, 43% of a random sample of findings were true positives (Semgrep with semgrep-rules: 40%), and 78% of security-rule findings outside copied-in libraries.
- It found 11 of 25 documented vulnerabilities in the classes it covers, as many as Semgrep but different ones; the page lists every miss and why.

## Docs

- [site/docs](site/docs/): installation, usage, integrations and the security model; `dewtrap explain RULE-ID` prints everything about one rule
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md): speed, precision and recall, with the scripts to reproduce them
- [CONTRIBUTING.md](CONTRIBUTING.md): build, test, branches, commits, PRs
- [docs/CODE_STANDARDS.md](docs/CODE_STANDARDS.md): Rust standards for this repo
- [docs/BRANCHING.md](docs/BRANCHING.md): trunk-based flow and branch protection
- [docs/research/vulnerabilities.md](docs/research/vulnerabilities.md): vulnerability classes and how static rules map to them
- [docs/research/pwn-college.md](docs/research/pwn-college.md): pwn.college modules mapped to rules, with tested regexes and the classes regex cannot catch
- [ROADMAP.md](ROADMAP.md): what comes next
- [docs/ASSURANCE_CASE.md](docs/ASSURANCE_CASE.md): why it is safe to run dewtrap on untrusted code, threat by threat
- [docs/SECURITY_TESTING.md](docs/SECURITY_TESTING.md): the hostile-repo test suite
- [GOVERNANCE.md](GOVERNANCE.md): how decisions and releases are made
- [docs/claude-code-integration.md](docs/claude-code-integration.md): skills, agents and hooks

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option. Every file's license is recorded in [REUSE.toml](REUSE.toml), following the [REUSE specification](https://reuse.software).

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
