# Roadmap

Where dewtrap is going, roughly in order. Each item is a set of small pull requests; issues carry the details. Suggestions are welcome as issues.

## Now

- **First release (v0.1.0):** prebuilt binaries, install scripts, GitHub Action and agent plugins are ready; publishing the first tag makes them work without a Rust toolchain.
- **Hardening from the December 2026 review** ([docs/research/2026-12-review-and-roadmap.md](docs/research/2026-12-review-and-roadmap.md)): a test that every scan mode finds the same in an all-new file, fuzz targets for the config, suppressions and report escaping, and known misses recorded per rule.

Done since the last edit of this file: readable terminal output (colors, a caret under the match, `NO_COLOR`), and encodings (UTF-16 with a BOM is scanned; one NUL byte no longer hides a text file).

## Next

- **Structure-aware rules (tree-sitter):** parse Python, JS/TS, Rust, Go and C so rules can see functions, calls and arguments instead of lines. This unlocks the code-quality families: naming, missing documentation, magic numbers, function length and complexity, layering rules, and object-oriented design smells.
- **Data flow inside a file (taint):** sources (request data, model output, command-line input) to sinks (SQL, shell, HTML, file paths), with sanitizers.
- **Accuracy you can see:** a labeled corpus and per-rule precision and recall published with each release; differential runs against other scanners.
- **Fixes:** `--fix` for rules whose fix is mechanical and safe (`yaml.load` to `safe_load`, pinning an Action to a SHA), shown as a diff first.
- **More places to run:** an HTML report, inline pull request comments, Homebrew, npm and pip packages, a Docker image.

## Later

- **AI review layer (optional, off by default):** the first step is the `dewtrap-triage` skill: triage of findings through the coding agent you already use, where a model can only confirm, explain or lower a finding and the deterministic scanner stays in charge of what is found. Still open: measuring its verdicts on the labeled corpus, pull request review, and a local model.
- **Editor and agent integrations:** a language server for editors, an MCP server for agents, a WebAssembly build.
- **Cross-file data flow** and a cache for very large repositories.

## Not planned

- Sending code to a server, telemetry, or accounts.
- Re-implementing formatters or general linters; dewtrap focuses on security and on code-quality problems that affect safety and maintainability.
