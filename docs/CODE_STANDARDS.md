# dewtrap Code Standards

These standards apply to all Rust code in this repository. `rustfmt` and `clippy` enforce what they can. Reviewers enforce the rest. If a rule here conflicts with the Rust API Guidelines or the Rust Style Guide, this file wins for dewtrap. Raise the conflict in an issue.

Guiding principle: **the scanner must be deterministic, offline, fast and safe to run on hostile input.**

---

## 1. Formatting and lints

| Tool | Setting | Notes |
|------|---------|-------|
| rustfmt | default style | 4-space indent, 100-column max width, trailing commas in multi-line lists. Check with `cargo fmt --all -- --check`. |
| clippy | `cargo clippy --all-targets -- -D warnings` | The default groups are on: `correctness` (deny), plus `suspicious`, `style`, `complexity`, `perf` (warn, which `-D warnings` turns into errors). |
| clippy `pedantic` | opt in lint by lint | Allowed, but don't turn on the whole group. |
| clippy `restriction` | never as a group | Enable single lints only. Recommended for library code: `clippy::unwrap_used`, `clippy::expect_used`, `clippy::dbg_macro`, `clippy::print_stdout`. |

`#[allow(...)]` needs a one-line comment saying why, at the narrowest scope possible (an item, not the whole crate).

---

## 2. Naming

Follow the Rust API Guidelines (RFC 430):

| Item | Case | Example |
|------|------|---------|
| Crates, modules, functions, methods, locals, macros | `snake_case` | `scan_file`, `mod sarif` |
| Types, traits, enum variants | `UpperCamelCase` | `Finding`, `RuleId`, `Severity::High` |
| Constants and statics | `SCREAMING_SNAKE_CASE` | `MAX_FILE_BYTES` |
| Type parameters | short `UpperCamelCase` | `T`, `R: Read` |
| Lifetimes | short lowercase | `'a`, `'src` |

Specific rules:

- **Acronyms are one word**: `SarifLog`, `LlmCall`, `parse_json`, not `SARIFLog`.
- **No `get_` prefix** on getters: `finding.severity()`, not `finding.get_severity()`.
- **Conversion prefixes**: `as_` (cheap, borrowed), `to_` (expensive or owned), `into_` (consumes self).
- **Iterators**: `iter()`, `iter_mut()`, `into_iter()`.
- **Rule IDs** are `FAMILY-NNN` (`SEC-001`, `LLM-003`), where the family is SEC, INJ, WEB, CRY, FS, MEM, SH, SYS, LLM, RAG (retrieval, embeddings, vector stores and caches), AGT, PRM, CICD, SLOP, LOG, ERR, IAC (Dockerfile, Kubernetes, Compose and Terraform config), MCP (MCP server and agent config) or DEP (supply chain: package installs and registries). LOG (logging) and ERR (error handling) are code-quality families and start at P3. They are part of the public API. Never reuse a removed ID.
- Name things after what they mean in the domain (`Finding`, `Rule`, `Span`), not after how they're built (`Data`, `Manager`, `Helper`).
- Keep word order consistent: if it's `ParseError`, the next one is `ConfigError`, not `ErrorConfig`.

---

## 3. Module layout

- **Library and binary split.** Scanning logic lives in library code. The binary (`main.rs` or the CLI crate) only parses arguments, sets up output and maps errors to exit codes.
- **One module per concept**: the file walker, the rule engine, each rule family, and each output format (SARIF, text, JSON) gets its own module. A rule is one file under the rules module, and it registers in one place.
- **Prefer `foo.rs` + `foo/` over `foo/mod.rs`** in new code. Don't mix the two styles in one directory.
- **Keep visibility small.** Use private by default, then `pub(crate)`. Use `pub` only for what the binary or users need. Public structs keep private fields and expose constructors and getters.
- **No glob imports** (`use foo::*`) outside `tests` modules and preludes.
- **Keep files short.** Split a file once it passes about 500 lines.

---

## 4. Error handling

| Where | Use | Don't use |
|-------|-----|-----------|
| Library code | `Result<T, E>` with **our own error enums** (for example `ScanError`, `ConfigError`) that implement `std::fmt::Display`, `std::error::Error` and `Debug` by hand, and `From` impls so `?` converts errors | `anyhow`, `thiserror`, `Box<dyn Error>` in public signatures |
| Binary only | `anyhow::Result` and `.context("...")` to add user-facing context at the top level | defining new error types |
| Tests | `unwrap()` / `expect()` freely | |

Rules:

1. **Prefer std and existing dependencies.** Don't add a crate for something you can write in a few lines (for example a derive-macro crate for error enums). A new dependency must be justified in the PR.
2. **Return `Result` for anything that can fail on input**: unreadable files, bad UTF-8, malformed config. A bad file in the user's repo is an expected case, not a bug. Record it as a skipped file or a diagnostic, and keep scanning.
3. **Use `?` to propagate errors.** Add context where the error crosses a boundary (file path, rule ID).
4. **No `unwrap()` or `expect()` in library code**, with one exception: you can prove the call can't fail and the compiler can't see it. Then use `expect("reason it cannot fail")` and add a `// cannot fail:` comment if the reason isn't obvious. Example: compiling a hard-coded regex literal.
5. **`panic!` only for broken internal invariants** (bugs), never for user input. Document any panic in a `# Panics` doc section.
6. Error messages are lowercase, have no trailing period, and name the thing that failed: `failed to read config at {path}`.
7. **Exit codes** are part of the public API. Change them only with a MAJOR (or `0.y` MINOR) bump.

---

## 5. Safety, docs and tests

**No `unsafe`.** Library and binary crate roots carry `#![forbid(unsafe_code)]`. Dependencies that use `unsafe` internally are fine if they're widely used and maintained.

**Docs**

- Every `pub` item has a `///` doc comment. Each crate has `//!` crate-level docs.
- Fallible or panicking functions document `# Errors` and `# Panics`.
- Doc examples use `?`, not `unwrap()`.
- Every rule documents, in its module docs: what it detects, why it matters, one bad example, one good example and known false positives. This text feeds `--explain` and SARIF `help`.

**Tests**

| Kind | Location | Purpose |
|------|----------|---------|
| Unit tests | `#[cfg(test)] mod tests` at the bottom of the same file | test private functions and edge cases |
| Integration tests | `tests/*.rs` | run the public API or the binary end to end |
| Rule fixtures | the rule's own `bad` and `good` arrays in `src/rules.rs` | `rules::tests::every_rule_matches_its_examples` checks each rule flags every `bad` line and none of its `good` lines |
| Output snapshots | `tests/` | SARIF output stays valid and stable |

- Bug fixes start with a failing test.
- Tests are deterministic: no network, no wall-clock dependence, no reliance on file order (sort results before asserting).

---

## 6. Performance rules

dewtrap has to stay fast on monorepos.

1. **No allocation in hot loops when you can avoid it.** Borrow (`&str`, `&[u8]`) instead of `String`/`Vec`. Reuse buffers. Build an owned `String` only when you emit a finding.
2. **Compile each regex once**, in a `static` `std::sync::LazyLock<Regex>` or a once-built `RegexSet`, never per file or per line.
3. **Use the `regex` crate only.** Its matching time is linear in the input (no backtracking), so hostile input can't cause catastrophic slowdowns. Don't add `fancy-regex`, PCRE bindings or other backtracking engines. If you think a rule needs look-around, restructure it into two passes.
4. **Use rayon for file-level parallelism**: one file is one task. Don't parallelize inside a file, and don't spawn threads by hand. Rules must be `Send + Sync` and have no shared mutable state.
5. **Read each file once.** Run all rules over the same buffer, and skip binary files early.
6. **Keep output deterministic.** Sort findings (path, line, column, rule ID) before output, so parallelism never changes results.
7. **Benchmark claims.** A PR labelled `perf` shows before and after numbers on a named repo.

---

## 7. Security rules for a scanner

dewtrap runs on untrusted repositories, often inside git hooks and CI. Treat every scanned byte as hostile.

| Rule | Requirement |
|------|-------------|
| Never execute scanned code | No `eval`, no spawning interpreters, build tools, package managers or project scripts, no loading plugins from the scanned repo. Analysis is purely textual or syntactic. |
| Never follow symlinks | The walker doesn't follow symlinks (no `follow_links(true)`), and it reports them as skipped. This prevents escaping the repo and walk loops. |
| Cap file sizes | Skip files above a size limit (a named constant, configurable) and report them as skipped. Don't read a whole file into memory before checking its size. |
| Cap work | Limit findings per file and line length considered, so a single generated file can't blow up memory or output. |
| No network | No HTTP clients, DNS or telemetry, in code or in dependencies. A dependency that pulls in a network stack is rejected. |
| Stay inside the root | Resolve paths relative to the scan root. Never write into the scanned repo unless the user ran an explicit fix command. |
| Don't leak secrets | When a secret is found, redact it in all outputs (text, SARIF, logs). Show only a short prefix or a hash. |
| Escape output | Escape terminal control characters from scanned content before printing. Write SARIF and JSON with a serializer, never by building strings by hand. |
| Hooks fail safe | Git hooks never modify the working tree or index. An internal error is reported clearly and doesn't silently pass. |

Any change touching the walker, file reading, hooks or output escaping needs a code owner's review and a test with a hostile fixture, such as a symlink, an oversized file or control characters.

---

## 8. Standards for any repo (planned checks)

dewtrap aims to flag these issues in user code. They are **planned checks**: candidate rules, not shipped behaviour. Each one needs a rule ID, bad and good fixtures, and a false-positive review before it ships.

| Planned check | What it would flag | Notes |
|---------------|--------------------|-------|
| Naming consistency | Mixed conventions in one scope (`userId` next to `user_id`), names that break the language's case rules | Per language: Rust RFC 430, PEP 8, JS camelCase |
| Magic numbers | Unnamed numeric literals in logic, other than 0, 1, -1 and obvious indices | Ignore tests, constants and enum values |
| Dead code | Unused private functions, unreachable branches, unused imports, exports nobody imports | Report only with high confidence. Ignore public library APIs. |
| TODO without ticket | `TODO`/`FIXME`/`HACK` with no issue reference (`#123`, `ABC-123`, URL) | Configurable ticket pattern |
| Commented-out code | Blocks of comments that parse as code | Common leftover in AI-generated changes |
| Very long functions | Functions over a configurable line or statement count | Default threshold to be decided from real repos |

---

## Sources

- Rust API Guidelines, checklist: https://rust-lang.github.io/api-guidelines/checklist.html
- Rust API Guidelines, naming: https://rust-lang.github.io/api-guidelines/naming.html
- Rust Style Guide: https://doc.rust-lang.org/style-guide/
- rustfmt: https://github.com/rust-lang/rustfmt
- Clippy lint groups: https://doc.rust-lang.org/clippy/
- The Rust Book, Recoverable Errors with `Result`: https://doc.rust-lang.org/book/ch09-02-recoverable-errors-with-result.html
- The Rust Book, To `panic!` or Not to `panic!`: https://doc.rust-lang.org/book/ch09-03-to-panic-or-not-to-panic.html
- `regex` crate docs (linear-time matching, compile once): https://docs.rs/regex/latest/regex/
- Google Engineering Practices, small CLs: https://google.github.io/eng-practices/review/developer/small-cls.html
- OpenSSF Best Practices badge criteria: https://www.bestpractices.dev/en/criteria/0
