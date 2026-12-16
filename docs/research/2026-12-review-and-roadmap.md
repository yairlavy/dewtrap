# Review of dewtrap and what to adopt next (December 2026)

Written after a full read of the code, a bug hunt and a look at how comparable tools are built. It records what each source does, what dewtrap already has, and what is worth adopting. Every claim about another tool links the page it was read from (read on 14 and 15 December 2026); the text is paraphrased. Numbers about dewtrap were measured in a shared Linux container on those dates and are in the pull requests named.

## 1. What the bug hunt found

Ten verified problems, each fixed in its own pull request with a regression test.

| Area | Problem | Fix |
|---|---|---|
| `--diff`, `--history A..B` | A pull request could list its own files in `.dewtrapignore` | #43 |
| `--diff`, `--staged` | A renamed file had no added lines and was never scanned | #44 |
| `--staged` | A file named `1:x.py` was read as stage 1 of `x.py` | #44 |
| git modes | A 300 MB blob in a change cost 925 MB of memory in dewtrap | #44 |
| engine | 200,000 hunks in one file: 52 s; 80,000 fixable findings: 6 s | #45 |
| reports | A second rule on a line with a secret printed the secret | #46 |
| directory mode | `[scan] exclude` did not apply to `../proj`, a symlinked root or a named file | #47 |
| pre-commit framework | A file named `--write-baseline=x` was read as an option | #47 |
| SARIF | `artifactLocation.uri` was not percent-encoded | #49 |
| rules | Common shapes missed by INJ-003, INJ-007, WEB-005, CICD-004, SEC-006 and four scopes | #50 |
| CI | The pinned `dtolnay/rust-toolchain` commits left their branches; zizmor fails every pull request | #48 |

The pattern behind most of them: a control existed for one input (`.dewtrap.toml` from the base, `--no-renames` in history, the size cap on files from disk) and its sibling input was missed. Lesson 38 in `docs/claude/coding-lessons.md` ("one decision, one function") is the rule that would have caught them.

## 2. How Anthropic's code review tools limit false positives

**Managed Code Review** ([overview](https://code.claude.com/docs/en/code-review), [findings and severities](https://code.claude.com/docs/en/code-review-pull-requests), [customizing](https://code.claude.com/docs/en/code-review-customize)).

- Four stages: several agents look for problems in the diff and the code around it; a separate verification step checks each candidate against the code and drops the ones that do not hold; what is left is de-duplicated and ranked; then it is posted as inline comments, a summary and a check run.
- It reads code only. It does not build or run the project, and its repository access is read-only.
- Three severities: a bug to fix before merging, a minor issue, and a bug that was already there before the pull request. The check run does not approve or block by itself, and it carries the counts in a machine-readable last line.
- Review instructions (`REVIEW.md`) are taken from the base or default branch, never from the pull request, and lowering severity or excluding paths is honoured only from a protected branch.
- Teams can require evidence: a claim about behaviour needs a file and line, not a guess from a name.

**The `/code-review` plugin** ([plugin page](https://claude.com/plugins/code-review)): five independent reviewers with different angles (project rules, bugs, git history, earlier review comments, code comments), a 0 to 100 confidence score per finding, and only findings at 80 or above are posted. Closed, draft, automated and already reviewed pull requests are skipped.

**`claude-code-security-review`** ([repository](https://github.com/anthropics/claude-code-security-review)): a GitHub Action that reviews the changed files of a pull request, then filters out classes of finding that are usually noise (denial of service, rate limiting, resource exhaustion, generic input validation without shown impact, open redirects). The filter and the scan prompt can be replaced per project. Its README says it is not hardened against prompt injection and should run only on trusted pull requests.

**What dewtrap has.** The `dewtrap-reviewer` agent already triages findings and applies a checklist. The scanner already reads its config from the base in `--diff` mode, for the same reason `REVIEW.md` is read from the base.

**Adopted.** The `dewtrap-triage` skill (#51) uses the find, verify, rank, report shape, a disproof-first verification step, evidence by file and line, and fixed confidence anchors. Two deliberate differences: the finder is the deterministic scanner, so the model may confirm, explain or lower but never add, raise or hide; and scanned text is treated as hostile, because the security-review Action's own warning shows what happens otherwise. Nothing was added to the Rust core.

**Not adopted.** Posting inline pull request comments from a model, and dropping whole classes of finding by default (dewtrap's rules already choose their classes; a silent filter would break "nothing that weakens a scan is silent").

## 3. How comparable scanners are built and tested

| Tool | What it does that matters here | dewtrap today | Adopt? |
|---|---|---|---|
| [Semgrep](https://docs.semgrep.dev/writing-rules/testing-rules) | Rules are tested by annotated target files: a comment above a line says it must be flagged or must not be; "todo" forms record a known miss or false positive without failing; autofix is tested against a `.fixed` file. Taint mode tracks data from sources to sinks. | `bad` and `good` arrays per rule, checked by a unit test; autofix checked against the examples | Add a way to record known misses per rule (a `todo_bad` list), so a gap such as `github.head_ref` in CICD-004 is written down in the rule, not only in a pull request. Taint stays on the roadmap. |
| [gitleaks](https://github.com/gitleaks/gitleaks) | A rule has a regex, a capture group for the secret, optional entropy, keywords as a cheap prefilter, and allowlists (paths, regexes, stopwords, commits). Findings have fingerprints; a baseline hides known ones; `--redact` can hide all or part of a value; optional decoding of base64, hex and percent text and scanning inside archives. | Regex plus `validate` (entropy, fake detection), fingerprints, baseline, inline ignore, redaction to a 12-character prefix | Redact by the match, not by the line prefix, and consider a percentage option (owner decision: it changes every secret snippet). Decoding and archives: later, with a size budget. |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Tests a found credential against the provider's API and labels it verified, unverified or unknown. | No verification | No: it needs the network, which dewtrap does not use. The triage skill forbids it as well. |
| [Bandit](https://bandit.readthedocs.io/en/latest/config.html) | `# nosec` can name the test IDs it silences; tests can be selected or skipped in config. | `dewtrap:ignore ID reason= expires=`, `disable` and `enable_only` | Nothing missing. dewtrap's expiry and required reason go further. |
| [ast-grep](https://ast-grep.github.io/guide/test-rule.html) | Rule tests list valid and invalid snippets and keep snapshots of what was reported; a failure is named "noisy" or "missing". | Golden files for report formats only | When tree-sitter rules arrive, snapshot the matched span per example. Until then the caret span is checked by the text golden file. |
| [zizmor](https://docs.zizmor.sh/audits/) | Audits for GitHub Actions: permissions that are too broad, triggers that run with secrets on outside code (now including `issue_comment`), checkout credentials left on disk, and pinned commits that are not on any ref of the named repository (needs the network). | CICD-001 to 004; zizmor itself runs on this repo | Offline candidates for new CICD rules: `issue_comment` and `workflow_run` triggers, `persist-credentials` left on, missing `permissions:`. Each needs a false-positive review on real workflows first. |
| [OSV-Scanner](https://google.github.io/osv-scanner/) | Matches a project's dependencies against the OSV database. | Not in scope (needs a vulnerability database) | No. Keep pointing users to it; `cargo deny` already covers dewtrap's own tree. |

Precision and recall: dewtrap already publishes both with confidence intervals (`docs/BENCHMARKS.md`). The rule changes in #50 were checked the same way (0 new hits on the three speed repositories, 3 on the vulnerable apps, recall unchanged at 11 of 25).

## 4. Test layers

| Layer | In dewtrap | Gap found in this review |
|---|---|---|
| Unit and rule examples | yes | Examples are checked against the pattern but not against the scope: a rule's `bad` line is never run through a file of the kind its scope names. The property tests cover it indirectly. |
| End to end, hostile repositories | `tests/cli.rs`, `tests/hostile.rs` | Time limits existed, but no input grew two dimensions at once (lines and hunks). Added in #45. Memory was measured for files on disk, not for blobs from git. Added in #44. |
| Golden snapshots | text, Markdown, JSON, SARIF | The SARIF schema test does not enforce `format: uri-reference` (#49 adds a direct test). |
| Property tests | scan, fingerprints, diff parsing | No metamorphic test across modes: a file that is entirely new should give the same findings in `--staged`, `--diff` and a directory scan. The rename and stage-name bugs would have failed it. |
| Fuzzing | `parse_diff`, `scan`, nightly | No target for `.dewtrap.toml` parsing, suppression parsing or the report escapers, and the fuzz crate is not built on pull requests, so it can break unnoticed until night. |
| Mutation testing | weekly [cargo-mutants](https://mutants.rs/) on `scan.rs` and `git.rs` | `config.rs`, `suppress.rs` and `report.rs` hold security decisions and are not mutated. |
| Coverage gate | 95% lines | fine |
| Differential | benchmarks against Semgrep, detect-secrets, zizmor | Manual. A scheduled job that fails on a drop in recall would turn it into a regression test. |
| Benchmark regression | by hand, per pull request | A CI job that scans a pinned LangChain checkout and fails over a time budget would enforce lesson L16. |

## 5. Supply chain and hostile input

- [SLSA](https://slsa.dev/spec/v1.0/levels) build levels: provenance exists (1), a hosted platform signs it (2), builds are isolated from each other and from the signing key (3). dewtrap's release workflow builds on GitHub-hosted runners and attaches signed [artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds), which a user checks with `gh attestation verify <file> -R yairlavy/dewtrap`.
- Gap: `install.sh` and `install.ps1` check only the SHA-256 file that sits next to the archive, so both come from the same place. Verifying the attestation when `gh` is present would tie the binary to the workflow that built it.
- Gap: the Action's default `version: latest`, and its fallback `cargo install --git`, install whatever is newest, even when the Action itself is pinned to a commit. Building from `github.action_path` (the pinned checkout) in the fallback, and defaulting the binary version to the Action's own version, would make a pin mean something. This changes defaults, so it is left for the owner.
- A commit pinned by SHA is only as stable as the ref it sits on: #48 moves the toolchain action's pin to its `master` branch after its `stable` branch was rebuilt.
- [GitHub's SARIF notes](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning): paths are read relative to the repository root and only the first 5,000 results of a run are shown. A scan started from a sub-directory (`working-directory` in the Action) writes paths relative to that directory, which code scanning cannot place.

## 6. What to do next, in order

1. Merge #48, then the fixes #43 to #47, #49 and #50, then #51 and this document's pull request.
2. A metamorphic test across scan modes, and fuzz targets for config, suppressions and report escaping; build the fuzz crate on pull requests.
3. Known misses recorded per rule (`todo_bad`), starting with `github.head_ref`.
4. Decide: redaction by match; the Action's version default and fallback; a cap on findings per file (the code standards ask for one; today a 1 MiB file can yield about 100,000 findings).
5. `git cat-file --batch` instead of one process per changed file.
6. Attestation check in the installers.
7. New CICD rules from the zizmor list, each after a false-positive review.

## 7. Follow-up (16 December 2026)

The open items of sections 4 to 6 and the unverified candidates of the bug hunt were each checked first (a failing test or a reproduced command) and then fixed. Numbers were measured in the same shared container on that date.

| Item | Checked how | Result |
|---|---|---|
| Suppressions: hyphenated first word, lower-case ID, ID followed by a period | 5-line file on main: 3 findings that should be silenced, 1 silenced that should not | fixed, #56 |
| Column off by one | `y = [eval(x)]` reported column 5 | fixed for the four patterns with a leading character, #57 |
| Redaction by line prefix | a line that is an AWS key ID printed 12 of its 20 characters | redacted at the match, #57 |
| No cap on findings | 1 MiB of `eval(x)`: 131,000 findings, 42 MB of JSON | 1,000 per rule per file, with a warning, #60 |
| Pre-push hook silent without an upstream | hook run in a repository with no remote: exit 0, empty stderr | warns, #58 |
| UTF-16 without a BOM | same text with and without BOM: findings only with | decoded, #59 |
| SARIF `columnKind` | absent from the output | declared, #61 |
| `.dewtrapignore` in sub-directories ignored by git modes | directory scan 3 files, `--staged` 7 | read in every mode, from the base where there is one, #62 |
| Action: `latest` and the default-branch fallback defeat a pin; three scans; sub-directory SARIF paths | read in `action.yml`; steps run locally with a counting wrapper | own version by default, one scan (`--report`), root-relative paths, #63 |
| Scripts without an extension, `.vue`, `.svelte` | sample folder: 0 findings on main, 5 after | scoped by `#!` line and extension, #64 |
| Metamorphic test, fuzz targets | written; the test fails on the commit before #62 | added, #65 |
| CICD-004 and `github.head_ref` | 117 uses in 1,051 workflow files of 20 projects, none in shell | matched on shell-shaped lines only; 0 new hits on that corpus, #66 |

Two more bugs came out of the new property tests and were fixed with them in #65: a `reason="` without its closing quote swallowed `expires=`, so the suppression never ended; and `--format json` wrote C1 control characters, DEL and bidi overrides raw, because the serializer escapes only C0 controls. The fuzz crate had also stopped resolving with `--locked` without anything reporting it; it is now built on every pull request.

Still open: `todo_bad` per rule, `git cat-file --batch`, the attestation check in the installers, mutation testing for the three files named in section 4, and the cap counted after the baseline. The new fuzz targets were compiled but have not yet run (they need nightly Rust; the nightly workflow runs them).
