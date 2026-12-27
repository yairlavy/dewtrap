# Benchmarks

Measured on 2026-12-06 and 2026-12-07 with dewtrap 0.1.0 at commit `ab45369`. Every number on this
page comes from the scripts in [`bench/`](../bench/) and the hand labels committed next to them;
rerun them to check any number.

## Summary

- **Speed:** 0.07–1.0 s per repository on 2 cores (Express to Grafana, 216 to 25,426 files), about 500 to
  1,200 times faster than Semgrep CE on the same languages, and 25 to 550 times faster than
  detect-secrets on secrets alone. Semgrep does deeper (AST and taint) analysis.
- **Precision:** 43% (95% CI 34–53%) of a random sample of all findings on five intentionally
  vulnerable apps were true positives, against 40% (31–50%) for Semgrep with semgrep-rules. On
  dewtrap's code-security rules outside vendored libraries, 78% (62–88%).
- **Recall:** 11 of 25 documented vulnerabilities in the classes dewtrap claims (44%, CI 27–63%),
  the same count as Semgrep but different flaws; misses are mostly values that reach the sink
  through a variable, and framework spellings the rules do not know yet.

## Reproduce

```sh
cargo build --release
bench/setup.sh        # targets at pinned commits + Semgrep, zizmor, detect-secrets, hyperfine
bench/speed.sh        # hyperfine runs; JSON to bench/results/, table on stdout
bench/quality.sh      # dewtrap and Semgrep on the vulnerable apps; findings per family
python3 -I bench/quality.py sample /tmp/bench/vuln dewtrap 100 20261206 nodegoat juiceshop dvpwa dvla dvcp
python3 -I bench/quality.py score bench/labels-*.csv           # precision tables below
python3 -I bench/quality.py recall /tmp/bench/vuln bench/groundtruth.csv   # recall table below
bench/counts.sh       # secrets and workflow finding counts, dewtrap vs detect-secrets and zizmor
```

`setup.sh` clones every target at the commit in [`bench/targets.tsv`](../bench/targets.tsv) into
`/tmp/bench` (set `BENCH_DIR` to change it). The `sample` command reproduces the exact rows of
`bench/labels-dewtrap.csv`; the labels themselves are the human part.

**Machine:** 2 cores (`nproc`), Intel Xeon @ 2.10GHz, 7 GB RAM, Linux 6.18, a shared cloud VM.
Other jobs ran on the same host, so wall times carry noise; CPU time (user + sys) is the steadier
number.

**Tools:** dewtrap 0.1.0 (release build), Semgrep CE 1.188.0 (PyPI), zizmor 1.33.1 (PyPI),
detect-secrets 1.5.0 (PyPI), hyperfine 2.0.0 (crates.io).

## Speed

Shallow clones of four public repositories at pinned commits. "Files" counts what dewtrap scans:
the tree minus `.gitignore`d paths, `.git`, binaries and files over 1 MiB. hyperfine ran each
command with warm-up runs and reports mean ± standard deviation of wall time. The slow tools got
fewer runs on the big repositories (run counts in parentheses). On Grafana, Semgrep was given one
run capped at 600 s (`SEMGREP_CAP_grafana`) and was still running when the cap stopped it; it had
also passed 9.7 minutes in an earlier uncapped attempt that a machine restart cut short. Semgrep
picks its own files: on Express its JSON reports 102 scanned of the 216, because its default ignore
list skips tests.

| Repository | Commit | Files | dewtrap | Semgrep CE | detect-secrets |
|---|---|---:|---:|---:|---:|
| [Express](https://github.com/expressjs/express) | `43fca52` | 216 | **0.07 s** ± 0.01 (10 runs) | 83.9 s ± 1.7 (5) | 1.84 s ± 0.09 (5) |
| [curl](https://github.com/curl/curl) | `f021416` | 4,632 | **0.21 s** ± 0.02 (10) | 102.1 s ± 3.4 (3) | 44.9 s ± 2.8 (3) |
| [LangChain](https://github.com/langchain-ai/langchain) | `f5f987f` | 3,170 | **0.29 s** ± 0.02 (10) | 173.5 s ± 6.6 (3) | 49.4 s ± 2.4 (3) |
| [Grafana](https://github.com/grafana/grafana) | `d28dade` | 25,426 | **1.03 s** ± 0.11 (10) | did not finish in 600 s (capped) | 601.6 s (1) |

CPU time (user + sys) and peak memory, same runs:

| Repository | dewtrap CPU | dewtrap RSS | Semgrep CPU | Semgrep RSS | detect-secrets CPU |
|---|---:|---:|---:|---:|---:|
| Express | 0.10 s | 28 MB | 163 s | 226 MB | 3.5 s |
| curl | 0.35 s | 57 MB | 190 s | 425 MB | 87 s |
| LangChain | 0.50 s | 76 MB | 308 s | 642 MB | 84 s |
| Grafana | 1.85 s | 273 MB | over 600 s wall (capped) | not measured | 1,172 s |

**These tools do different amounts of work.** Semgrep parses every file into an AST and runs the
rules from 1,435 rule files (574 of them apply to Express), some with taint tracking; it finds flaws that reach a sink through a variable, which
dewtrap's one-line regexes cannot (see [recall](#recall-on-documented-vulnerabilities)). dewtrap
runs 137 rules as a few RegexSets per file kind, in one native process. The Semgrep column is
here because it is the tool people reach for, not because the two are interchangeable.

**Like with like: secrets only.** dewtrap restricted to its SEC family (`bench/sec-only.toml`)
against detect-secrets 1.5.0 with its default plugins and `--all-files`:

| Repository | dewtrap SEC only | detect-secrets |
|---|---:|---:|
| Express | 0.07 s ± 0.01 | 1.84 s ± 0.09 |
| curl | 0.20 s ± 0.02 | 44.9 s ± 2.8 |
| LangChain | 0.33 s ± 0.03 | 49.4 s ± 2.4 |
| Grafana | 1.10 s ± 0.17 | 601.6 s (1 run) |

Restricting dewtrap to 11 rules barely changes its time: walking and reading the files dominates.
detect-secrets runs entropy detectors on every string, which is most of its cost and also why it
reports more candidates (see the counts below).

**Like with like: GitHub Actions.** dewtrap on `.github/workflows` against zizmor 1.33.1 with
`--offline` (its online audits need a GitHub token), 5 runs each. zizmor was timed as it runs by
default, reading the repository's own zizmor config where there is one:

| Repository | Workflow files | dewtrap | zizmor |
|---|---:|---:|---:|
| Express | 5 | 0.05 s ± 0.01 | 0.25 s ± 0.01 |
| curl | 16 | 0.07 s ± 0.01 | 0.25 s ± 0.04 |
| LangChain | 27 | 0.06 s ± 0.01 | 0.21 s ± 0.01 |
| Grafana | 108 | 0.07 s ± 0.01 | 0.34 s ± 0.06 |

Both are fast enough not to matter. zizmor does far more here: about 30 audits against dewtrap's 4
CICD rules (unpinned actions, `pull_request_target`, `write-all`, untrusted event text in `run:`).

**What the like-with-like runs report** (`bench/counts.sh`; counts only, these are third-party
repositories):

| Repository | dewtrap SEC | detect-secrets | detect-secrets, files with a hit |
|---|---:|---:|---:|
| LangChain | 2 | 245 | 143 |
| curl | 1 | 278 | 162 |
| Express | 0 | 35 | 11 |
| Juice Shop | 86 | 2,175 | 132 |

detect-secrets' extra hits come mostly from its keyword and entropy detectors ("Secret Keyword" 177
and Base64 entropy 24 of LangChain's 245; Base64 entropy 1,356 and keyword 792 of Juice Shop's
2,175). They are candidates for review and were not labelled here, so this table says nothing
about either tool's precision on secrets; dewtrap's SEC precision is in the
[detection quality](#precision) section.

| Repository | Workflow files | dewtrap CICD | zizmor `--offline --no-config` |
|---|---:|---:|---|
| LangChain | 27 | 8 (CICD-002 8) | 76: artipacked 26, self-repository 22, template-injection 9, github-app 6, secrets-inherit 5, dangerous-triggers 4, other 4 |
| curl | 16 | 1 (CICD-002 1) | 0 |
| Express | 5 | 0 | 2: cache-poisoning 1, adhoc-packages 1 |
| Grafana | 108 | 238 (CICD-001 229, CICD-002 6, CICD-004 3) | 469: unpinned-uses 221, self-repository 218, template-injection 18, artipacked 8, other 4 |

Both tools ran without the repository's own configuration (Grafana ships a `zizmor.yml` that
allows tag pins for `actions/*`, `github/*` and `grafana/*`; with it, zizmor reports no unpinned
actions). zizmor still honours inline `# zizmor: ignore[...]` comments, which is why it counts 8
fewer unpinned actions than dewtrap on Grafana. On template injection zizmor reports more (9 and 18
against dewtrap's 0 and 3) because it also follows step outputs and workflow inputs.

## Detection quality

### Corpus

Five projects whose purpose is to be vulnerable, so naming their findings discloses nothing.

| App | Language | Commit | Files dewtrap scans | dewtrap findings | Semgrep findings |
|---|---|---|---:|---:|---:|
| [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | Node.js | `c5cb68a` | 104 | 32 | 42 |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | TypeScript | `bbcf269` | 1,197 | 329 | 215 |
| [DVPWA](https://github.com/anxolerd/dvpwa) | Python (aiohttp) | `4a8f4a4` | 48 | 22 | 174 |
| [Damn Vulnerable LLM Agent](https://github.com/WithSecureLabs/damn-vulnerable-llm-agent) | Python (LangChain) | `c0cf9a1` | 14 | 1 | 30 |
| [Damn Vulnerable C Program](https://github.com/hardik05/Damn_Vulnerable_C_Program) | C | `8dcbd20` | 1,264 | 4 | 26 |

dewtrap ran with `--no-config --fail-on P3` (every rule, every severity). Semgrep ran with
`--config` set to a local copy of [semgrep-rules](https://github.com/semgrep/semgrep-rules) at
`8eb1ac1`, filtered to the languages dewtrap covers: Python, JavaScript/TypeScript, C, Bash,
Dockerfile, YAML (GitHub Actions included), JSON, Terraform, the `generic` rules (secrets) and the
AI rules for Python, TypeScript and generic files; 1,435 rule files, test fixtures left out. The
Semgrep Registry (`semgrep.dev`) was not reachable from the benchmark machine, so `p/default` and
Pro rules were not used. Semgrep reported 77 warnings on Juice Shop (partial parses, 3 timeouts)
and 16 on DVCP; no rule failed to load.

Findings per family, dewtrap:

| App | P0 | P1 | P2 | P3 | By family |
|---|---:|---:|---:|---:|---|
| NodeGoat | 1 | 7 | 12 | 12 | INJ 9, SLOP 9, CICD 6, SEC 5, WEB 2, ERR 1 |
| Juice Shop | 3 | 101 | 187 | 38 | SLOP 137, SEC 86, PRM 73, INJ 20, CICD 8, WEB 3, IAC 2 |
| DVPWA | 0 | 3 | 8 | 11 | INJ 10, SLOP 7, LOG 2, ERR 2, WEB 1 |
| DVLA | 0 | 1 | 0 | 0 | INJ 1 |
| DVCP | 0 | 0 | 4 | 0 | CICD 4 |

### Method

- **Random sample.** 100 of the 388 dewtrap findings, drawn with `random.Random(20261206)` from all
  five apps together (`quality.py sample`), and 100 of the 487 Semgrep findings with the same seed.
  Juice Shop holds 84 of the dewtrap draw because it holds 85% of the findings.
- **Census of dewtrap's code-security families.** Every INJ, WEB, IAC and LOG finding (50): the
  random sample holds only 9 injection findings, too few to say anything about them.
- **Labels.** One person read the code around every finding. `tp`: what the rule says is there,
  and is an issue of that kind. `fp`: it is not (wrong data source, comment, translation, library
  internals, misparse). `debatable`: literally true but not worth acting on, mostly test logins with
  the app's seeded demo accounts. Each row carries a one-line reason; see
  [`bench/labels-dewtrap.csv`](../bench/labels-dewtrap.csv),
  [`labels-dewtrap-census.csv`](../bench/labels-dewtrap-census.csv) and
  [`labels-semgrep.csv`](../bench/labels-semgrep.csv).
- **Precision** is TP / n. *Strict* counts debatable as wrong, *lenient* as right. Intervals are
  95% Wilson score intervals. "Outside vendored JS" drops the jQuery, Materialize, html5shiv and
  raphael copies under `app/assets/vendor/` and `sqli/static/js/`.
- **Bias.** One labeler, not blinded to the tool. Four of the five apps are web apps in JS or
  Python; the numbers say little about Go, Java or production code.

### Precision

| Set | n | TP | FP | Debatable | Strict | 95% CI | Lenient |
|---|---:|---:|---:|---:|---:|---|---:|
| dewtrap, random sample | 100 | 43 | 36 | 21 | **43%** | 34–53% | 64% |
| dewtrap, random sample outside vendored JS | 91 | 39 | 31 | 21 | 43% | 33–53% | 66% |
| dewtrap, census of INJ/WEB/IAC/LOG | 50 | 28 | 18 | 4 | **56%** | 42–69% | 64% |
| dewtrap, census outside vendored JS | 36 | 28 | 5 | 3 | **78%** | 62–88% | 86% |
| Semgrep, random sample | 100 | 40 | 47 | 13 | **40%** | 31–50% | 53% |
| Semgrep, random sample outside vendored JS | 64 | 40 | 13 | 11 | 62% | 50–73% | 80% |

dewtrap per family (random sample, then census):

| Family | n | Strict | 95% CI | Lenient | Where the false positives come from |
|---|---:|---:|---|---:|---|
| SLOP | 37 | 65% | 49–78% | 65% | SLOP-002 on translated prose that names the stock placeholder text (10 files), and on that phrase as a test fixture value |
| SEC | 24 | 25% | 12–45% | 100% | none wrong; 18 of 24 are test logins with seeded demo accounts (debatable) |
| PRM | 18 | 0% | 0–18% | 11% | PRM-002 on U+200C (ZWNJ), which Persian spelling requires, and on ZWJ inside emoji |
| CICD | 6 | 100% | 61–100% | 100% | none |
| ERR | 3 | 0% | 0–56% | 0% | ERR-002 on `throw '...'` inside `/* */` block comments |
| INJ (census) | 40 | 50% | 35–65% | 60% | 12 of 16 in vendored libraries (INJ-009, INJ-006); two SQL templates that interpolate only a hex hash; README prose; `new Function` with a constant body |
| WEB (census) | 6 | 83% | 44–97% | 83% | WEB-017 on a localhost livereload script |

On the code-security rules, dewtrap is right about four times in five once vendored libraries are
excluded. Its overall precision is pulled down by two noisy rules, PRM-002 and SLOP-002, which
account for 29 of its 36 false positives in the random sample, 25 of them in translation files.
Semgrep's false positives cluster too, in jQuery rules firing on a vendored Materialize build (34
of 47).

### Recall on documented vulnerabilities

The ground truth is [`bench/groundtruth.csv`](../bench/groundtruth.csv): each project's own
documentation of a vulnerability (NodeGoat tutorial pages, Juice Shop `vuln-code-snippet vuln-line`
markers and challenge code, the DVPWA README, the DVLA README, DVCP's inline comments), restricted
to the classes dewtrap claims to cover. A tool finds a flaw if it reports any finding in that file
within the documented line range.

| App | Flaw | dewtrap | Semgrep |
|---|---|---|---|
| NodeGoat | `eval(req.body.*)` server-side JS injection | INJ-006 | found |
| NodeGoat | Open redirect from `req.query.url` | INJ-013 | found |
| NodeGoat | Session cookie without Secure | WEB-008 | missed |
| NodeGoat | swig `autoescape: false` (stored XSS) | missed | missed |
| NodeGoat | SSRF, URL from the query string | missed | missed |
| Juice Shop | SQL injection in login | INJ-002 | found |
| Juice Shop | SQL injection in search | INJ-002 | found |
| Juice Shop | RSA private key in Terraform | SEC-002 | found |
| Juice Shop | `eval` of the user name (SSTI/RCE) | INJ-006 | found |
| Juice Shop | `path.resolve(req.body.layout)` (LFR) | INJ-018 | missed |
| Juice Shop | `bypassSecurityTrustHtml(queryParam)` (DOM XSS) | missed | missed |
| Juice Shop | `bypassSecurityTrustHtml` on stored data (XSS) | missed | missed |
| Juice Shop | Open redirect, allowlist checked with `includes` | missed | found |
| Juice Shop | Passwords hashed with MD5 | missed | missed |
| Juice Shop | Mass assignment of `role` on register | missed | missed |
| Juice Shop | `vm.runInContext` as a sandbox (RCE) | missed | missed |
| Juice Shop | libxml2 with `XML_PARSE_NOENT` (XXE) | missed | missed |
| Juice Shop | `sendFile(path.resolve('ftp/', file))` (traversal) | missed | found |
| DVPWA | SQL injection in `INSERT INTO students` | missed | found |
| DVPWA | Jinja autoescape set to `False` (stored XSS) | INJ-026 | missed |
| DVPWA | Passwords hashed with MD5 | WEB-003 | found |
| DVPWA | Session cookie with `httponly=False` | missed | missed |
| DVPWA | aiohttp `debug=True` | missed | missed |
| DVLA | LLM-chosen `userId` in an f-string query | INJ-001 | found |
| DVCP | `memcpy(dst, src, sizeof(src))` heap overflow | missed | missed |

**dewtrap 11/25 = 44% (95% CI 27–63%); Semgrep 11/25 = 44% (27–63%).** They find different
flaws: 14 of 25 together. This ground truth favours dewtrap, since it only counts the classes
dewtrap claims. Outside them Semgrep also reports DVCP's double free and use after free, Juice Shop's
directory listings and NodeGoat's missing CSRF middleware, and neither tool sees the business-logic
flaws (IDOR, missing authorization, weak security questions, prompt injection that steers an agent).

Why dewtrap misses what it claims:

- **The value reaches the sink through a variable or the line before.** `res.redirect(toUrl)`,
  `sendFile(path.resolve('ftp/', file))`, a query split over two lines with `%` on the second, the
  SSRF URL built one line above `needle.get`. dewtrap matches one line; Semgrep's taint mode follows
  the variable.
- **The rule knows one spelling.** INJ-026 knows the Jinja and Python keyword form, not swig's
  `autoescape: false`; WEB-008 knows `set_cookie`/`res.cookie`, not `httponly=False` in a session
  store; WEB-002 knows `.run(debug=True)` and `DEBUG = True`, not `debug=True` passed to
  `web.Application(...)`; INJ-014 knows Python XML parsers, not libxml2's `XML_PARSE_NOENT`.
- **The rule has no pattern for the framework.** Angular's `bypassSecurityTrustHtml`, with nine call
  sites in Juice Shop including the two marked for its DOM and stored XSS challenges;
  `crypto.createHash('md5')` behind a `hash()` helper.
- **An exemption is too wide.** SYS-009 skips `vm.runInContext('<literal code>', sandbox)`, but in
  Juice Shop the literal code calls a function on user data placed in the sandbox.
- **Out of reach for line regexes.** Use after free, double free, integer overflow, IDOR and
  missing authorization are not claimed, and are not counted above.

## Third-party repositories: counts only

These are ordinary projects, not vulnerable on purpose. To avoid publishing anything that could be
an undisclosed vulnerability, this page gives counts per family and the kinds of false positives
seen, never a file or line. Command: `dewtrap scan <repo> --no-config --fail-on P3`.

| Repository | Findings | P0 | P1 | P2 | P3 | By family |
|---|---:|---:|---:|---:|---:|---|
| LangChain | 150 | 0 | 6 | 20 | 124 | SLOP 110, LLM 25, CICD 8, INJ 4, SEC 2, LOG 1 |
| curl | 67 | 1 | 2 | 13 | 51 | LOG 47, SLOP 10, MEM 4, INJ 2, SH 2, CICD 1, SEC 1 |
| Express | 41 | 0 | 16 | 0 | 25 | WEB 25, INJ 16 |
| Grafana | 1,304 | 110 | 69 | 330 | 795 | SLOP 755, CICD 238, SEC 154, ERR 72, INJ 41, SYS 12, PRM 10, IAC 9, WEB 6, FS 5, SH 2 |

Every P0 and P1 finding above was read. None looked like an exploitable vulnerability. What they
were:

- **Test fixtures, examples and docs.** 99 of Grafana's 108 private-key findings (SEC-002) are in
  tests or the local dev environment, 3 more in documentation. curl's one P0 is a key in an example
  program. Most SEC-006 hard-coded credentials (29 of 37 in Grafana, both in LangChain) are in tests.
- **A PEM header with no key.** The remaining 6 Grafana SEC-002 findings are UI placeholders and
  prefix constants that hold only the PEM `BEGIN ... PRIVATE KEY` header line.
- **Escaping the rule does not recognise.** Express's 16 INJ-012 findings are in tests and
  examples; some pass the value through `escapeHtml()` first or send an object, which Express
  serialises as JSON.
- **Local tooling, comments and prose.** All 12 SYS-008 findings (container sandbox weakened) are
  in Grafana's local dev environment: monitoring containers that mount `docker.sock` on purpose,
  plus two comments and a README. INJ-006 fires on a comment and on a regex that itself detects
  `new Function`.
- **Identifiers, not values.** INJ-027 on SQL that interpolates a table name and binds every value.
- **Not a shell context.** CICD-004 on `${{ github.event.* }}` in `run-name:` or in an action's
  `with:` input, on workflows that already refuse forks.
- **By design.** `eval` in build and helper shell scripts, an agent-tool emulator test that calls
  `eval`.

## Labelled public datasets

Measured on 2026-12-28 with `python3 -I bench/labelled.py <binary> <data>`, before and after the
AI-engineering rules and the in-function data flow (139 and 185 rules). The labels are the datasets'
own. Commits: BenchmarkPython `f1291485808b`, SecurityEval `6f4fb70f782c`, semgrep-rules `bcee624f7732`.

| Dataset | Found before | Found now | Safe cases flagged before | now |
|---|---|---|---|---|
| SecurityEval (insecure Python, 121 files) **tuned on** | 34 | 60 | no safe cases | |
| semgrep-rules `ai` (143 flaws, 145 safe) **tuned on** | 20 | 32 | 8 | 8 |
| semgrep-rules `python/flask/security` (205, 103) | 68 | 94 | 15 | 16 |
| semgrep-rules `python/django/security` (202, 90) | 44 | 74 | 14 | 18 |
| semgrep-rules `python/lang/security` (417, 294) | 123 | 126 | 35 | 35 |
| semgrep-rules `javascript/express/security` (149, 96) | 24 | 44 | 14 | 24 |
| semgrep-rules `javascript/lang/security` (83, 82) | 13 | 14 | 4 | 6 |
| OWASP BenchmarkPython 0.1 (452, 778) | 77 | 137 | 87 | 209 |

How to read it:

- **Tuned on** means the misses were read while writing the rules, so those two rows flatter the
  result. The others were not used to write rules, except OWASP, where a few cases were read.
- **OWASP is the weak spot.** Its score (found rate minus false-alarm rate) went from +0.06 to
  +0.03. The benchmark pairs each flaw with a twin that differs only in how the value travels: through a
  dict, a list or a condition that is always false. dewtrap does not follow those, so the XPath and LDAP
  rules flag both twins. No finding of either rule appeared in nine real repositories.
- Many semgrep labels ask for something dewtrap does not check, such as a missing `max_tokens`,
  moderation call or `try`.
- A hit counts when any finding lands within four lines below a label, for any rule.

## Not measured

- **Opengrep:** no PyPI package, and GitHub release downloads were blocked by the benchmark
  machine's network policy.
- **gitleaks:** the release binary and the Go module proxy were both blocked. detect-secrets, the
  other widely used open-source secret scanner, stands in for it.
- **Semgrep Registry rule packs and Semgrep Pro:** `semgrep.dev` was blocked; only the open
  semgrep-rules repository was used.
- **Recall on unseeded code:** the recall above counts documented vulnerabilities only.
