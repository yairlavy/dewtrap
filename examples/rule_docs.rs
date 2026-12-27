//! Writes the rule reference of the documentation site from `dewtrap::rules::RULES`, the only
//! source of truth for rules: one page per rule, a page of families, and one table of every rule.
//!
//!     cargo run --example rule_docs -- site/docs/rules
//!
//! A rule's page is `<OUT>/<ID>.md`, which the site serves at `rules/<ID>/`; SARIF `helpUri`
//! points there, and the test below keeps the two in step.

use anyhow::Context;
use dewtrap::rules::{RULES, Rule, Scope, Severity};
use std::fmt::Write as _;
use std::path::Path;

/// Families in rule IDs, with the title and one line shown on the families page.
const FAMILIES: &[(&str, &str, &str)] = &[
    (
        "SEC",
        "Secrets",
        "API keys, tokens, private keys and passwords committed to source.",
    ),
    (
        "INJ",
        "Injection",
        "SQL, shell, code, template and path injection, and unsafe deserialization.",
    ),
    (
        "WEB",
        "Web and configuration",
        "TLS, CORS, cookies, CSRF, JWT and framework settings that weaken a web app.",
    ),
    (
        "LLM",
        "LLM output and prompts",
        "Model output reaching eval, SQL or HTML, and untrusted text in system prompts.",
    ),
    (
        "RAG",
        "Retrieval, embeddings and caches",
        "Vector stores, chunking, embedding and cache keys that leak, poison or silently lose data.",
    ),
    (
        "AGT",
        "Agents and tools",
        "Agents given shell tools or running with permission checks turned off.",
    ),
    (
        "PRM",
        "Prompt and text hygiene",
        "Hidden Unicode that changes what a person or a model reads.",
    ),
    (
        "CICD",
        "GitHub Actions",
        "Unpinned actions, risky triggers, write-all tokens and script injection in workflows.",
    ),
    (
        "FS",
        "Files and permissions",
        "Temporary files, world-writable modes, TOCTOU and archive extraction.",
    ),
    (
        "SH",
        "Shell",
        "Shell scripts and Dockerfiles that download, evaluate or delete unsafely.",
    ),
    (
        "CRY",
        "Cryptography",
        "Fixed IVs, weak keys, homemade ciphers and unsafe comparisons.",
    ),
    (
        "SYS",
        "System hardening",
        "setuid bits, sandboxes, exploit mitigations and container privileges.",
    ),
    (
        "MEM",
        "C and C++ memory safety",
        "Unbounded copies, format strings and other memory bugs in C and C++.",
    ),
    (
        "SLOP",
        "AI slop and leftovers",
        "TODOs, placeholders, debugger statements and swallowed exceptions.",
    ),
    (
        "LOG",
        "Logging",
        "Logging that leaks secrets, loses tracebacks or lets input forge log lines.",
    ),
    (
        "ERR",
        "Error handling",
        "Errors swallowed, thrown as strings or sent to the client.",
    ),
    (
        "IAC",
        "Infrastructure as code",
        "Dockerfile, Kubernetes, Compose and Terraform settings that expose or over-privilege.",
    ),
    (
        "MCP",
        "MCP configuration",
        "How MCP servers are started and trusted.",
    ),
    (
        "DEP",
        "Supply chain",
        "Dependencies installed from unpinned URLs or registries without TLS.",
    ),
];

fn main() -> anyhow::Result<()> {
    let out = std::env::args_os()
        .nth(1)
        .context("usage: cargo run --example rule_docs -- OUT_DIR")?;
    write_docs(Path::new(&out))
}

/// Writes every page into `out`, creating it if needed.
fn write_docs(out: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(out).with_context(|| format!("cannot create {}", out.display()))?;
    let write = |name: &str, body: String| {
        let path = out.join(name);
        std::fs::write(&path, body).with_context(|| format!("cannot write {}", path.display()))
    };
    for rule in RULES {
        write(&format!("{}.md", rule.id), rule_page(rule))?;
    }
    write("index.md", families_page())?;
    write("all.md", all_rules_page())
}

fn family(rule: &Rule) -> &'static str {
    rule.id.split('-').next().unwrap_or_default()
}

/// Title and description of a family; an unknown one shows its prefix (a test keeps the list full).
fn family_info(prefix: &str) -> (&str, &'static str) {
    FAMILIES
        .iter()
        .find(|f| f.0 == prefix)
        .map_or((prefix, ""), |f| (f.1, f.2))
}

/// Families in the order their first rule appears in `RULES`.
fn families() -> Vec<&'static str> {
    let mut seen: Vec<&'static str> = Vec::new();
    for rule in RULES {
        if !seen.contains(&family(rule)) {
            seen.push(family(rule));
        }
    }
    seen
}

fn severity_text(s: Severity) -> &'static str {
    match s {
        Severity::P0 => "P0, critical: a live secret or a pattern that is exploitable as written",
        Severity::P1 => "P1, high: likely exploitable; fails a scan at the default threshold",
        Severity::P2 => "P2, medium: risky, but depends on context a regex cannot see",
        Severity::P3 => "P3, low: code quality and hardening",
    }
}

/// Which files the rule runs on, and the language used to highlight its examples.
fn scope_text(s: Scope) -> (&'static str, &'static str) {
    match s {
        Scope::Any => ("Every text file", "text"),
        Scope::Py => ("Python (`.py`, `.pyi`)", "python"),
        Scope::Js => (
            "JavaScript and TypeScript (`.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`)",
            "js",
        ),
        Scope::PyJs => ("Python, JavaScript and TypeScript", "text"),
        Scope::Workflow => (
            "GitHub Actions workflows (`.github/workflows/*.yml`)",
            "yaml",
        ),
        Scope::C => ("C and C++ sources and headers", "c"),
        Scope::Script => (
            "Shell scripts, shell startup files (`.envrc`, `.bashrc`) and Dockerfiles",
            "sh",
        ),
        Scope::Config => (
            "Config files: YAML, JSON, TOML, Terraform/HCL and `.env`",
            "text",
        ),
    }
}

/// Rule text as Markdown that renders literally: no emphasis, links, tables or raw HTML.
fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\r' => out.push(' '),
            // Python-Markdown's escapable characters, plus `|` from its tables extension.
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '+' | '-' | '.'
            | '!' | '|' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// Example lines in a fence they cannot close, with hidden characters shown as `\u{..}`.
fn fence(lines: &[&str], lang: &str) -> String {
    let body: Vec<String> = lines.iter().map(|l| visible(l)).collect();
    let longest = body
        .iter()
        .flat_map(|l| l.split(|c| c != '`'))
        .map(str::len)
        .max()
        .unwrap_or(0);
    let ticks = "`".repeat(longest.max(2) + 1);
    format!("{ticks}{lang}\n{}\n{ticks}\n", body.join("\n"))
}

/// Control, bidi, invisible and look-alike characters (what the PRM rules look for) as `\u{..}`.
fn visible(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\t' => c.to_string(),
            c if c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{115f}' | '\u{1160}'
                    | '\u{180e}' | '\u{3164}' | '\u{fe00}'..='\u{fe0e}' | '\u{ff21}'..='\u{ff5a}'
                    | '\u{ffa0}' | '\u{1d400}'..='\u{1d7ff}' | '\u{e0000}'..='\u{e01ef}') =>
            {
                format!("\\u{{{:x}}}", c as u32)
            }
            c => c.to_string(),
        })
        .collect()
}

fn rule_page(r: &Rule) -> String {
    let fam = family(r);
    let (fam_title, _) = family_info(fam);
    let (scope, lang) = scope_text(r.scope);
    let mut s = String::new();
    let _ = writeln!(s, "# {}: {}\n", r.id, md(r.message));
    let _ = writeln!(s, "| | |\n|---|---|");
    let _ = writeln!(s, "| Severity | {} |", severity_text(r.severity));
    let _ = writeln!(
        s,
        "| Family | [{fam}: {}](index.md#{}) |",
        md(fam_title),
        fam.to_ascii_lowercase()
    );
    let _ = writeln!(s, "| Applies to | {scope} |\n");
    let _ = writeln!(s, "## Why it matters\n\n{}\n", md(r.why));
    let _ = writeln!(s, "## How to fix\n\n{}\n", md(r.fix));
    let _ = writeln!(s, "## Flagged\n\n{}", fence(r.bad, lang));
    let _ = writeln!(s, "## Not flagged\n\n{}", fence(r.good, lang));
    let _ = writeln!(
        s,
        "## Silence or tune\n\n\
         Silence one line with `dewtrap:ignore {id} reason=\"...\"` in a comment on that line \
         ([suppressions](../usage.md#silencing-one-line)). Turn the rule off or change its \
         severity in `.dewtrap.toml` ([configuration](../usage.md#configuration)). \
         `dewtrap explain {id}` prints this page in the terminal.",
        id = r.id
    );
    s
}

fn families_page() -> String {
    let mut s = String::from("# Rules\n\n");
    let fams = families();
    let _ = writeln!(
        s,
        "dewtrap has {} rules in {} families. These pages are generated from \
         [`src/rules.rs`](https://github.com/yairlavy/dewtrap/blob/main/src/rules.rs), the same \
         data the binary uses, so they always match it. See also [every rule in one table](all.md).\n",
        RULES.len(),
        fams.len()
    );
    for fam in fams {
        let (title, blurb) = family_info(fam);
        let _ = writeln!(
            s,
            "## {fam}: {} {{ #{} }}\n\n{}\n",
            md(title),
            fam.to_ascii_lowercase(),
            md(blurb)
        );
        let _ = writeln!(s, "| Rule | Severity | Finds |\n|---|---|---|");
        for r in RULES.iter().filter(|r| family(r) == fam) {
            let _ = writeln!(
                s,
                "| [{id}]({id}.md) | {:?} | {} |",
                r.severity,
                md(r.message),
                id = r.id
            );
        }
        s.push('\n');
    }
    s
}

fn all_rules_page() -> String {
    let mut s = String::from("# All rules\n\n");
    let _ = writeln!(
        s,
        "Every rule, in the order `dewtrap rules` lists them. [Rules by family](index.md).\n"
    );
    let _ = writeln!(
        s,
        "| Rule | Severity | Applies to | Finds |\n|---|---|---|---|"
    );
    for r in RULES {
        let _ = writeln!(
            s,
            "| [{id}]({id}.md) | {:?} | {} | {} |",
            r.severity,
            scope_text(r.scope).0,
            md(r.message),
            id = r.id
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where the site is published; SARIF `helpUri` must start with it.
    const SITE: &str = "https://yairlavy.github.io/dewtrap/";

    #[test]
    fn writes_a_page_for_every_rule_at_its_sarif_help_uri() {
        let dir = std::env::temp_dir().join(format!("dewtrap-rule-docs-{}", std::process::id()));
        write_docs(&dir).unwrap();
        let sarif: serde_json::Value = serde_json::from_str(&dewtrap::report::sarif(&[])).unwrap();
        let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), RULES.len());
        for r in rules {
            let uri = r["helpUri"].as_str().unwrap();
            let id = uri
                .strip_prefix(SITE)
                .and_then(|p| p.strip_prefix("rules/"))
                .and_then(|p| p.strip_suffix('/'))
                .unwrap_or_else(|| panic!("unexpected helpUri {uri}"));
            assert_eq!(id, r["id"], "{uri}");
            assert!(dir.join(format!("{id}.md")).is_file(), "no page for {uri}");
        }

        let page = std::fs::read_to_string(dir.join("SEC-001.md")).unwrap();
        assert!(
            page.starts_with("# SEC-001: AWS access key ID in source\n"),
            "{page}"
        );
        assert!(page.contains("| Severity | P0, critical"), "{page}");
        assert!(page.contains("[SEC: Secrets](index.md#sec)"), "{page}");
        assert!(
            page.contains("## Flagged\n\n```text\naws_key = \"AKIA"),
            "{page}"
        );
        let index = std::fs::read_to_string(dir.join("index.md")).unwrap();
        let all = std::fs::read_to_string(dir.join("all.md")).unwrap();
        assert!(
            index.contains("## SEC: Secrets { #sec }") && index.contains("[SEC-001](SEC-001.md)")
        );
        assert_eq!(
            all.matches("](").count() - 1,
            RULES.len(),
            "one link per rule"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn every_family_has_a_title() {
        for fam in families() {
            assert!(FAMILIES.iter().any(|f| f.0 == fam), "add {fam} to FAMILIES");
        }
    }

    #[test]
    fn examples_cannot_close_their_fence_or_hide_characters() {
        let out = fence(&["a ``` b", "````", "x\u{202e}y\u{200b}\u{1b}"], "text");
        assert!(
            out.starts_with("`````text\n") && out.ends_with("\n`````\n"),
            "{out}"
        );
        assert!(out.contains("x\\u{202e}y\\u{200b}\\u{1b}"), "{out}");
        assert_eq!(fence(&["plain"], "py"), "```py\nplain\n```\n");
    }

    #[test]
    fn rule_text_renders_literally() {
        assert_eq!(
            md("*_KEY | <script> [x](y) a\\b"),
            "\\*\\_KEY \\| &lt;script&gt; \\[x\\]\\(y\\) a\\\\b"
        );
    }
}
