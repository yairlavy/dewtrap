//! Property-based tests: the diff parser and the scan engine must hold up on any input, and
//! findings must stay stable under edits that do not touch the flagged line.

use dewtrap::git::parse_diff;
use dewtrap::rules::{RULES, Scope};
use dewtrap::scan::{Engine, Finding, Source, fingerprint, from_bytes};
use proptest::prelude::*;
use std::sync::LazyLock;

static ENGINE: LazyLock<Engine> = LazyLock::new(Engine::new);

fn scan(path: &str, text: &str) -> Vec<Finding> {
    ENGINE.scan(&Source {
        path: path.into(),
        text: text.into(),
        added: None,
    })
}

/// (rule, line, fingerprint): what identifies a finding for these comparisons.
fn keys(findings: &[Finding]) -> Vec<(&'static str, usize, String)> {
    findings
        .iter()
        .map(|f| (f.rule_id, f.line, f.fingerprint.clone()))
        .collect()
}

fn path_for(scope: Scope) -> &'static str {
    match scope {
        Scope::Any => "notes.txt",
        Scope::Py | Scope::PyJs => "app.py",
        Scope::Js => "app.js",
        Scope::Workflow => ".github/workflows/ci.yml",
        Scope::C => "main.c",
        Scope::Script => "run.sh",
        Scope::Config => "k8s.yaml",
    }
}

/// One rule's `bad` example with a path the rule applies to: a line known to produce a finding.
fn bad_example() -> impl Strategy<Value = (&'static str, &'static str)> {
    let all: Vec<_> = RULES
        .iter()
        .flat_map(|r| r.bad.iter().map(move |b| (path_for(r.scope), *b)))
        .collect();
    prop::sample::select(all)
}

fn any_example_line() -> impl Strategy<Value = String> {
    let all: Vec<String> = RULES
        .iter()
        .flat_map(|r| r.bad.iter().chain(r.good.iter()))
        .flat_map(|e| e.lines())
        .map(String::from)
        .collect();
    prop::sample::select(all)
}

fn any_path() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec![
            "a.py",
            "a.ts",
            "a.mjs",
            ".github/workflows/x.yml",
            "src/a.cpp",
            "Dockerfile",
            "x/run.bash",
            "README.md",
            "",
            ".",
        ])
        .prop_map(String::from),
        any::<String>(),
    ]
}

/// Text that mixes rule examples with arbitrary lines, so many rules get to run.
fn soup() -> impl Strategy<Value = String> {
    let line = prop_oneof![3 => any_example_line(), 1 => "[^\n]{0,40}", 1 => any::<String>()];
    (
        prop::collection::vec(line, 0..12),
        prop::bool::ANY,
        prop::bool::ANY,
    )
        .prop_map(|(lines, crlf, trailing)| {
            let mut s = lines.join(if crlf { "\r\n" } else { "\n" });
            if trailing {
                s.push('\n');
            }
            s
        })
}

/// One file in a generated `git diff -U0`, and the added ranges `parse_diff` must return for it.
fn diff_file() -> impl Strategy<Value = (String, Vec<(usize, usize)>)> {
    // Body lines are hostile content: they may look like file or hunk headers once prefixed.
    let content = prop_oneof![
        4 => "[ -~]{0,30}",
        1 => "(\\+\\+|--) (a/|b/)?[a-z]{1,6}\\.py",
        1 => "@@ -[0-9]{1,3} \\+[0-9]{1,3} @@",
        1 => "diff --git a/x b/x",
    ];
    let hunk = (
        0..5usize,
        0..3usize,
        prop::collection::vec(content.clone(), 0..4),
        prop::collection::vec(content, 0..3),
        prop::bool::ANY,
    );
    (
        "[a-z]{1,8}\\.(py|js)",
        prop::bool::weighted(0.1),
        prop::collection::vec(hunk, 1..5),
    )
        .prop_map(|(path, deleted, hunks)| {
            let mut out = format!("diff --git a/{path} b/{path}\nindex 1234567..89abcde 100644\n");
            if deleted {
                out += &format!("--- a/{path}\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a\n-b\n");
                return (out, Vec::new());
            }
            out += &format!("--- a/{path}\n+++ b/{path}\n");
            let mut expected = Vec::new();
            let mut next = 1;
            for (gap, _, added, removed, no_newline) in hunks {
                if added.is_empty() && removed.is_empty() {
                    continue; // git never emits an empty hunk
                }
                let start = next + gap;
                let count = |n: usize| {
                    if n == 1 {
                        String::new()
                    } else {
                        format!(",{n}")
                    }
                };
                out += &format!(
                    "@@ -{start}{} +{start}{} @@ def f():\n",
                    count(removed.len()),
                    count(added.len())
                );
                for l in &removed {
                    out += &format!("-{l}\n");
                }
                for l in &added {
                    out += &format!("+{l}\n");
                }
                if no_newline {
                    out += "\\ No newline at end of file\n";
                }
                if !added.is_empty() {
                    expected.push((start, start + added.len() - 1));
                }
                next = start + added.len();
            }
            (out, expected)
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn parse_diff_never_panics(diff in any::<String>()) {
        parse_diff(&diff);
    }

    #[test]
    fn parse_diff_never_panics_on_diff_like_lines(lines in prop::collection::vec(prop_oneof![
        "\\+\\+\\+ (b/[a-z.]{0,6}|/dev/null|\"q\")",
        "--- a/[a-z]{0,4}",
        "@@ -[0-9]{0,3}(,[0-9]{0,3})? \\+[0-9]{0,20}(,[0-9]{0,20})? @@",
        (any::<usize>(), any::<usize>()).prop_map(|(s, c)| format!("@@ -1 +{s},{c} @@")),
        "[-+ \\\\@].{0,10}",
    ], 0..20)) {
        parse_diff(&lines.join("\n"));
    }

    #[test]
    fn parse_diff_finds_the_added_ranges(files in prop::collection::vec(diff_file(), 0..5)) {
        let diff: String = files.iter().map(|(d, _)| d.as_str()).collect();
        let want: Vec<(String, Vec<(usize, usize)>)> = files
            .iter()
            .filter(|(_, r)| !r.is_empty())
            .map(|(d, r)| {
                let path = d.lines().find_map(|l| l.strip_prefix("+++ b/")).unwrap();
                (path.to_string(), r.clone())
            })
            .collect();
        prop_assert_eq!(parse_diff(&diff), want, "diff:\n{}", diff);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn scan_never_panics_and_is_deterministic(path in any_path(), text in soup()) {
        let first = format!("{:?}", scan(&path, &text));
        prop_assert_eq!(first, format!("{:?}", scan(&path, &text)));
    }

    #[test]
    fn scan_never_panics_on_arbitrary_text(path in any_path(), text in any::<String>()) {
        scan(&path, &text);
    }

    #[test]
    fn scan_never_panics_on_arbitrary_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..512),
        added in prop::option::of(prop::collection::vec((any::<usize>(), any::<usize>()), 0..4)),
    ) {
        if let Some(src) = from_bytes("a.py".into(), &bytes, added) {
            ENGINE.scan(&src);
        }
    }

    #[test]
    fn findings_survive_lines_inserted_above(
        (path, bad) in bad_example(),
        above in prop::collection::vec(soup(), 1..4),
    ) {
        let before = keys(&scan(path, bad));
        prop_assert!(!before.is_empty(), "{path}: {bad}");
        let prefix = above.join("\n") + "\n";
        let shift = prefix.lines().count();
        let after: Vec<_> = keys(&scan(path, &format!("{prefix}{bad}")))
            .into_iter()
            .filter(|k| k.1 > shift)
            .map(|(id, line, fp)| (id, line - shift, fp))
            .collect();
        prop_assert_eq!(after, before);
    }

    #[test]
    fn fingerprint_ignores_whitespace_changes(
        words in prop::collection::vec("[!-~]{1,8}", 1..8),
        gaps in prop::collection::vec("[ \t]{1,3}", 9),
        lead in "[ \t]{0,4}",
        trail in "[ \t]{0,4}",
    ) {
        let reflowed: String = words
            .iter()
            .zip(&gaps)
            .map(|(w, g)| format!("{w}{g}"))
            .collect();
        prop_assert_eq!(
            fingerprint("X-001", "a.py", &words.join(" ")),
            fingerprint("X-001", "a.py", &format!("{lead}{}{trail}", reflowed.trim_end()))
        );
    }

    #[test]
    fn indenting_a_finding_keeps_its_fingerprint(
        (path, bad) in bad_example(),
        lead in "[ \t]{1,4}",
        trail in "[ \t]{1,4}",
    ) {
        let before = scan(path, bad);
        let moved: String = bad.lines().map(|l| format!("{lead}{l}{trail}\n")).collect();
        // Rules anchored at column 0 may stop matching; any finding that remains keeps its fingerprint.
        for f in scan(path, &moved) {
            let same = before.iter().find(|b| b.rule_id == f.rule_id && b.line == f.line);
            if let Some(b) = same {
                prop_assert_eq!(&b.fingerprint, &f.fingerprint);
            }
        }
    }

    #[test]
    fn appending_comments_or_blank_lines_keeps_findings(
        (path, bad) in bad_example(),
        comment in "[ -~]{0,40}",
        blanks in 0..3usize,
    ) {
        let before = keys(&scan(path, bad));
        let mark = if matches!(path, "app.js" | "main.c") { "//" } else { "#" };
        let text = format!("{bad}\n{mark} {comment}{}", "\n".repeat(blanks));
        let after = keys(&scan(path, &text));
        for k in &before {
            prop_assert!(after.contains(k), "lost {:?} after appending to {:?}", k, bad);
        }
    }

    #[test]
    fn crlf_line_endings_find_the_same(path in any_path(), text in soup()) {
        let lf = text.replace("\r\n", "\n");
        prop_assert_eq!(keys(&scan(&path, &lf)), keys(&scan(&path, &lf.replace('\n', "\r\n"))));
    }
}
