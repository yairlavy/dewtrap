//! The scan engine: one `RegexSet` pass per file finds which rules can match at all, then only those
//! rules run line by line. Files are scanned in parallel with rayon.

use crate::rules::{RULES, Rule, Severity};
use crate::suppress::{self, Day};
use rayon::prelude::*;
use regex::{Regex, RegexSet, RegexSetBuilder};
use serde::Serialize;
use std::sync::OnceLock;

/// Files larger than this are skipped: generated bundles and data dumps, not hand-written code.
pub const MAX_FILE_BYTES: usize = 1 << 20;

/// Most findings one rule reports in one file. A generated or hostile file that repeats one
/// pattern on every line gave about 100,000 findings per MiB, all held in memory and printed.
/// The cap is per rule, not per file, so filling a file with one finding cannot hide another
/// rule's; a warning on stderr names the file and the rule.
/// shortcut: findings past the cap are not reported even when a baseline hides the first 1,000;
/// count after the baseline if a legacy file ever needs it.
pub const MAX_FINDINGS_PER_RULE: usize = 1000;

/// One rule match on one line. Serialized as is into the JSON report.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// The rule's `FAMILY-NNN` ID.
    pub rule_id: &'static str,
    /// The rule's severity, after any `.dewtrap.toml` override.
    pub severity: Severity,
    /// Path as shown to the user: relative, `/`-separated.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// 1-based column of the match, in chars.
    pub column: usize,
    /// The rule's one-line title.
    pub message: &'static str,
    /// The trimmed line, cut to 160 chars; redacted for secret rules.
    pub snippet: String,
    /// The rule's fix advice.
    pub fix: &'static str,
    /// Stable ID for baselines; see [`fingerprint`].
    pub fingerprint: String,
    /// The commit that added the line, in `--history` mode only. Left out of JSON when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// The match inside `snippet` as (first char, char count), for the text report's caret.
    /// `None` when the snippet is redacted or the match lies past its end. Not serialized.
    #[serde(skip)]
    pub span: Option<(usize, usize)>,
    /// `dewtrap scan --fix` can rewrite this line; serialized only when true.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fixable: bool,
}

/// A file to scan. `added` holds the 1-based line ranges a diff added; `None` means every line.
pub struct Source {
    /// Path as shown in findings: relative, `/`-separated.
    pub path: String,
    /// Decoded file content.
    pub text: String,
    /// Inclusive 1-based line ranges to report on; `None` reports on every line.
    pub added: Option<Vec<(usize, usize)>>,
}

/// Compiled rules plus the per-kind prefilter sets. Build one and share it across files.
pub struct Engine {
    set: OnceLock<Sets>,
    /// One smaller set per file kind, built on first use so a one-file hook run compiles only one.
    groups: Vec<(Vec<usize>, OnceLock<Sets>)>,
    patterns: Vec<Regex>,
    unless: Vec<Option<Regex>>,
    /// Per rule, the capture group named `pre`: a character the pattern needs before the code
    /// it reports (`(?P<pre>^|[^.\w])eval`), which is not part of the finding's position.
    pre: Vec<Option<usize>>,
    today: Day,
    require_reason: bool,
}

impl Engine {
    /// Compiles every rule's line pattern; the prefilter sets are built later, on first use.
    ///
    /// # Panics
    ///
    /// If a built-in pattern does not compile, which the unit tests rule out.
    pub fn new() -> Self {
        let groups = [
            "a.py",
            "a.js",
            ".github/workflows/a.yml",
            "a.c",
            "a.sh",
            "a.yaml",
            "a.txt",
        ]
        .iter()
        .map(|p| (applicable(p), OnceLock::new()))
        .collect();
        #[allow(clippy::expect_used, reason = "cannot fail: built-in patterns, tested")]
        let compile = |p: &str| Regex::new(&ascii_boundaries(p)).expect("built-in rules compile");
        let patterns: Vec<Regex> = RULES.iter().map(|r| compile(r.pattern)).collect();
        let pre = patterns
            .iter()
            .map(|p| p.capture_names().position(|n| n == Some("pre")))
            .collect();
        let unless = RULES.iter().map(|r| r.unless.map(compile)).collect();
        Self {
            set: OnceLock::new(),
            groups,
            patterns,
            unless,
            pre,
            today: suppress::today(),
            require_reason: false,
        }
    }

    /// Make suppressions without `reason="..."` silence nothing.
    #[must_use]
    pub fn require_reason(mut self, yes: bool) -> Self {
        self.require_reason = yes;
        self
    }

    /// Scans files in parallel; findings come back sorted by file, line and rule, so the output
    /// does not depend on thread scheduling.
    pub fn scan_all(&self, sources: &[Source]) -> Vec<Finding> {
        let mut findings: Vec<Finding> =
            sources.par_iter().flat_map_iter(|s| self.scan(s)).collect();
        findings.sort_by(|a, b| (&a.file, a.line, a.rule_id).cmp(&(&b.file, b.line, b.rule_id)));
        findings
    }

    /// Scans one file, in line order.
    pub fn scan(&self, src: &Source) -> Vec<Finding> {
        let ids = applicable(&scope_path(&src.path, &src.text));
        // `^` and `$` in the prefilter must see the same lines as the loop below.
        // One search per character: a search for any of the three decodes every character.
        let split = OTHER_LINE_ENDS.iter().any(|&c| src.text.contains(c));
        let normalized = split.then(|| src.text.replace(OTHER_LINE_ENDS, "\n"));
        let text = normalized.as_deref().unwrap_or(&src.text);
        let candidates: Vec<usize> = match self.groups.iter().find(|(g, _)| *g == ids) {
            Some((g, sets)) => matching(sets.get_or_init(|| build_sets(g)), text),
            None => matching(
                self.set
                    .get_or_init(|| build_sets(&(0..RULES.len()).collect::<Vec<_>>())),
                text,
            )
            .into_iter()
            .filter(|i| ids.contains(i))
            .collect(),
        };
        if candidates.is_empty() {
            return Vec::new();
        }
        // Lines and ranges both go up, so one cursor finds each line's range: searching every
        // range for every line took a minute on a diff with 200,000 hunks.
        let sorted;
        let added = match &src.added {
            Some(ranges) if ranges.is_sorted() => Some(ranges.as_slice()),
            Some(ranges) => {
                sorted = {
                    let mut v = ranges.clone();
                    v.sort_unstable();
                    v
                };
                Some(sorted.as_slice())
            }
            None => None,
        };
        let mut next = 0; // the first range that does not end before the current line
        // The whole-file part of an autofix guard, asked once per rule, not once per finding.
        let mut fix_allowed: Vec<(&str, bool)> = Vec::new();
        let mut counts = vec![0; candidates.len()];
        let mut out = Vec::new();
        for (line_no, at, whole, line) in lines(&src.text, split) {
            if let Some(added) = added {
                while added.get(next).is_some_and(|r| r.1 < line_no) {
                    next += 1;
                }
                if added.get(next).is_none_or(|r| r.0 > line_no) {
                    continue;
                }
            }
            for (c, &i) in candidates.iter().enumerate() {
                let rule = &RULES[i];
                if counts[c] > MAX_FINDINGS_PER_RULE {
                    continue;
                }
                // The first match that is real, not only the first: a placeholder key must not hide a
                // live one after it, on a line that in minified code can be the whole file.
                let mut matches = self.patterns[i].find_iter(line);
                let Some(m) = matches.find(|m| rule.validate.is_none_or(|v| v(m.as_str()))) else {
                    continue;
                };
                if self.unless[i].as_ref().is_some_and(|u| u.is_match(line))
                    || suppress::suppressed(line, rule.id, self.today, self.require_reason)
                {
                    continue;
                }
                counts[c] += 1;
                if counts[c] > MAX_FINDINGS_PER_RULE {
                    eprintln!(
                        "dewtrap: warning: {}: more than {MAX_FINDINGS_PER_RULE} {} findings; the rest are not reported",
                        crate::report::printable(&src.path),
                        rule.id
                    );
                    continue;
                }
                // Where the reported code starts: after the `pre` group and any spaces, so the
                // column, the caret and the redaction all point at the same character.
                let start = self.pre[i]
                    .and_then(|g| self.patterns[i].captures_at(line, m.start())?.get(g))
                    .map_or(m.start(), |pre| pre.end());
                let start =
                    start + (line[start..m.end()].len() - line[start..m.end()].trim_start().len());
                let fix_allowed = match fix_allowed.iter().find(|(id, _)| *id == rule.id) {
                    Some(&(_, ok)) => ok,
                    None => {
                        let ok = crate::fix::file_allows(rule.id, &src.text);
                        fix_allowed.push((rule.id, ok));
                        ok
                    }
                };
                out.push(Finding {
                    rule_id: rule.id,
                    severity: rule.severity,
                    file: src.path.clone(),
                    line: line_no,
                    column: whole[..at + start].chars().count() + 1,
                    message: rule.message,
                    snippet: snippet(rule, line, start),
                    fix: rule.fix,
                    fingerprint: fingerprint(rule.id, &src.path, line),
                    commit: None,
                    span: span(rule, line, start, m.end()),
                    // A fix rewrites whole `\n` lines, so part of one is left to a person.
                    fixable: fix_allowed
                        && line.len() == whole.len()
                        && crate::fix::rewrite(rule.id, line).is_some(),
                });
            }
        }
        redact_secret_lines(&mut out);
        out
    }
}

/// What ends a line for the languages scanned, besides `\n`: Python and old Mac files use a bare
/// `\r`, JavaScript also U+2028 and U+2029. An editor shows a new line there; matched as one line,
/// `# dewtrap:ignore\reval(x)` silenced the whole rest of the file.
const OTHER_LINE_ENDS: [char; 3] = ['\r', '\u{2028}', '\u{2029}'];

/// The lines of `text` as (number, byte offset in the `\n` line, the `\n` line, the line).
/// Numbers count `\n` only, as git and code scanning do. `split`: also end lines at
/// [`OTHER_LINE_ENDS`].
fn lines(text: &str, split: bool) -> impl Iterator<Item = (usize, usize, &str, &str)> {
    text.lines().enumerate().flat_map(move |(n, whole)| {
        let mut rest = Some(whole);
        std::iter::from_fn(move || {
            let line = rest.take()?;
            let at = whole.len() - line.len();
            if split && let Some((line, after)) = line.split_once(OTHER_LINE_ENDS) {
                rest = Some(after);
                return Some((n + 1, at, whole, line));
            }
            Some((n + 1, at, whole, line))
        })
    })
}

/// A line that holds a secret is redacted in every finding on it, not only in the secret rule's
/// own: `get(url, verify=False, headers={"Authorization": "Bearer ghp_..."})` is also a WEB-001
/// finding, and its snippet printed the token in every report. `findings` are in line order.
fn redact_secret_lines(findings: &mut [Finding]) {
    let secret = |f: &Finding| RULES.iter().any(|r| r.id == f.rule_id && r.is_secret());
    for line in findings.chunk_by_mut(|a, b| a.line == b.line) {
        // The shortest one: it stops before the first secret on the line.
        let redacted = line.iter().filter(|f| secret(f)).map(|f| &f.snippet);
        if let Some(redacted) = redacted.min_by_key(|s| s.len()).cloned() {
            for f in line {
                f.snippet.clone_from(&redacted);
                f.span = None;
            }
        }
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

/// The set runs over whole files, so `^`/`$` must mean line start/end, as they do per line.
/// Rule indices paired with one `RegexSet` over those rules.
type Sets = Vec<(Vec<usize>, RegexSet)>;

/// Patterns per `RegexSet`. One set over ~60 patterns outgrows the lazy DFA's cache and falls back
/// to a much slower engine (LangChain went from 0.3s to 1.9s), so each kind gets a few small sets.
const RULES_PER_SET: usize = 24;

fn build_sets(ids: &[usize]) -> Sets {
    ids.chunks(RULES_PER_SET)
        .map(|chunk| {
            #[allow(clippy::expect_used, reason = "cannot fail: built-in patterns, tested")]
            let set = RegexSetBuilder::new(chunk.iter().map(|&i| multiline(RULES[i].pattern)))
                .dfa_size_limit(64 << 20)
                .build()
                .expect("built-in rules compile");
            (chunk.to_vec(), set)
        })
        .collect()
}

/// Indices of the rules whose pattern occurs somewhere in `text`, ascending.
fn matching(sets: &Sets, text: &str) -> Vec<usize> {
    sets.iter()
        .flat_map(|(ids, set)| set.matches(text).into_iter().map(|j| ids[j]))
        .collect()
}

/// Indices of the rules whose scope covers `path`.
fn applicable(path: &str) -> Vec<usize> {
    (0..RULES.len())
        .filter(|&i| RULES[i].scope.applies(path))
        .collect()
}

/// The path whose name picks the rules: the file's own, or, for a script whose name has no
/// extension (`bin/deploy`, `.husky/pre-commit`), the name plus the extension its `#!` line
/// stands for. Without it such a script got only the rules for every file. An extension is only
/// ever added, so a `#!` line cannot take rules away.
fn scope_path<'a>(path: &'a str, text: &str) -> std::borrow::Cow<'a, str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let shebang = text.lines().next().and_then(|l| l.strip_prefix("#!"));
    let Some(shebang) = shebang.filter(|_| !name.contains('.')) else {
        return path.into();
    };
    // `#!/usr/bin/env -S python3 -u`, `#!/bin/bash -e`, `#! /usr/bin/python3.12`
    let mut words = shebang
        .split_whitespace()
        .map(|w| w.rsplit('/').next().unwrap_or(w));
    let interpreter = match words.next() {
        Some("env") => words.find(|w| !w.starts_with('-') && !w.contains('=')),
        other => other,
    };
    let interpreter = interpreter
        .unwrap_or_default()
        .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let ext = match interpreter {
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" => "sh",
        "python" | "pypy" => "py",
        "node" | "nodejs" | "deno" | "bun" | "ts-node" | "tsx" => "js",
        _ => return path.into(),
    };
    format!("{path}.{ext}").into()
}

fn multiline(pattern: &str) -> String {
    format!("(?m:{})", ascii_boundaries(pattern))
}

/// Unicode `\b` keeps the regex crate off its fast DFA for any non-ASCII text; code identifiers
/// are ASCII, so an ASCII word boundary finds the same matches much faster.
fn ascii_boundaries(pattern: &str) -> String {
    pattern.replace(r"\b", r"(?-u:\b)")
}

/// Where the match `start..end` (byte offsets in `line`) sits in [`snippet`]'s trimmed text.
fn span(rule: &Rule, line: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    if rule.is_secret() {
        return None;
    }
    let indent = line.len() - line.trim_start().len();
    let first = line[indent.min(start)..start].chars().count();
    let len = line[start..end].chars().count().max(1);
    (first < SNIPPET_CHARS).then(|| (first, len.min(SNIPPET_CHARS - first)))
}

/// Longest snippet kept, in chars.
const SNIPPET_CHARS: usize = 160;

/// The trimmed line, cut to `SNIPPET_CHARS`. For a secret rule: at most `LOCATOR_CHARS` of the
/// text before the match at byte `start`, and nothing of the match or after it. Cutting by
/// position in the line instead printed the first 12 characters of a key that starts its line.
fn snippet(rule: &Rule, line: &str, start: usize) -> String {
    if rule.is_secret() {
        let before: String = line[..start]
            .trim_start()
            .chars()
            .take(LOCATOR_CHARS)
            .collect();
        return format!("{before}… (redacted)");
    }
    line.trim().chars().take(SNIPPET_CHARS).collect()
}

/// Longest part of a line shown before a redacted secret, in chars.
const LOCATOR_CHARS: usize = 12;

/// Stable across runs, versions and line moves: rule, path and the line's own text, whitespace collapsed.
pub fn fingerprint(rule_id: &str, path: &str, line: &str) -> String {
    let normalized: Vec<&str> = line.split_whitespace().collect();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a 64
    for b in rule_id
        .bytes()
        .chain([0])
        .chain(path.bytes())
        .chain([0])
        .chain(normalized.join(" ").bytes())
    {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Reads a file for scanning; `None` for binary, oversized or unreadable files (the last two
/// with a warning on stderr).
pub fn load(path: &std::path::Path, display: String) -> Option<Source> {
    use std::io::Read;
    // Never read past the cap: a huge or sparse file would otherwise be loaded whole into memory.
    let mut bytes = Vec::new();
    if let Err(e) = std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE_BYTES as u64 + 1).read_to_end(&mut bytes))
    {
        warn_not_scanned(&display, &e.to_string());
        return None;
    }
    if bytes.len() > MAX_FILE_BYTES {
        warn_not_scanned(&display, "larger than 1 MiB");
        return None;
    }
    from_bytes(display, &bytes, None)
}

/// Says on stderr that a file was left out, so a skipped file never reads as a clean one.
/// Binary files are skipped by design and not reported.
pub fn warn_not_scanned(path: &str, why: &str) {
    eprintln!(
        "dewtrap: warning: not scanned: {}: {}",
        crate::report::printable(path),
        crate::report::printable(why)
    );
}

/// Decodes file bytes for scanning (UTF-8, UTF-8 with BOM, or UTF-16 with or without BOM,
/// lossily); `None` for oversized or binary content.
pub fn from_bytes(
    path: String,
    bytes: &[u8],
    added: Option<Vec<(usize, usize)>>,
) -> Option<Source> {
    if bytes.len() > MAX_FILE_BYTES {
        return None;
    }
    // Control characters in a comment do not stop a script from running, so a file whose name or
    // `#!` line promises code is scanned whatever its bytes look like. A binary magic number does
    // stop it. Asked before decoding: a tree can hold many images.
    let skip = || {
        let head = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]);
        let code = applicable(&scope_path(&path, &head)) != applicable("a.txt");
        if code && has_binary_magic(bytes) {
            warn_not_scanned(&path, "a binary file with the name of a source file");
        }
        !code || has_binary_magic(bytes)
    };
    let utf16 = match bytes {
        [0xff, 0xfe, rest @ ..] => Some(utf16(rest, u16::from_le_bytes)),
        [0xfe, 0xff, rest @ ..] => Some(utf16(rest, u16::from_be_bytes)),
        // UTF-16 without a BOM is half NULs: decode it. A long file looked binary and was skipped,
        // a short one was read as UTF-8 with a NUL between any two letters, where no rule matches.
        _ => utf16_without_bom(bytes).map(|unit| utf16(bytes, unit)),
    };
    let text = match utf16 {
        Some((_, true)) if skip() => return None,
        Some((text, _)) => text,
        None if is_binary(bytes) && skip() => return None,
        None => {
            let body = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
            let mut text = String::from_utf8_lossy(body).into_owned();
            // A shell drops NULs as it reads a script: `ev\0al "$x"` runs, and matched no rule.
            if text.contains('\0') {
                text.retain(|c| c != '\0');
            }
            text
        }
    };
    Some(Source { path, text, added })
}

/// Decodes UTF-16 after its BOM, lossily, and says whether the text looks binary (UTF-32).
///
/// The BOM or the NULs may lie: a shell runs `\xff\xfe` followed by an ASCII script, which decoded
/// to Chinese where no rule matches. So a unit that is two ASCII bytes, or one next to a NUL on the
/// wrong side, gives those characters, and a `\n` byte always ends the line, as it does for git.
/// Some real characters look like that too (a bullet, a fifth of Chinese): they are garbled in
/// a snippet, and the ASCII around them still matches.
fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> (String, bool) {
    let ascii = |b: u8| matches!(b, b'\t' | b'\n' | b'\r' | b' '..=b'~');
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for p in bytes.chunks(2) {
        let p = [p[0], p.get(1).copied().unwrap_or(0)];
        let u = unit(p);
        let [high, low] = u.to_be_bytes();
        let two_bytes = ascii(high) && (low == 0 || ascii(low)) || high == b'\n' || low == b'\n';
        if two_bytes && u != u16::from(b'\n') {
            units.extend(p.into_iter().filter(|&b| b != 0).map(u16::from));
        } else {
            units.push(u);
        }
    }
    let mut text: String = char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    let binary = is_binary(text.as_bytes());
    text.retain(|c| c != '\0');
    (text, binary)
}

/// The byte order of UTF-16 text that has no BOM (what PowerShell 5's `>` and some Windows tools
/// write): in the first 8 KiB more than half of the code units have a NUL in one byte, and
/// almost none in the other. UTF-32 and NUL padding have NULs on both sides and stay binary.
/// shortcut: only text that is mostly Latin-1 is recognized; other scripts in BOM-less UTF-16
/// are still skipped as binary.
pub(crate) fn utf16_without_bom(bytes: &[u8]) -> Option<fn([u8; 2]) -> u16> {
    let sample = &bytes[..bytes.len().min(8192)];
    let units = sample.len() / 2;
    let nuls = |at: usize| sample.chunks_exact(2).filter(|p| p[at] == 0).count();
    let (first, second) = (nuls(0), nuls(1));
    if second * 2 > units && first * 16 <= units {
        Some(u16::from_le_bytes)
    } else if first * 2 > units && second * 16 <= units {
        Some(u16::from_be_bytes)
    } else {
        None
    }
}

/// Magic numbers that no source file can start with (each holds a control or non-UTF-8 byte), so
/// claiming one cannot hide a script. `GIF89a`, `%PDF-` and a bare `MZ` are printable and can open
/// a working polyglot script; those formats are left to the control-byte share in `is_binary`.
const BINARY_MAGIC: &[&[u8]] = &[
    b"\x7fELF",
    b"MZ\x90\0",         // PE
    b"\xfe\xed\xfa",     // Mach-O, big-endian
    b"\xce\xfa\xed\xfe", // Mach-O 32, little-endian
    b"\xcf\xfa\xed\xfe", // Mach-O 64, little-endian
    b"\xca\xfe\xba\xbe", // Mach-O fat, Java class
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff", // JPEG
    b"PK\x03\x04",   // ZIP, JAR, DOCX
    b"\x1f\x8b",     // gzip
    b"\0asm",        // wasm
    b"SQLite format 3\0",
];

/// A known magic number, or more than 1/16 of the first 8 KiB (and more than 64) are control bytes
/// other than \t \n \x0c \r and ESC. Compressed or random data has ~11% of those and text almost
/// none, so a stray NUL in a comment, even in a tiny file, no longer hides it. A file with the name
/// or `#!` line of a script is scanned whatever this says; see [`from_bytes`].
fn is_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    let control = sample
        .iter()
        .filter(|&&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | 0x0c | b'\r' | 0x1b)) || b == 0x7f)
        .count();
    control > 64.max(sample.len() / 16) || has_binary_magic(bytes)
}

fn has_binary_magic(bytes: &[u8]) -> bool {
    BINARY_MAGIC.iter().any(|m| bytes.starts_with(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(path: &str, text: &str) -> Source {
        Source {
            path: path.into(),
            text: text.into(),
            added: None,
        }
    }

    #[test]
    fn per_kind_sets_find_the_same_as_the_full_set() {
        let text: String = RULES
            .iter()
            .flat_map(|r| r.bad.iter())
            .map(|b| format!("{b}\n"))
            .collect();
        let fast = Engine::new();
        let mut slow = Engine::new();
        slow.groups.clear();
        for path in [
            "x.py",
            "x.ts",
            ".github/workflows/ci.yml",
            "x.c",
            "Dockerfile",
            "k8s.yaml",
            "README.md",
        ] {
            let ids = |e: &Engine| {
                e.scan(&src(path, &text))
                    .iter()
                    .map(|f| (f.line, f.rule_id))
                    .collect::<Vec<_>>()
            };
            let found = ids(&fast);
            assert!(!found.is_empty(), "{path}");
            assert_eq!(found, ids(&slow), "{path}");
        }
    }

    #[test]
    fn finds_rule_with_line_and_column() {
        let f = Engine::new().scan(&src("app.py", "x = 1\n  cur.execute(f\"SELECT {a}\")\n"));
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].rule_id, f[0].line, f[0].column), ("INJ-001", 2, 6));
    }

    #[test]
    fn a_script_without_an_extension_gets_the_rules_of_its_shebang() {
        let e = Engine::new();
        let ids = |path: &str, text: &str| {
            let found = e.scan(&src(path, text));
            found
                .iter()
                .map(|f| (f.line, f.rule_id))
                .collect::<Vec<_>>()
        };
        for shebang in [
            "#!/bin/sh",
            "#!/bin/bash -e",
            "#! /usr/bin/env bash",
            "#!/usr/bin/env -S bash -eu",
        ] {
            let text = format!("{shebang}\neval \"$cmd\"\n");
            assert_eq!(ids("bin/deploy", &text), [(2, "INJ-020")], "{shebang}");
            assert_eq!(
                ids(".husky/pre-commit", &text),
                [(2, "INJ-020")],
                "{shebang}"
            );
        }
        for shebang in [
            "#!/usr/bin/python3",
            "#!/usr/bin/env python3.12",
            "#!/usr/bin/env -S PYTHONPATH=. python -u",
        ] {
            let text = format!("{shebang}\nresult = eval(data)\n");
            assert_eq!(ids("tools/migrate", &text), [(2, "INJ-005")], "{shebang}");
        }
        let node = "#!/usr/bin/env node\nel.innerHTML = userInput;\n";
        assert_eq!(ids("cli", node), [(2, "INJ-009")]);
        // An extension, an unknown interpreter or a `#!` below the first line changes nothing.
        let py = "#!/usr/bin/python3\nresult = eval(data)\n";
        assert_eq!(ids("notes.txt", py), []);
        assert_eq!(ids("tool", &py.replace("python3", "perl")), []);
        assert_eq!(ids("tool", &format!("\n{py}")), []);
        // A shebang only adds rules: a Dockerfile that claims to be Python keeps its own.
        let docker = "#!/usr/bin/python3\nFROM node:latest\n";
        assert_eq!(
            ids("Dockerfile", docker),
            ids("Dockerfile", &docker[19..])
                .iter()
                .map(|&(l, id)| (l + 1, id))
                .collect::<Vec<_>>()
        );
        assert!(!ids("Dockerfile", docker).is_empty());
    }

    #[test]
    fn scope_limits_rules_to_their_languages() {
        assert!(
            Engine::new()
                .scan(&src("notes.md", "cur.execute(f\"SELECT {a}\")"))
                .is_empty()
        );
    }

    #[test]
    fn added_lines_only_in_diff_mode() {
        let mut s = src("a.py", "eval(x)\neval(y)\n");
        s.added = Some(vec![(2, 2)]);
        let f = Engine::new().scan(&s);
        assert_eq!(f.iter().map(|f| f.line).collect::<Vec<_>>(), vec![2]);
    }

    #[test]
    fn added_ranges_in_any_order_or_overlapping_select_the_same_lines() {
        let text = "eval(a)\n".repeat(12);
        let lines = |added: Vec<(usize, usize)>| {
            let mut s = src("a.py", &text);
            s.added = Some(added);
            let found = Engine::new().scan(&s);
            found.iter().map(|f| f.line).collect::<Vec<_>>()
        };
        assert_eq!(lines(vec![(2, 3), (7, 7), (11, 40)]), [2, 3, 7, 11, 12]);
        assert_eq!(lines(vec![(11, 40), (7, 7), (2, 3)]), [2, 3, 7, 11, 12]);
        assert_eq!(
            lines(vec![(1, 9), (2, 3), (5, 4)]),
            (1..=9).collect::<Vec<_>>()
        );
        assert_eq!(lines(vec![(1, 2), (1, 5), (9, 8)]), [1, 2, 3, 4, 5]);
        assert_eq!(lines(vec![]), Vec::<usize>::new());
    }

    #[test]
    fn inline_suppression() {
        let e = Engine::new();
        assert!(
            e.scan(&src(
                "a.py",
                "eval(x)  # dewtrap:ignore INJ-005 trusted input"
            ))
            .is_empty()
        );
        assert!(e.scan(&src("a.py", "eval(x)  # dewtrap:ignore")).is_empty());
        assert_eq!(
            e.scan(&src("a.py", "eval(x)  # dewtrap:ignore SEC-001"))
                .len(),
            1
        );
        let expired = "eval(x)  # dewtrap:ignore INJ-005 expires=2000-01-01";
        assert_eq!(e.scan(&src("a.py", expired)).len(), 1);
        let unexplained = "eval(x)  # dewtrap:ignore INJ-005";
        assert_eq!(
            e.require_reason(true).scan(&src("a.py", unexplained)).len(),
            1
        );
    }

    #[test]
    fn secrets_are_redacted() {
        let line = concat!("key = \"AKIA", "Q3XB4ZC7RT2MLW9P\"");
        let f = Engine::new().scan(&src("a.py", line));
        assert!(!f[0].snippet.contains("Q3XB4ZC7"), "{}", f[0].snippet);
    }

    #[test]
    fn redaction_cuts_at_the_secret_wherever_it_sits() {
        let key = concat!("AKIA", "Q3XB4ZC7RT2MLW9P");
        let token = concat!("ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let snippets = |text: &str| {
            let found = Engine::new().scan(&src("a.env", text));
            assert!(!found.is_empty(), "{text}");
            found.into_iter().map(|f| f.snippet).collect::<Vec<_>>()
        };
        // The key starts the line: the first 12 characters of the line are the key's own.
        for s in snippets(&format!("  {key}\n")) {
            assert_eq!(s, "… (redacted)");
        }
        for s in snippets(&format!("k=\"{key}\"\n")) {
            assert!(!s.contains("AKIA"), "{s}");
        }
        // Two secrets: every finding stops before the first, whichever rule reported it.
        for s in snippets(&format!("a = [\"{token}\", \"{key}\"]\n")) {
            assert_eq!(s, "a = [\"… (redacted)");
        }
        for s in snippets(&format!("a = [\"{key}\", \"{token}\"]\n")) {
            assert_eq!(s, "a = [\"… (redacted)");
        }
    }

    #[test]
    fn column_and_caret_point_at_the_code_not_the_character_before_it() {
        let e = Engine::new();
        for (path, line, column) in [
            ("a.py", "y = [eval(x)]", 6),
            ("a.py", "y = foo(exec(x))", 9),
            ("a.py", "eval(x)", 1),
            ("a.js", "f(eval(x))", 3),
            ("a.js", "run(execSync(`ls ${d}`))", 5),
            ("a.js", "child_process.exec(`ls ${d}`)", 1),
            ("a.sh", "true; eval \"$cmd\"", 7),
            ("a.sh", "true;eval \"$cmd\"", 6),
        ] {
            let found = e.scan(&src(path, line));
            assert!(!found.is_empty(), "{line}");
            let f = &found[0];
            assert_eq!(f.column, column, "{line}");
            let indent = line.len() - line.trim_start().len();
            assert_eq!(f.span.map(|s| s.0 + indent + 1), Some(column), "{line}");
        }
    }

    #[test]
    fn a_secret_is_redacted_in_every_finding_on_its_line() {
        let token = concat!("ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let text = format!(
            "eval(x)\nrequests.get(url, verify=False, headers={{\"Authorization\": \"Bearer {token}\"}})\n"
        );
        let found = Engine::new().scan(&src("a.py", &text));
        let ids: Vec<_> = found.iter().map(|f| (f.line, f.rule_id)).collect();
        assert_eq!(ids, [(1, "INJ-005"), (2, "SEC-004"), (2, "WEB-001")]);
        // The line without a secret keeps its snippet and caret.
        assert_eq!(found[0].snippet, "eval(x)");
        assert!(found[0].span.is_some());
        for f in &found[1..] {
            assert_eq!(f.snippet, "requests.get… (redacted)", "{}", f.rule_id);
            assert_eq!(f.span, None, "{}", f.rule_id);
        }
        for report in [
            crate::report::text(&found, false),
            crate::report::json(&found, &[]),
            crate::report::sarif(&found),
            crate::report::markdown(&found),
            crate::report::github(&found),
        ] {
            assert!(!report.contains("a1B2c3D4"), "{report}");
        }
    }

    #[test]
    fn findings_are_capped_per_rule_so_one_rule_cannot_hide_another() {
        let key = concat!("key = \"AKIA", "Q3XB4ZC7RT2MLW9P\"\n");
        let text = format!(
            "{}{key}{}",
            "eval(x)\n".repeat(MAX_FINDINGS_PER_RULE + 500),
            "eval(x)  # dewtrap:ignore\n".repeat(10)
        );
        let found = Engine::new().scan(&src("a.py", &text));
        let count = |id: &str| found.iter().filter(|f| f.rule_id == id).count();
        assert_eq!(count("INJ-005"), MAX_FINDINGS_PER_RULE);
        // The secret after the flood is still reported, on its own line.
        assert_eq!(count("SEC-001"), 1);
        assert_eq!(
            found.last().map(|f| f.line),
            Some(MAX_FINDINGS_PER_RULE + 501)
        );
        // At the cap exactly, nothing is cut.
        let text = "eval(x)\n".repeat(MAX_FINDINGS_PER_RULE);
        assert_eq!(
            Engine::new().scan(&src("a.py", &text)).len(),
            MAX_FINDINGS_PER_RULE
        );
    }

    #[test]
    fn fingerprint_ignores_indentation_but_not_content() {
        assert_eq!(
            fingerprint("X", "a", "  eval(x)"),
            fingerprint("X", "a", "eval(x)")
        );
        assert_ne!(
            fingerprint("X", "a", "eval(x)"),
            fingerprint("X", "a", "eval(y)")
        );
    }

    #[test]
    fn skips_binary_and_huge_files() {
        let skipped = |b: &[u8]| from_bytes("a".into(), b, None).is_none();
        assert!(skipped(&vec![b'a'; MAX_FILE_BYTES + 1]));
        for magic in BINARY_MAGIC {
            assert!(skipped(
                &[magic, &b"text after the magic number"[..]].concat()
            ));
        }
        // Compressed-looking data (a cheap LCG) and NUL-heavy data, with no magic number.
        let mut x: u32 = 1;
        let noise: Vec<u8> = (0..8192)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (x >> 24) as u8
            })
            .collect();
        assert!(skipped(&noise));
        assert!(skipped(&b"a\0\0".repeat(100)));
        // UTF-32 without a BOM is not UTF-16: NULs on both sides of every unit.
        assert!(skipped(&b"a\0\0\0".repeat(100)));
        assert!(skipped(&b"\0\0\0a".repeat(100)));
        assert!(!skipped(b"// \0\neval(x)\n"));
        // UTF-32 LE: its BOM starts like UTF-16 LE, but the decoded text is half NULs.
        assert!(skipped(
            &[&b"\xff\xfe\0\0"[..], &b"a\0\0\0".repeat(100)].concat()
        ));
    }

    #[test]
    fn a_file_named_like_code_is_scanned_whatever_its_bytes_look_like() {
        let e = Engine::new();
        let ids = |path: &str, b: &[u8]| {
            let found = from_bytes(path.into(), b, None).map(|s| e.scan(&s));
            found.map(|f| f.iter().map(|f| (f.line, f.rule_id)).collect::<Vec<_>>())
        };
        let sh = b"\neval \"$cmd\"\n";
        let hit = Some(vec![(2, "INJ-020")]);
        // A shell runs all of these: a UTF-16 BOM before ASCII, NULs inside words (also dressed up
        // as UTF-16), and control characters or NULs in a comment that make the file look binary.
        assert_eq!(ids("a.sh", &[b"\xff\xfe", &sh[..]].concat()), hit);
        assert_eq!(ids("a.sh", &[b"\xfe\xff#", &sh[..]].concat()), hit);
        assert_eq!(ids("a.sh", b"#!/bin/sh\ne\0val \"$c\0md\"\n"), hit);
        for pad in [&b"\x01"[..], b"\0", b"a\0", b"\0a"] {
            for shift in [&b"#"[..], b"##"] {
                let text = [shift, &pad.repeat(6000), &sh[..]].concat();
                assert_eq!(ids("a.sh", &text), hit, "{pad:?} {shift:?}");
            }
        }
        let script = [b"#!/bin/sh\n#", &b"\x01".repeat(900)[..], &sh[..]].concat();
        assert_eq!(ids("bin/deploy", &script), Some(vec![(3, "INJ-020")]));
        let py = [&b"# "[..], &b"\x01".repeat(900), b"\nx = eval(y)\n"].concat();
        assert_eq!(ids("a.py", &py), Some(vec![(2, "INJ-005")]));
        // No name or shebang promises code, or a magic number says it is not: still skipped.
        assert_eq!(ids("a.bin", &py), None);
        assert_eq!(ids("a.py", &[&b"PK\x03\x04"[..], &py].concat()), None);
    }

    #[test]
    fn utf16_with_a_bullet_or_chinese_keeps_its_lines_and_its_ascii() {
        let text = "# \u{2022} \u{4e2d}\u{6587}\u{4e0a}\u{8bf4} \u{0a05}\r\neval(x)\r\n";
        for unit in [u16::to_le_bytes, u16::to_be_bytes] {
            let bytes: Vec<u8> = "\u{feff}"
                .encode_utf16()
                .chain(text.encode_utf16())
                .flat_map(unit)
                .collect();
            let src = from_bytes("a.py".into(), &bytes, None).unwrap();
            // git counts `\n` bytes, and U+0A05 holds one.
            let line = 1 + bytes.split(|&b| b == b'\n').count() - 2;
            let found = Engine::new().scan(&src);
            assert_eq!(found.len(), 1, "{:?}", src.text);
            assert_eq!((found[0].line, found[0].rule_id), (line, "INJ-005"));
            assert!(src.text.contains('\u{8bf4}'), "{:?}", src.text);
        }
    }

    #[test]
    fn a_bare_cr_and_the_javascript_separators_end_a_line() {
        let e = Engine::new();
        for (path, end) in [("a.py", "\r"), ("a.js", "\u{2028}"), ("a.js", "\u{2029}")] {
            // As one line, the comment silenced the call after it, and `^debugger` was mid-line.
            let text = format!("a = 1 // dewtrap:ignore{end}  y = eval(x){end}debugger;{end}\nb\n");
            let found = e.scan(&src(path, &text));
            let got: Vec<_> = found.iter().map(|f| (f.rule_id, f.line)).collect();
            let want = [
                (if path == "a.py" { "INJ-005" } else { "INJ-006" }, 1),
                ("SLOP-003", 1),
            ];
            assert_eq!(got, want, "{end:?}");
            assert_eq!(found[0].snippet, "y = eval(x)");
            // The line number is git's, so the column counts from git's line start as well.
            let column = text[..text.find("eval").unwrap()].chars().count() + 1;
            assert_eq!(found[0].column, column, "{end:?}");
        }
        // Fixes rewrite whole `\n` lines, so a finding on part of one has none.
        let fixable = |text: &str| e.scan(&src("a.py", text))[0].fixable;
        assert!(fixable("get(u, verify=False)\r\n"));
        assert!(!fixable("get(u, verify=False)\rx\n"));
    }

    #[test]
    fn a_placeholder_does_not_hide_the_real_secret_after_it() {
        let e = Engine::new();
        let fake = concat!("sk-", "abcdefghijklmnopqrstuvwxyz123456");
        let real = concat!("sk-", "proj-4fJk2LmN8pQr5sTu7vWx9yZa1bCd3eFg");
        let found = e.scan(&src("a.py", &format!("keys = [\"{fake}\", \"{real}\"]")));
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].rule_id, found[0].column), ("SEC-003", 49));
        assert!(!found[0].snippet.contains("4fJk2"), "{}", found[0].snippet);
        // Minified code is one line: the first `password:"..."` decided for the whole file.
        let min = concat!(
            "a={password:\"aaaaaaaaaa\"};b={password:\"",
            "Sup3rS3cretVal9ue\"}"
        );
        assert_eq!(e.scan(&src("a.js", min))[0].rule_id, "SEC-006");
        assert!(e.scan(&src("a.py", &format!("k = \"{fake}\""))).is_empty());
    }

    #[test]
    fn scans_text_with_a_stray_nul_bom_or_utf16() {
        let e = Engine::new();
        let secret = concat!("key = \"AKIA", "Q3XB4ZC7RT2MLW9P\"\neval(x)\n");
        let found = |path: &str, b: &[u8]| {
            let src = from_bytes(path.into(), b, None).expect("scanned as text");
            e.scan(&src)
                .iter()
                .map(|f| (f.line, f.column))
                .collect::<Vec<_>>()
        };
        let nul = format!("// \0\n{secret}");
        assert_eq!(found("a.js", nul.as_bytes()), [(2, 8), (3, 1)]);
        let bom = format!("\u{feff}{secret}");
        assert_eq!(found("a.py", bom.as_bytes()), [(1, 8), (2, 1)]);
        for be in [false, true] {
            let mut b = if be {
                vec![0xfe, 0xff]
            } else {
                vec![0xff, 0xfe]
            };
            for u in secret.encode_utf16() {
                b.extend(if be { u.to_be_bytes() } else { u.to_le_bytes() });
            }
            assert_eq!(found("a.py", &b), [(1, 8), (2, 1)], "be={be}");
            // Without the BOM the file is half NULs; it was skipped as binary, secret and all.
            assert_eq!(found("a.py", &b[2..]), [(1, 8), (2, 1)], "no BOM, be={be}");
        }
    }
}
