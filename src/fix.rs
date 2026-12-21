//! Safe autofix (`dewtrap scan --fix`): a few rules carry a mechanical rewrite of the flagged line.
//! `--fix` prints the rewrites as a unified diff; `--fix=apply` writes them, then the caller
//! re-scans the changed files.
//!
//! Writing into a scanned repo is the riskiest thing dewtrap does, so a file is rewritten only when
//! it is a regular file (not a symlink) whose real parent directory lies inside a scan root, is valid
//! UTF-8 text (BOM kept) under the size cap, still has the flagged lines the scan saw, and has not
//! changed since it was read. The write goes to a new temporary file in the same directory, with the
//! same permissions, which is then renamed over the original.

use crate::report::{not_a_command, printable};
use crate::scan::{self, Finding, MAX_FILE_BYTES, Source};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// A mechanical rewrite of a finding's line. Only for fixes that keep the code working in the
/// common case and only restore what the rule asks for.
pub struct Autofix {
    /// Regex and replacement (`${1}` for groups) pairs, applied in order to the flagged line only.
    pub edits: &'static [(&'static str, &'static str)],
    /// The fix applies only in a file whose whole text passes this.
    pub file_guard: Option<fn(&str) -> bool>,
    /// The fix applies only to a line that passes this.
    pub line_guard: Option<fn(&str) -> bool>,
}

/// The rules that have an autofix, by rule ID. `rules::tests` checks that each one turns a `bad`
/// example into a `good` one and leaves every `good` example alone.
pub static AUTOFIXES: &[(&str, Autofix)] = &[
    (
        "INJ-007",
        Autofix {
            // One argument and no Loader: PyYAML 6 requires a Loader there, so this call either
            // fails today or loads plain data, which safe_load loads the same way.
            edits: &[(
                r"\byaml\.load(\((?:[^(),]|\([^()]*\))*\))",
                "yaml.safe_load${1}",
            )],
            file_guard: Some(not_ruamel),
            line_guard: None,
        },
    ),
    (
        "WEB-001",
        Autofix {
            edits: &[
                (r"(\bverify\s*=\s*)False\b", "${1}True"),
                (r"(\brejectUnauthorized\s*:\s*)false\b", "${1}true"),
                (
                    r#"(\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?)0\b"#,
                    "${1}1",
                ),
            ],
            // jwt.decode(token, verify=False) is usually a deliberate peek at the claims.
            file_guard: None,
            line_guard: Some(not_jwt),
        },
    ),
    (
        "LOG-002",
        Autofix {
            edits: &[(
                // str() goes too: logging formats the message with str() anyway.
                r"(\b(?:log|logger|logging|_log)\.(?:error|critical|warning)\(\s*)(?:str\(\s*(e|err|exc|ex|error|exception)\s*\)|(e|err|exc|ex|error|exception))\s*\)",
                "${1}${2}${3}, exc_info=True)",
            )],
            file_guard: None,
            line_guard: None,
        },
    ),
    (
        "SH-001",
        Autofix {
            // Each edit stays inside one curl or wget command (up to | ; &), so `sort -k` after a
            // pipe is left alone. A -k cluster loses its k only when every other letter is a curl
            // flag that takes no argument (in `-ok`, k is -o's argument).
            edits: &[
                (r"(\bcurl\b[^|;&]*?)\s-k(\s|$)", "${1}${2}"),
                (
                    r"(\bcurl\b[^|;&]*?\s-[fsSLvIiOJNg]*)k([fsSLvIiOJNg]*(?:\s|$))",
                    "${1}${2}",
                ),
                (r"(\bcurl\b[^|;&]*?)\s--insecure(\s|$)", "${1}${2}"),
                (
                    r"(\bwget\b[^|;&]*?)\s--no-check-certificate(\s|$)",
                    "${1}${2}",
                ),
                (r"(\bhttp\.sslVerify\s+)false\b", "${1}true"),
            ],
            file_guard: None,
            line_guard: None,
        },
    ),
    (
        "DEP-002",
        Autofix {
            edits: &[
                (r#"(\bstrict-ssl["']?\s*[=:\s]\s*["']?)false\b"#, "${1}true"),
                (r"(\benableStrictSsl:\s*)false\b", "${1}true"),
            ],
            file_guard: None,
            line_guard: None,
        },
    ),
    (
        "MCP-003",
        Autofix {
            edits: &[(
                r#"("enableAllProjectMcpServers"\s*:\s*)true\b"#,
                "${1}false",
            )],
            file_guard: None,
            line_guard: None,
        },
    ),
    (
        "WEB-016",
        Autofix {
            // Only minimums: a PROTOCOL_* constant has no drop-in replacement (client vs server).
            edits: &[
                (
                    r"(\bminimum_version\s*=\s*(?:ssl\.)?TLSVersion\.)(?:SSLv3|TLSv1_1|TLSv1)\b",
                    "${1}TLSv1_2",
                ),
                (
                    r#"(\bminVersion\s*:\s*["'])TLSv1(?:\.1)?(["'])"#,
                    "${1}TLSv1.2${2}",
                ),
            ],
            file_guard: None,
            line_guard: None,
        },
    ),
];

/// ruamel.yaml's `YAML().load` is safe by default and has no `safe_load`.
fn not_ruamel(file: &str) -> bool {
    !file.contains("ruamel") && !file.contains("YAML(")
}

fn not_jwt(line: &str) -> bool {
    !line.contains("jwt")
}

type Compiled = Vec<(&'static str, &'static Autofix, Vec<(Regex, &'static str)>)>;

fn compiled() -> &'static Compiled {
    static C: OnceLock<Compiled> = OnceLock::new();
    C.get_or_init(|| {
        AUTOFIXES
            .iter()
            .map(|(id, fix)| {
                #[allow(clippy::expect_used, reason = "cannot fail: built-in patterns, tested")]
                let edits = fix
                    .edits
                    .iter()
                    .map(|(re, to)| (Regex::new(re).expect("built-in fixes compile"), *to))
                    .collect();
                (*id, fix, edits)
            })
            .collect()
    })
}

/// Whether the rule's whole-file guard allows its autofix in `file`. This reads the whole file,
/// so a caller with many findings asks once per rule and file, then calls [`rewrite`] per line:
/// asking per finding made a file of 80,000 `yaml.load` lines take 6 s instead of 0.4 s.
pub fn file_allows(rule_id: &str, file: &str) -> bool {
    compiled()
        .iter()
        .find(|(id, ..)| *id == rule_id)
        .is_none_or(|(_, fix, _)| fix.file_guard.is_none_or(|g| g(file)))
}

/// `line` with the rule's autofix applied; `None` when the rule has none, a guard refuses, or it
/// changes nothing. `file` is the whole text the line comes from.
pub fn fix_line(rule_id: &str, file: &str, line: &str) -> Option<String> {
    file_allows(rule_id, file)
        .then(|| rewrite(rule_id, line))
        .flatten()
}

/// [`fix_line`] without the whole-file guard: the caller has asked [`file_allows`].
pub fn rewrite(rule_id: &str, line: &str) -> Option<String> {
    let (_, fix, edits) = compiled().iter().find(|(id, ..)| *id == rule_id)?;
    if fix.line_guard.is_some_and(|g| !g(line)) {
        return None;
    }
    let mut out = line.to_string();
    for (re, to) in edits {
        out = re.replace_all(&out, *to).into_owned();
    }
    (out != line).then_some(out)
}

/// A planned rewrite of one file.
pub struct FileFix {
    /// Path as shown in findings.
    pub file: String,
    /// Real parent directory plus file name: where the write goes.
    target: PathBuf,
    original: Vec<u8>,
    fixed: Vec<u8>,
    /// 1-based numbers of the changed lines, ascending.
    lines: Vec<usize>,
    /// Findings this rewrite fixes.
    pub count: usize,
}

/// Plans the fixes for every finding with `fixable` set. `roots` are the scanned paths (empty: the
/// current directory); a file outside all of them is never touched. Returns the plans and one
/// warning per file that has fixable findings but is skipped.
pub fn plan(findings: &[Finding], roots: &[PathBuf]) -> (Vec<FileFix>, Vec<String>) {
    let default = [PathBuf::from(".")];
    let raw = if roots.is_empty() {
        &default[..]
    } else {
        roots
    };
    let real: Vec<PathBuf> = raw.iter().filter_map(|r| r.canonicalize().ok()).collect();
    let mut by_file: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in findings.iter().filter(|f| f.fixable) {
        by_file.entry(&f.file).or_default().push(f);
    }
    let mut plans = Vec::new();
    let mut warnings = Vec::new();
    for (file, found) in by_file {
        match plan_file(file, &found, raw, &real) {
            Ok(Some(p)) => plans.push(p),
            Ok(None) => {}
            Err(why) => warnings.push(format!("cannot fix {}: {why}", printable(file))),
        }
    }
    (plans, warnings)
}

/// Where a write to `path` may go: its real parent plus its name, if `path` is a regular file (not
/// a symlink), no directory between it and its scan root (`raw`, as given), the root included, is
/// a symlink, and its real path lies inside one of `real` (the canonical roots).
fn safe_target(path: &Path, raw: &[PathBuf], real: &[PathBuf]) -> Result<PathBuf, &'static str> {
    let regular = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file());
    if !regular(path) {
        return Err("not a regular file (a symlink, or gone)");
    }
    for dir in path.ancestors().skip(1) {
        if dir.as_os_str().is_empty() {
            break;
        }
        if std::fs::symlink_metadata(dir).map_or(true, |m| m.file_type().is_symlink()) {
            return Err("a directory on its path is a symlink");
        }
        if raw.iter().any(|r| r == dir) {
            break;
        }
    }
    let name = path.file_name().ok_or("no file name")?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let target = parent
        .canonicalize()
        .map_err(|_| "cannot resolve its directory")?
        .join(name);
    if !real.iter().any(|r| target.starts_with(r)) {
        return Err("it lies outside the scanned paths");
    }
    if !regular(&target) {
        return Err("not a regular file (a symlink, or gone)");
    }
    Ok(target)
}

/// Reads at most the size cap plus one byte, so an oversized file is recognized without loading it.
fn read_capped(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

fn plan_file(
    file: &str,
    found: &[&Finding],
    raw: &[PathBuf],
    real: &[PathBuf],
) -> Result<Option<FileFix>, &'static str> {
    let target = safe_target(Path::new(file), raw, real)?;
    let bytes = read_capped(&target).ok_or("cannot read it")?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err("it is over the 1 MiB size cap");
    }
    if bytes.starts_with(&[0xff, 0xfe])
        || bytes.starts_with(&[0xfe, 0xff])
        || scan::utf16_without_bom(&bytes).is_some()
    {
        return Err("UTF-16 files are not rewritten");
    }
    if scan::from_bytes(String::new(), &bytes, None).is_none() {
        return Err("it looks binary");
    }
    let (bom, body) = match bytes.strip_prefix(b"\xef\xbb\xbf") {
        Some(rest) => (&bytes[..3], rest),
        None => (&b""[..], &bytes[..]),
    };
    // A lossy decode would replace invalid bytes elsewhere in the file.
    let text = std::str::from_utf8(body).map_err(|_| "it is not valid UTF-8")?;
    let ranges = line_ranges(text);
    let mut edited: BTreeMap<usize, String> = BTreeMap::new();
    let mut count = 0;
    // Sets and one guard call per rule: a file can hold tens of thousands of fixable findings.
    let mut seen = BTreeSet::new();
    let mut allowed: BTreeMap<&str, bool> = BTreeMap::new();
    for f in found {
        if !seen.insert((f.line, f.rule_id)) {
            continue;
        }
        let Some(&(start, end)) = ranges.get(f.line.wrapping_sub(1)) else {
            return Err("it changed since it was scanned");
        };
        let line = &text[start..end];
        if scan::fingerprint(f.rule_id, file, line) != f.fingerprint {
            return Err("it changed since it was scanned");
        }
        let current = edited.get(&f.line).map_or(line, String::as_str);
        let allowed = *allowed
            .entry(f.rule_id)
            .or_insert_with(|| file_allows(f.rule_id, text));
        if allowed && let Some(new) = rewrite(f.rule_id, current) {
            edited.insert(f.line, new);
            count += 1;
        }
    }
    if edited.is_empty() {
        return Ok(None);
    }
    let mut fixed = bom.to_vec();
    let mut pos = 0;
    for (&n, new) in &edited {
        let (start, end) = ranges[n - 1];
        fixed.extend_from_slice(&body[pos..start]);
        fixed.extend_from_slice(new.as_bytes());
        pos = end;
    }
    fixed.extend_from_slice(&body[pos..]);
    Ok(Some(FileFix {
        file: file.to_string(),
        target,
        original: bytes,
        fixed,
        lines: edited.into_keys().collect(),
        count,
    }))
}

/// Byte range of each line as `str::lines` sees it: without its `\n`, and without a `\r` before it,
/// so a rewrite keeps every line ending (CRLF, LF, none at the end) as it was.
fn line_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, _) in text.match_indices('\n') {
        let end = if text[..i].ends_with('\r') { i - 1 } else { i };
        out.push((start, end));
        start = i + 1;
    }
    if start < text.len() {
        let end = if text.ends_with('\r') {
            text.len() - 1
        } else {
            text.len()
        };
        out.push((start, end));
    }
    out
}

/// Lines of context around each change in [`diff`].
const CONTEXT: usize = 3;

/// The planned fixes as a unified diff, for review. Repo text is escaped with
/// [`printable`], a line that holds a secret is not shown, nor is `\r`, so this is for reading;
/// apply with `--fix=apply`.
pub fn diff(plans: &[FileFix]) -> String {
    let mut s = String::new();
    for p in plans {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let (old, new) = (text(&p.original), text(&p.fixed));
        let old: Vec<&str> = old.lines().collect();
        let new: Vec<&str> = new.lines().collect();
        let secret = scan::secret_lines(&old);
        let no_eol = !p.original.ends_with(b"\n");
        let name = printable(&p.file);
        let _ = writeln!(s, "--- a/{name}\n+++ b/{name}");
        let mut i = 0;
        while i < p.lines.len() {
            let mut j = i + 1;
            while j < p.lines.len() && p.lines[j] <= p.lines[j - 1] + 2 * CONTEXT + 1 {
                j += 1;
            }
            let first = p.lines[i].saturating_sub(CONTEXT).max(1);
            let last = (p.lines[j - 1] + CONTEXT).min(old.len());
            let n = last - first + 1;
            let _ = writeln!(s, "@@ -{first},{n} +{first},{n} @@");
            for k in first..=last {
                let eol = if no_eol && k == old.len() {
                    "\n\\ No newline at end of file"
                } else {
                    ""
                };
                let show = |line: &str| match secret[k - 1] {
                    true => "(redacted: this line holds a secret)".to_string(),
                    false => not_a_command(printable(line)),
                };
                let (o, w) = (show(old[k - 1]), show(new[k - 1]));
                if p.lines[i..j].contains(&k) {
                    let _ = writeln!(s, "-{o}{eol}\n+{w}{eol}");
                } else {
                    let _ = writeln!(s, " {o}{eol}");
                }
            }
            i = j;
        }
    }
    s
}

/// Writes one planned fix: to a new temporary file in the same directory with the original's
/// permissions, renamed over the original. Refuses if the file is no longer a regular file or its
/// bytes differ from what was planned.
///
/// # Errors
///
/// Why the file was not written; the original is then unchanged.
pub fn apply(p: &FileFix) -> Result<(), String> {
    let fail = |why: &str| format!("cannot fix {}: {why}", printable(&p.file));
    let unchanged = || {
        std::fs::symlink_metadata(&p.target)
            .ok()
            .filter(|m| m.file_type().is_file())
            .filter(|_| read_capped(&p.target).as_deref() == Some(&p.original[..]))
    };
    let meta = unchanged().ok_or_else(|| fail("it changed since it was read"))?;
    let dir = p.target.parent().ok_or_else(|| fail("no directory"))?;
    let tmp = dir.join(format!(".dewtrap-fix-{}.tmp", std::process::id()));
    let written = (|| {
        // create_new: never open an existing file or a symlink planted at the temporary name.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(&p.fixed)?;
        f.sync_all()?;
        std::fs::set_permissions(&tmp, meta.permissions())
    })();
    let result = match written {
        Err(e) => Err(fail(&format!("cannot write a temporary file: {e}"))),
        // Check again right before the rename, so the window for a concurrent edit is tiny.
        Ok(()) if unchanged().is_none() => Err(fail("it changed since it was read")),
        Ok(()) => std::fs::rename(&tmp, &p.target).map_err(|e| fail(&format!("{e}"))),
    };
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// What `--fix` produced: a diff to print, or the findings left after applying.
pub enum Outcome {
    /// `--fix`: the proposed changes as a unified diff; nothing was written.
    Diff(String),
    /// `--fix=apply`: the findings that remain after the fixes were written.
    Applied(Vec<Finding>),
}

/// Plans fixes for `findings` and either returns them as a diff or writes them and re-scans the
/// changed files with `rescan`, which must apply the same config and baseline as the first scan.
/// Warnings and a summary go to stderr.
pub fn run(
    findings: Vec<Finding>,
    roots: &[PathBuf],
    write: bool,
    rescan: impl Fn(&[Source]) -> Vec<Finding>,
) -> Outcome {
    let (plans, warnings) = plan(&findings, roots);
    for w in &warnings {
        eprintln!("dewtrap: warning: {w}");
    }
    let count: usize = plans.iter().map(|p| p.count).sum();
    if !write {
        eprintln!(
            "dewtrap: {count} fixable findings in {} files; nothing written (use --fix=apply)",
            plans.len()
        );
        return Outcome::Diff(diff(&plans));
    }
    let mut changed = Vec::new();
    let mut fixed = 0;
    for p in &plans {
        match apply(p) {
            Ok(()) => {
                changed.push(p);
                fixed += p.count;
            }
            Err(w) => eprintln!("dewtrap: warning: {w}"),
        }
    }
    eprintln!("dewtrap: fixed {fixed} findings in {} files", changed.len());
    let sources: Vec<Source> = changed
        .iter()
        .filter_map(|p| scan::load(&p.target, p.file.clone()))
        .collect();
    let mut left: Vec<Finding> = findings
        .into_iter()
        .filter(|f| !changed.iter().any(|p| p.file == f.file))
        .chain(rescan(&sources))
        .collect();
    scan::sort(&mut left);
    Outcome::Applied(left)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_ranges_skip_line_endings() {
        let t = "a\r\nbb\n\nc";
        let lines: Vec<&str> = line_ranges(t).iter().map(|&(s, e)| &t[s..e]).collect();
        assert_eq!(lines, t.lines().collect::<Vec<_>>());
        assert_eq!(line_ranges("x\r"), [(0, 1)]);
    }

    #[test]
    fn yaml_fix_needs_one_argument_and_no_ruamel() {
        let fix = |line: &str| fix_line("INJ-007", line, line);
        assert_eq!(
            fix("d = yaml.load(open(p, 'r'))").as_deref(),
            Some("d = yaml.safe_load(open(p, 'r'))")
        );
        assert_eq!(fix("d = yaml.load(f, yaml.FullLoader)"), None);
        assert_eq!(fix("d = yaml.load(f, Loader=yaml.Loader)"), None);
        assert_eq!(fix("d = yaml.load("), None); // call continues on the next line
        assert_eq!(fix("data = pickle.loads(blob)"), None);
        let ruamel = "from ruamel.yaml import YAML\nyaml = YAML()\nd = yaml.load(f)\n";
        assert_eq!(fix_line("INJ-007", ruamel, "d = yaml.load(f)"), None);
    }

    #[test]
    fn either_sign_of_ruamel_stops_the_yaml_fix() {
        let line = "d = yaml.load(f)";
        assert!(fix_line("INJ-007", "import yaml\n", line).is_some());
        for file in ["import ruamel.yaml as yaml\n", "yaml = YAML(typ='safe')\n"] {
            assert_eq!(fix_line("INJ-007", file, line), None, "{file}");
        }
    }

    #[test]
    fn the_diff_joins_changes_whose_context_touches() {
        let headers = |changed: &[usize]| {
            let line = |n: usize, new: bool| match new && changed.contains(&n) {
                true => format!("new {n}\n"),
                false => format!("line {n}\n"),
            };
            let text = |new| {
                (1..=30)
                    .map(|n| line(n, new))
                    .collect::<String>()
                    .into_bytes()
            };
            let out = diff(&[FileFix {
                file: "a.py".into(),
                target: PathBuf::new(),
                original: text(false),
                fixed: text(true),
                lines: changed.to_vec(),
                count: changed.len(),
            }]);
            for n in changed {
                assert!(out.contains(&format!("-line {n}\n+new {n}\n")), "{out}");
            }
            assert!(!out.contains("No newline"), "{out}");
            let headers = out.lines().filter(|l| l.starts_with("@@"));
            headers.map(str::to_string).collect::<Vec<_>>()
        };
        assert_eq!(headers(&[15]), ["@@ -12,7 +12,7 @@"]);
        assert_eq!(headers(&[2, 9]), ["@@ -1,12 +1,12 @@"]);
        assert_eq!(headers(&[2, 10]), ["@@ -1,5 +1,5 @@", "@@ -7,7 +7,7 @@"]);
        assert_eq!(headers(&[30]), ["@@ -27,4 +27,4 @@"]);
    }

    #[test]
    fn tls_fixes_are_exact() {
        let fix = |id: &str, line: &str| fix_line(id, line, line);
        assert_eq!(fix("WEB-001", "x(ssl_verify=False)"), None);
        assert_eq!(fix("WEB-001", "jwt.decode(t, verify=False)"), None);
        assert_eq!(
            fix("WEB-001", "s.verify = False").as_deref(),
            Some("s.verify = True")
        );
        assert_eq!(
            fix("SH-001", "curl -fsSL https://x | sort -k 2").as_deref(),
            None
        );
        assert_eq!(
            fix("SH-001", "curl -k https://x | sort -k 2").as_deref(),
            Some("curl https://x | sort -k 2")
        );
        assert_eq!(fix("SH-001", "curl -ok https://x"), None); // k is -o's argument
        assert_eq!(
            fix("SH-001", "curl --insecure -o a https://x").as_deref(),
            Some("curl -o a https://x")
        );
        assert_eq!(
            fix("LOG-002", "    logger.warning( err )").as_deref(),
            Some("    logger.warning( err, exc_info=True)")
        );
    }

    #[test]
    fn replacements_never_add_line_breaks() {
        for (_, fix) in AUTOFIXES {
            for (_, to) in fix.edits {
                assert!(!to.contains(['\n', '\r']));
            }
        }
    }
}
