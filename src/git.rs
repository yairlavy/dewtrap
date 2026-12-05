//! Git integration: which files changed, which lines were added, and their staged or committed content.

use crate::report::printable;
use crate::scan::{self, Source};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Which change to scan.
pub enum Target {
    /// What `git commit` would record: the index.
    Staged,
    /// Commits on HEAD since it forked from this ref (what a push or PR adds).
    Since(String),
}

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    // The scanned repo is untrusted: its local config must not make git run commands for us.
    // quotePath=true keeps headers ASCII: non-ASCII names arrive octal-escaped and parse_diff unquotes them.
    let out = Command::new("git")
        .args(["-c", "core.quotePath=true", "-c", "core.fsmonitor=false"])
        .args(args)
        .current_dir(root)
        .output()
        .context("cannot run git")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let why = match stderr.trim() {
            "" => out.status.to_string(),
            // git echoes ref and path names from the scanned repo: no terminal escapes from them.
            s => printable(s),
        };
        bail!("git {} failed: {why}", args.first().unwrap_or(&""));
    }
    Ok(out.stdout)
}

/// A ref from the command line or CI, refused if git would read it as an option
/// (`--diff=--output=FILE` made `git diff` write a file).
fn checked_ref(base: &str) -> Result<&str> {
    if base.starts_with('-') {
        bail!("invalid ref {base:?}: looks like an option, not a git ref");
    }
    // git never accepts control characters in a ref; refusing them keeps escapes out of error messages.
    if base.chars().any(char::is_control) {
        bail!("invalid ref {base:?}: contains control characters");
    }
    Ok(base)
}

/// `path` as committed where HEAD forked from `base`, or `None` if it did not exist there.
///
/// # Errors
///
/// `base` looks like an option, or git cannot find a merge base with it.
pub fn file_at_fork(root: &Path, base: &str, path: &str) -> Result<Option<Vec<u8>>> {
    let fork = git(root, &["merge-base", checked_ref(base)?, "HEAD"])
        .with_context(|| format!("cannot find where HEAD forked from {base}"))?;
    let spec = format!("{}:{path}", String::from_utf8_lossy(&fork).trim());
    // merge-base succeeded, so the only way cat-file fails is that the file is not in that tree.
    Ok(git(root, &["cat-file", "blob", &spec]).ok())
}

/// The top directory of the repository holding the working directory.
///
/// # Errors
///
/// git is missing, or the working directory is not inside a repository.
pub fn root() -> Result<PathBuf> {
    let out = git(Path::new("."), &["rev-parse", "--show-toplevel"])
        .context("cannot find the git repository")?;
    Ok(PathBuf::from(String::from_utf8_lossy(&out).trim()))
}

/// Changed files with their added line ranges and the content that will be committed or pushed.
///
/// # Errors
///
/// The ref looks like an option, or git cannot diff or read a changed file.
pub fn sources(root: &Path, target: &Target, keep: impl Fn(&str) -> bool) -> Result<Vec<Source>> {
    let range;
    let mut args = vec![
        "diff",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        // Config and .gitattributes must not change what parse_diff sees: a `binary` or `-diff`
        // attribute hides a file's lines, diff.noprefix/mnemonicPrefix rename the `b/` prefix,
        // diff.interHunkContext pulls unchanged lines into hunks, and a gitlink has no blob.
        "--text",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--inter-hunk-context=0",
        "--ignore-submodules=all",
        // T: a symlink replaced by a regular file is new content too.
        "--diff-filter=ACMRT",
    ];
    match target {
        Target::Staged => args.push("--cached"),
        Target::Since(base) => {
            range = format!("{}...HEAD", checked_ref(base)?);
            args.push(&range);
        }
    }
    let diff = git(root, &args).with_context(|| match target {
        Target::Staged => "cannot diff the staged changes".to_string(),
        Target::Since(base) => format!("cannot diff HEAD against {base}"),
    })?;
    let diff = String::from_utf8_lossy(&diff).into_owned();
    let mut out = Vec::new();
    for (path, added) in parse_diff(&diff) {
        if !keep(&path) {
            continue;
        }
        let spec = match target {
            Target::Staged => format!(":{path}"),
            Target::Since(_) => format!("HEAD:{path}"),
        };
        // cat-file is plumbing: raw blob bytes, never a textconv filter.
        let bytes = git(root, &["cat-file", "blob", &spec])
            .with_context(|| format!("cannot read {} from git", printable(&spec)))?;
        out.extend(scan::from_bytes(path, &bytes, Some(added)));
    }
    Ok(out)
}

/// Parses `git diff -U0` into (path, added line ranges). Files with only deletions get no entry.
///
/// shortcut: paths that are not valid UTF-8 are skipped, carry raw bytes through `Source` if users hit it.
pub fn parse_diff(diff: &str) -> Vec<(String, Vec<(usize, usize)>)> {
    let mut files: Vec<(String, Vec<(usize, usize)>)> = Vec::new();
    // Only a `+++` between `diff --git` and the first hunk is a header: an added line `++ b/x`
    // also prints as `+++ b/x` and must not start a new file.
    let mut header = false;
    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            header = true;
        } else if header && let Some(name) = line.strip_prefix("+++ ") {
            // git appends a tab to names that contain a space.
            let name = unquote(name.strip_suffix('\t').unwrap_or(name));
            let path = name.as_deref().and_then(|n| n.strip_prefix("b/"));
            // /dev/null or a non-UTF-8 name: an empty path, its hunks are dropped below.
            files.push((path.unwrap_or_default().to_string(), Vec::new()));
        } else if let Some(hunk) = line.strip_prefix("@@ ") {
            header = false;
            if let Some(plus) = hunk
                .split_whitespace()
                .nth(1)
                .and_then(|p| p.strip_prefix('+'))
                && let Some((_, ranges)) = files.last_mut()
            {
                let (start, count) = plus.split_once(',').unwrap_or((plus, "1"));
                if let (Ok(start), Ok(count)) = (start.parse::<usize>(), count.parse::<usize>())
                    && count > 0
                    // Hostile or corrupt hunk numbers must not overflow (found by fuzzing).
                    && let Some(end) = start.checked_add(count - 1)
                {
                    ranges.push((start, end));
                }
            }
        }
    }
    files.retain(|(p, r)| !p.is_empty() && !r.is_empty());
    files
}

/// Undoes git's C-style quoting of a path (`"b/a\"b.py"`, `"b/\303\251.py"`). `None` if the
/// result is not UTF-8. Unquoted input comes back as is.
fn unquote(s: &str) -> Option<String> {
    let Some(inner) = s.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Some(s.to_string());
    };
    let mut out = Vec::new();
    let mut bytes = inner.bytes();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let octal = |c: Option<u8>| c.filter(|c| (b'0'..=b'7').contains(c)).map(|c| c - b'0');
        out.push(match bytes.next()? {
            b'a' => 7,
            b'b' => 8,
            b't' => b'\t',
            b'n' => b'\n',
            b'v' => 11,
            b'f' => 12,
            b'r' => b'\r',
            d @ b'0'..=b'3' => (d - b'0') * 64 + octal(bytes.next())? * 8 + octal(bytes.next())?,
            c => c, // \" and \\
        });
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_added_ranges() {
        let diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,0 +2,3 @@\n+x\n@@ -9 +12 @@\n-y\n+z\n\
                    diff --git a/gone.py b/gone.py\n--- a/gone.py\n+++ b/gone.py\n@@ -3,2 +2,0 @@\n-q\n";
        assert_eq!(
            parse_diff(diff),
            vec![("a.py".to_string(), vec![(2, 4), (12, 12)])]
        );
    }

    #[test]
    fn hostile_headers_and_quoted_names() {
        let diff = "diff --git a/a b.py b/a b.py\n--- /dev/null\n+++ b/a b.py\t\n@@ -0,0 +1,2 @@\n+x\n+++ b/other.py\n@@ -0,0 +5 @@\n+y\n\
                    diff --git \"a/q\\\"\\n\\303\\251.py\" \"b/q\\\"\\n\\303\\251.py\"\n+++ \"b/q\\\"\\n\\303\\251.py\"\n@@ -0,0 +1 @@\n+z\n\
                    diff --git a/x b/x\n+++ \"b/bad\\377.py\"\n@@ -0,0 +1 @@\n+w\n";
        assert_eq!(
            parse_diff(diff),
            vec![
                ("a b.py".to_string(), vec![(1, 2), (5, 5)]),
                ("q\"\n\u{e9}.py".to_string(), vec![(1, 1)]),
            ]
        );
    }

    #[test]
    fn added_lines_that_look_like_headers_are_content() {
        // The added line "++ x.py" shows as "+++ x.py"; it must not start a new file and hide the next hunk.
        let diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,0 +1,2 @@\n+++ x.py\n+++ b/y.py\n@@ -5,0 +7 @@\n+eval(x)\n";
        assert_eq!(
            parse_diff(diff),
            vec![("a.py".to_string(), vec![(1, 2), (7, 7)])]
        );
    }

    #[test]
    fn huge_hunk_numbers_do_not_overflow() {
        let diff = format!(
            "diff --git a/a.py b/a.py\n+++ b/a.py\n@@ -1 +{},2 @@\n",
            usize::MAX
        );
        assert!(parse_diff(&diff).is_empty()); // no valid range, so the file has no entry
    }
}
