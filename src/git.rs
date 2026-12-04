//! Git integration: which files changed, which lines were added, and their staged or committed content.

use crate::scan::{self, Source};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

pub enum Target {
    /// What `git commit` would record: the index.
    Staged,
    /// Commits on HEAD since it forked from this ref (what a push or PR adds).
    Since(String),
}

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    // The scanned repo is untrusted: its local config must not make git run commands for us.
    let out = Command::new("git")
        .args(["-c", "core.quotePath=false", "-c", "core.fsmonitor=false"])
        .args(args)
        .current_dir(root)
        .output()
        .context("running git")?;
    if !out.status.success() {
        bail!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

pub fn root() -> Result<PathBuf> {
    let out = git(Path::new("."), &["rev-parse", "--show-toplevel"])?;
    Ok(PathBuf::from(String::from_utf8_lossy(&out).trim()))
}

/// Changed files with their added line ranges and the content that will be committed or pushed.
pub fn sources(root: &Path, target: &Target, keep: impl Fn(&str) -> bool) -> Result<Vec<Source>> {
    let range;
    let mut args = vec![
        "diff",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--diff-filter=ACMR",
    ];
    match target {
        Target::Staged => args.push("--cached"),
        Target::Since(base) => {
            range = format!("{base}...HEAD");
            args.push(&range);
        }
    }
    let diff = String::from_utf8_lossy(&git(root, &args)?).into_owned();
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
        let bytes = git(root, &["cat-file", "blob", &spec])?;
        out.extend(scan::from_bytes(path, &bytes, Some(added)));
    }
    Ok(out)
}

/// Parses `git diff -U0` into (path, added line ranges). Files with only deletions get no entry.
///
/// shortcut: paths git quotes (tabs, newlines, non-UTF-8) are skipped, handle `"..."` unquoting if users hit it.
pub fn parse_diff(diff: &str) -> Vec<(String, Vec<(usize, usize)>)> {
    let mut files: Vec<(String, Vec<(usize, usize)>)> = Vec::new();
    for line in diff.lines() {
        if let Some(path) = line.strip_prefix("+++ b/") {
            files.push((path.to_string(), Vec::new()));
        } else if line.starts_with("+++ ") {
            files.push((String::new(), Vec::new())); // /dev/null or quoted path: hunks are dropped below
        } else if let Some(hunk) = line.strip_prefix("@@ ")
            && let Some(plus) = hunk
                .split_whitespace()
                .nth(1)
                .and_then(|p| p.strip_prefix('+'))
            && let Some((_, ranges)) = files.last_mut()
        {
            let (start, count) = plus.split_once(',').unwrap_or((plus, "1"));
            if let (Ok(start), Ok(count)) = (start.parse::<usize>(), count.parse::<usize>())
                && count > 0
            {
                ranges.push((start, start + count - 1));
            }
        }
    }
    files.retain(|(p, r)| !p.is_empty() && !r.is_empty());
    files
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
}
