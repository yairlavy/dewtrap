//! Git integration: which files changed, which lines were added, and their staged or committed content.

use crate::report::printable;
use crate::scan::{self, MAX_FILE_BYTES, Source};
use anyhow::{Context, Result, bail};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

/// Which change to scan.
pub enum Target {
    /// What `git commit` would record: the index.
    Staged,
    /// Commits on HEAD since it forked from this ref (what a push or PR adds).
    Since(String),
}

/// Every git command dewtrap runs on a scanned repo starts here.
fn command(root: &Path, args: &[&str]) -> Command {
    // The scanned repo is untrusted: its local config must not make git run commands for us.
    // quotePath=true keeps headers ASCII: non-ASCII names arrive octal-escaped and parse_diff unquotes them.
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.quotePath=true", "-c", "core.fsmonitor=false"])
        .args(args)
        // In a partial clone git fetches a missing object by itself: over the network, through the
        // `core.sshCommand` and to the URL that the scanned repo's config names. The list of
        // allowed transports is enforced by every git version; the other variable (git 2.44) says
        // why the object is missing.
        .env("GIT_ALLOW_PROTOCOL", "none")
        .env("GIT_NO_LAZY_FETCH", "1")
        .current_dir(root);
    cmd
}

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = command(root, args).output().context("cannot run git")?;
    if !out.status.success() {
        bail!("{}", failure(args, out.status, &out.stderr));
    }
    Ok(out.stdout)
}

/// Longest diff or log line kept when only headers matter: a quoted path is at most four bytes
/// per byte of a 4096-byte name.
const MAX_HEADER_LINE: usize = 64 << 10;

/// Reads the next line (with its `\n`) into `buf`, keeping at most `cap` bytes; the rest of a
/// longer line is read and dropped, so one 2 GiB line costs no memory. False at end of input.
fn read_line_capped(r: &mut impl BufRead, buf: &mut Vec<u8>, cap: usize) -> std::io::Result<bool> {
    buf.clear();
    let mut any = false;
    loop {
        let chunk = r.fill_buf()?;
        if chunk.is_empty() {
            return Ok(any);
        }
        any = true;
        let newline = chunk.iter().position(|&b| b == b'\n');
        let used = newline.map_or(chunk.len(), |i| i + 1);
        let room = cap.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..used.min(room)]);
        r.consume(used);
        if newline.is_some() {
            return Ok(true);
        }
    }
}

/// Runs git and hands `each` every line of its output, cut to `cap` bytes, so output of any size
/// (a `--text` diff of a huge blob) is read in bounded memory.
fn lines(root: &Path, args: &[&str], cap: usize, mut each: impl FnMut(&[u8])) -> Result<()> {
    let mut child = command(root, args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run git")?;
    // Drain stderr on its own thread so a chatty git cannot block on a full pipe.
    let stderr = child.stderr.take().map(|mut e| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = e.read_to_end(&mut b);
            b
        })
    });
    let mut reader = BufReader::new(child.stdout.take().context("cannot read from git")?);
    let mut line = Vec::new();
    while read_line_capped(&mut reader, &mut line, cap).context("cannot read from git")? {
        each(&line);
    }
    let status = child.wait().context("cannot run git")?;
    let err = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
    if !status.success() {
        bail!("{}", failure(args, status, &err));
    }
    Ok(())
}

/// Reads blobs by object ID from one `git cat-file --batch` (plumbing: raw bytes, never a textconv
/// filter), started on first use. A process per file made up nearly all the time of a large diff.
struct Blobs<'a> {
    root: &'a Path,
    git: Option<(Child, BufReader<ChildStdout>)>,
}

impl<'a> Blobs<'a> {
    fn new(root: &'a Path) -> Self {
        Self { root, git: None }
    }

    /// The blob's bytes, or `None` when it is over the size cap: the rest is then read and
    /// dropped, never kept. `id` comes from git's own `index` line, so nothing in a file name can
    /// change which object this is or add a second request.
    ///
    /// # Errors
    ///
    /// git cannot be run, or has no such object.
    fn read(&mut self, id: &str) -> Result<Option<Vec<u8>>> {
        let (child, out) = match &mut self.git {
            Some(git) => git,
            none => {
                let mut child = command(self.root, &["cat-file", "--batch"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .context("cannot run git")?;
                let out = child.stdout.take().context("cannot read from git")?;
                none.insert((child, BufReader::new(out)))
            }
        };
        let request = child.stdin.as_mut().context("cannot write to git")?;
        writeln!(request, "{id}").context("cannot write to git")?;
        // "<id> blob <size>", or "<id> missing"
        let mut reply = String::new();
        out.read_line(&mut reply).context("cannot read from git")?;
        let size = reply.trim_end().rsplit_once(" blob ").map(|(_, n)| n);
        let Some(size) = size.and_then(|n| n.parse::<u64>().ok()) else {
            bail!("git has no object {id}: a damaged repository, or a partial clone");
        };
        let mut bytes = Vec::new();
        let mut body = out.take(size + 1); // git ends the blob with a newline
        if size > MAX_FILE_BYTES as u64 {
            std::io::copy(&mut body, &mut std::io::sink()).context("cannot read from git")?;
            return Ok(None);
        }
        body.read_to_end(&mut bytes)
            .context("cannot read from git")?;
        bytes.truncate(size as usize);
        Ok(Some(bytes))
    }
}

impl Drop for Blobs<'_> {
    fn drop(&mut self) {
        if let Some((mut child, _)) = self.git.take() {
            drop(child.stdin.take()); // end of input: git exits
            let _ = child.wait();
        }
    }
}

fn failure(args: &[&str], status: std::process::ExitStatus, stderr: &[u8]) -> String {
    let stderr = String::from_utf8_lossy(stderr);
    let why = match stderr.trim() {
        "" => status.to_string(),
        // git echoes ref and path names from the scanned repo: no terminal escapes from them.
        s => printable(s),
    };
    // The words git has for an object that is not there, by version and command.
    let missing = [
        "bad file",
        "unable to read",
        "lazy fetching disabled",
        "transport '",
    ];
    let hint = if missing.iter().any(|m| why.contains(m)) {
        " (a damaged repository, or a partial clone: dewtrap does not use the network, so fetch the missing objects first)"
    } else {
        ""
    };
    format!("git {} failed: {why}{hint}", args.first().unwrap_or(&""))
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

/// The commit where `tip` forked from `base`, or `base` itself when they share no history (an
/// orphan branch such as `gh-pages`): what is under review never decides, only the base does.
///
/// # Errors
///
/// One of them looks like an option, or git does not know it.
pub fn fork(root: &Path, base: &str, tip: &str) -> Result<String> {
    let why = || format!("cannot find where {tip} forked from {base}");
    let args = ["merge-base", checked_ref(base)?, checked_ref(tip)?];
    let out = command(root, &args).output().context("cannot run git")?;
    let fork = if out.status.code() == Some(1) && out.stderr.is_empty() {
        let commit = format!("{base}^{{commit}}");
        git(root, &["rev-parse", "--verify", &commit]).with_context(why)?
    } else if out.status.success() {
        out.stdout
    } else {
        return Err(anyhow::anyhow!(failure(&args, out.status, &out.stderr))).with_context(why);
    };
    Ok(String::from_utf8_lossy(&fork).trim().to_string())
}

/// Whether `commit`'s tree holds `path`.
pub fn exists_at(root: &Path, commit: &str, path: &str) -> bool {
    git(root, &["cat-file", "-e", &format!("{commit}:{path}")]).is_ok()
}

/// `path` as committed in `commit` (a SHA from [`fork`]), or `None` if it is not in that tree.
pub fn file_at(root: &Path, commit: &str, path: &str) -> Option<Vec<u8>> {
    // The commit exists, so the only way cat-file fails is that the file is not in its tree.
    git(root, &["cat-file", "blob", &format!("{commit}:{path}")]).ok()
}

/// Every path in `commit`'s tree whose file name is `name`, from one `git ls-tree`: asking for
/// each directory's file with its own `git cat-file` added two seconds to a diff of 500 files.
///
/// # Errors
///
/// git cannot list the tree.
pub fn files_named(
    root: &Path,
    commit: &str,
    name: &str,
) -> Result<std::collections::HashSet<String>> {
    let mut found = std::collections::HashSet::new();
    let args = ["ls-tree", "-r", "--name-only", commit];
    lines(root, &args, MAX_HEADER_LINE, |line| {
        let line = String::from_utf8_lossy(line);
        if let Some(path) = unquote(line.trim_end_matches('\n'))
            && path.rsplit('/').next() == Some(name)
        {
            found.insert(path);
        }
    })?;
    Ok(found)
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

/// Diff settings a repo's config or .gitattributes could otherwise change.
const PINNED: &[&str] = &[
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
    // A rename is a deletion plus the whole file: a file moved out of an excluded directory, or
    // renamed from notes.txt to run.py, has no added lines otherwise and would never be scanned.
    // It also spares git the rename search.
    "--no-renames",
    // The `index` line then names the exact blob to read.
    "--full-index",
];

/// Most file content handed to the scanner at once in a git mode.
const CHUNK_BYTES: usize = 16 * MAX_FILE_BYTES;

/// Changed files with their added line ranges and the content that will be committed or pushed,
/// handed to `each` a chunk at a time, so memory does not grow with the size of the change.
///
/// # Errors
///
/// The ref looks like an option, or git cannot diff or read a changed file.
pub fn sources(
    root: &Path,
    target: &Target,
    keep: impl Fn(&str) -> bool,
    mut each: impl FnMut(&[Source]),
) -> Result<()> {
    let range;
    let mut args = vec!["diff"];
    args.extend(PINNED);
    match target {
        Target::Staged => args.push("--cached"),
        Target::Since(base) => {
            range = format!("{}...HEAD", checked_ref(base)?);
            args.push(&range);
        }
    }
    // Only headers and hunk ranges are kept: content comes from the blob, and a `--text` diff of
    // a large added file would otherwise sit in memory whole.
    let mut diff = String::new();
    lines(root, &args, MAX_HEADER_LINE, |line| {
        if [&b"diff --git "[..], b"index ", b"+++ ", b"@@ "]
            .iter()
            .any(|p| line.starts_with(p))
        {
            diff.push_str(String::from_utf8_lossy(line).trim_end_matches('\n'));
            diff.push('\n');
        }
    })
    .with_context(|| match target {
        Target::Staged => "cannot diff the staged changes".to_string(),
        Target::Since(base) => format!("cannot diff HEAD against {base}"),
    })?;
    let mut blobs = Blobs::new(root);
    let (mut chunk, mut size) = (Vec::new(), 0);
    for file in changed_files(&diff) {
        if !keep(&file.path) {
            continue;
        }
        let Some(bytes) = blobs
            .read(&file.blob)
            .with_context(|| format!("cannot read {} from git", printable(&file.path)))?
        else {
            scan::warn_not_scanned(&file.path, "larger than 1 MiB");
            continue;
        };
        size += bytes.len();
        chunk.extend(scan::from_bytes(file.path, &bytes, Some(file.added)));
        if size > CHUNK_BYTES {
            each(&chunk);
            (chunk, size) = (Vec::new(), 0);
        }
    }
    each(&chunk);
    Ok(())
}

/// Most of one file's diff kept in memory in history mode: its added lines, plus slack for hunk
/// headers. Past this the rest is dropped, and the rebuilt text is over `MAX_FILE_BYTES` anyway.
const MAX_PATCH: usize = 16 * MAX_FILE_BYTES;

/// The lines each commit reachable from `spec` added: `spec` is a rev or a range
/// (`origin/main..HEAD`). `each` gets every commit's full SHA and its sources, newest first.
/// Streams `git log -p`, so memory holds about one file's added lines, never the whole history.
///
/// # Errors
///
/// `spec` looks like an option, or git cannot read the history.
pub fn history(
    root: &Path,
    spec: &str,
    keep: impl Fn(&str) -> bool,
    mut each: impl FnMut(&str, Vec<Source>),
) -> Result<()> {
    // Checked before it can reach an error message: it may carry terminal escapes.
    let spec = checked_ref(spec)?;
    let mut args = vec![
        "log",
        "-p",
        // Commit messages never reach the output, so they cannot forge diff lines.
        "--format=commit %H",
        // log.showSignature runs the repo's gpg.program; log.showRoot=false hides the first commit.
        "--no-show-signature",
        "--root",
        "--no-notes",
        // For a merge, only what differs from every parent: lines that no branch had, written while
        // merging. Without it a secret added in a merge commit was in no diff at all.
        // `--cc` and not its newer name, `--diff-merges=dense-combined`, which needs git 2.31.
        "--cc",
    ];
    args.extend(PINNED);
    args.extend([spec, "--"]);
    let (mut commit, mut sources, mut file) = (String::new(), Vec::new(), Vec::new());
    let mut blobs = Blobs::new(root);
    let mut merge = CombinedDiff::default();
    // A line over the size cap is cut there: its file is over the cap too and is reported below.
    lines(root, &args, MAX_FILE_BYTES + 2, |line| {
        // Added lines start with "+", so only git itself writes "commit " or "diff --git " here.
        let plain = merge.translate(line);
        let line = plain.as_deref().unwrap_or(line);
        let new_commit = line.starts_with(b"commit ");
        if new_commit || line.starts_with(b"diff --git ") {
            sources.extend(added_source(&mut blobs, &commit, &file, &keep));
            file.clear();
        }
        if new_commit {
            if !commit.is_empty() {
                each(&commit, std::mem::take(&mut sources));
            }
            commit = String::from_utf8_lossy(&line[7..]).trim().to_string();
        } else if file.len() <= MAX_PATCH
            && [&b"diff --git "[..], b"index ", b"@@ ", b"+"]
                .iter()
                .any(|p| line.starts_with(p))
        {
            // Removed lines are never kept: deleting a big file must not push its additions over a cap.
            file.extend_from_slice(line);
        }
    })
    .with_context(|| format!("cannot read the history of {spec}"))?;
    sources.extend(added_source(&mut blobs, &commit, &file, &keep));
    if !commit.is_empty() {
        each(&commit, sources);
    }
    Ok(())
}

/// One file's added lines from a `-U0` diff, rebuilt at their own line numbers (other lines left
/// empty), so findings get real line numbers without reading the blob. If that text holds a NUL or
/// looks binary, the blob decides as in diff mode: it may be UTF-16.
fn added_source(
    blobs: &mut Blobs<'_>,
    commit: &str,
    diff: &[u8],
    keep: &impl Fn(&str) -> bool,
) -> Option<Source> {
    let diff = String::from_utf8_lossy(diff);
    let ChangedFile {
        path,
        blob,
        added: ranges,
    } = changed_files(&diff).pop()?;
    if !keep(&path) {
        return None;
    }
    let added = diff
        .lines()
        .skip_while(|l| !l.starts_with("@@ "))
        .filter_map(|l| l.strip_prefix('+'));
    let mut text = String::new();
    let mut next = 1;
    for (n, content) in ranges.iter().flat_map(|&(a, b)| a..=b).zip(added) {
        if n > MAX_FILE_BYTES {
            return None; // that many newlines alone are over the size cap
        }
        while next < n {
            text.push('\n');
            next += 1;
        }
        text.push_str(content);
        text.push('\n');
        next += 1;
    }
    if text.len() > MAX_FILE_BYTES {
        scan::warn_not_scanned(&format!("{path} ({commit})"), "larger than 1 MiB");
        return None;
    }
    // A short UTF-16 line has too few NULs to look binary, and its BOM is lost to lossy decoding.
    if !text.contains('\0')
        && let Some(src) = scan::from_bytes(path.clone(), text.as_bytes(), Some(ranges.clone()))
    {
        return Some(src);
    }
    let bytes = match blobs.read(&blob) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            scan::warn_not_scanned(&format!("{path} ({commit})"), "larger than 1 MiB");
            return None;
        }
        Err(e) => {
            scan::warn_not_scanned(&format!("{path} ({commit})"), &format!("{e:#}"));
            return None;
        }
    };
    scan::from_bytes(path, &bytes, Some(ranges))
}

/// Rewrites the combined diff that git shows for a merge as a plain one, line by line. A combined
/// line has one column per parent; `+` in all of them is a line that no parent has.
#[derive(Default)]
struct CombinedDiff {
    /// Parents of the merge whose file is being read; 0 outside a combined diff.
    parents: usize,
    /// The number of the next line of the merged file, inside a hunk.
    next: Option<usize>,
    /// `diff --cc PATH` as a `+++ b/PATH` line, for a binary file, which has no `+++` line.
    header: Vec<u8>,
}

impl CombinedDiff {
    /// `line` as a plain diff has it, or `None` to take it as it is.
    fn translate(&mut self, line: &[u8]) -> Option<Vec<u8>> {
        if let Some(path) = line.strip_prefix(b"diff --cc ") {
            self.parents = 2;
            self.next = None;
            // A quoted path holds its quotes: "a\"b" becomes "b/a\"b".
            self.header = match path.strip_prefix(b"\"") {
                Some(quoted) => [b"+++ \"b/", quoted].concat(),
                None => [b"+++ b/", path].concat(),
            };
            return Some(b"diff --git \n".to_vec());
        }
        if self.parents == 0 {
            return None;
        }
        if line.starts_with(b"commit ") || line.starts_with(b"diff --git ") {
            *self = Self::default();
            return None;
        }
        if let Some(hunk) = line.strip_prefix(b"@@@") {
            let more = hunk.iter().take_while(|&&b| b == b'@').count();
            self.parents = 2 + more;
            let start = String::from_utf8_lossy(hunk);
            let start = start.split_whitespace().find_map(|w| w.strip_prefix('+'));
            let start = start.and_then(|s| s.split(',').next()?.parse().ok());
            self.next = Some(start.unwrap_or(usize::MAX));
            return Some(Vec::new());
        }
        let Some(next) = &mut self.next else {
            // The attributes or the content say binary, and `--text` does not reach combined diffs:
            // a NUL makes `added_source` read the blob, and the range covers all of it.
            if line.starts_with(b"Binary files ") {
                let all = format!("@@ -0,0 +1,{MAX_FILE_BYTES} @@\n+\0\n");
                return Some([&self.header, all.as_bytes()].concat());
            }
            return None;
        };
        let (marks, content) = line.split_at(self.parents.min(line.len()));
        if marks.contains(&b'-') || marks.starts_with(b"\\") {
            return Some(Vec::new()); // not in the merged file
        }
        let number = *next;
        *next = next.saturating_add(1);
        if marks.iter().any(|&m| m != b'+') {
            return Some(Vec::new()); // a branch had it, and its own commit was scanned
        }
        Some([format!("@@ -0,0 +{number} @@\n+").as_bytes(), content].concat())
    }
}

/// One file of a diff: where it is, which blob holds its new content, and the lines added.
struct ChangedFile {
    path: String,
    blob: String,
    added: Vec<(usize, usize)>,
}

/// Parses `git diff -U0` into (path, added line ranges). Files with only deletions get no entry.
/// A path that is not valid UTF-8 comes back lossily; the blob ID, not the path, finds its content.
pub fn parse_diff(diff: &str) -> Vec<(String, Vec<(usize, usize)>)> {
    let files = changed_files(diff).into_iter();
    files.map(|f| (f.path, f.added)).collect()
}

fn changed_files(diff: &str) -> Vec<ChangedFile> {
    let mut files: Vec<ChangedFile> = Vec::new();
    let mut blob = "";
    // Only a `+++` between `diff --git` and the first hunk is a header: an added line `++ b/x`
    // also prints as `+++ b/x` and must not start a new file.
    let mut header = false;
    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            header = true;
            blob = "";
        } else if header && let Some(ids) = line.strip_prefix("index ") {
            // "<old>..<new> <mode>"
            let new = ids.split_once("..").map_or("", |(_, new)| new);
            blob = new.split(' ').next().unwrap_or_default();
        } else if header && let Some(name) = line.strip_prefix("+++ ") {
            // git appends a tab to names that contain a space.
            let name = unquote(name.strip_suffix('\t').unwrap_or(name));
            let path = name.as_deref().and_then(|n| n.strip_prefix("b/"));
            // /dev/null: an empty path, its hunks are dropped below.
            files.push(ChangedFile {
                path: path.unwrap_or_default().to_string(),
                blob: blob.to_string(),
                added: Vec::new(),
            });
        } else if let Some(hunk) = line.strip_prefix("@@ ") {
            header = false;
            if let Some(plus) = hunk
                .split_whitespace()
                .nth(1)
                .and_then(|p| p.strip_prefix('+'))
                && let Some(file) = files.last_mut()
            {
                let (start, count) = plus.split_once(',').unwrap_or((plus, "1"));
                if let (Ok(start), Ok(count)) = (start.parse::<usize>(), count.parse::<usize>())
                    && count > 0
                    // Hostile or corrupt hunk numbers must not overflow (found by fuzzing).
                    && let Some(end) = start.checked_add(count - 1)
                {
                    file.added.push((start, end));
                }
            }
        }
    }
    files.retain(|f| !f.path.is_empty() && !f.added.is_empty());
    files
}

/// Undoes git's C-style quoting of a path (`"b/a\"b.py"`, `"b/\303\251.py"`), lossily if the
/// result is not UTF-8. `None` if the quoting is broken. Unquoted input comes back as is.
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
    Some(String::from_utf8_lossy(&out).into_owned())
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
                ("bad\u{fffd}.py".to_string(), vec![(1, 1)]),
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

    /// For diffs that never need a blob: git is not started.
    fn none() -> Blobs<'static> {
        Blobs::new(Path::new("."))
    }

    #[test]
    fn a_combined_diff_keeps_only_the_lines_no_parent_has() {
        let plain = |diff: &str| {
            let mut merge = CombinedDiff::default();
            let lines = diff.split_inclusive('\n');
            let out: Vec<Vec<u8>> = lines
                .map(|l| merge.translate(l.as_bytes()).unwrap_or_else(|| l.into()))
                .collect();
            String::from_utf8(out.concat()).unwrap()
        };
        let hunk = "@@@ -2,1 -2,1 +2,4 @@@ def f():\n--gone\n++new\n +ours\n+ theirs\n -old\n\
                    ++@@@ -1 -1 +9 @@@\n\\ No newline at end of file\n";
        let out = plain(&format!(
            "commit c\n\ndiff --cc a b.py\nindex 1,2..3\n--- a/a b.py\n+++ b/a b.py\t\n{hunk}commit d\n+x\n"
        ));
        let files = changed_files(&out);
        assert_eq!(files.len(), 1, "{out}");
        assert_eq!(
            (files[0].path.as_str(), files[0].blob.as_str()),
            ("a b.py", "3")
        );
        assert_eq!(files[0].added, [(2, 2), (5, 5)], "{out}");
        assert!(out.contains("\n+new\n") && out.contains("\n+@@@ -1 -1 +9 @@@\n"));
        assert!(out.ends_with("commit d\n+x\n"), "{out}");
        // Three parents: three columns.
        let out = plain("diff --cc a.py\n+++ b/a.py\n@@@@ -1 -1 -1 +1,2 @@@@\n+++x\n++ y\n");
        assert_eq!(changed_files(&out)[0].added, [(1, 1)], "{out}");
        // Binary: no `+++` line, so the path comes from the first one, and the blob is read.
        for (name, path) in [("a.py", "a.py"), ("\"q\\\".py\"", "q\".py")] {
            let out = plain(&format!(
                "diff --cc {name}\nindex 1,2..3\nBinary files differ\n"
            ));
            let files = changed_files(&out);
            assert_eq!(files[0].path, path, "{out}");
            assert_eq!(files[0].added, [(1, MAX_FILE_BYTES)]);
            assert!(out.contains('\0'));
        }
    }

    #[test]
    fn history_rebuilds_added_lines_at_their_line_numbers() {
        let diff = b"diff --git a/a.py b/a.py\n+++ b/a.py\n@@ -1,0 +2,2 @@\n+x\n+++ y\n@@ -9 +5 @@\n+z\r\n";
        let src = added_source(&mut none(), "c", diff, &|_| true).unwrap();
        assert_eq!(src.path, "a.py");
        assert_eq!(src.text, "\nx\n++ y\n\nz\n"); // line 4 empty, z on line 5
        assert_eq!(src.added, Some(vec![(2, 3), (5, 5)]));
        assert!(added_source(&mut none(), "c", diff, &|_| false).is_none());
        // A line number past the size cap means the file is over it: skipped, not padded.
        let far = format!(
            "diff --git a/a b/a\n+++ b/a\n@@ -0,0 +{} @@\n+x\n",
            MAX_FILE_BYTES + 1
        );
        assert!(added_source(&mut none(), "c", far.as_bytes(), &|_| true).is_none());
    }

    #[test]
    fn long_lines_are_cut_not_kept() {
        let input = [&b"short\n"[..], &vec![b'x'; 100_000], b"\nlast"].concat();
        let mut r = BufReader::with_capacity(7, &input[..]);
        let mut buf = Vec::new();
        let mut seen = Vec::new();
        while read_line_capped(&mut r, &mut buf, 10).unwrap() {
            seen.push(String::from_utf8(buf.clone()).unwrap());
        }
        assert_eq!(seen, ["short\n", "xxxxxxxxxx", "last"]);
    }

    #[test]
    fn a_failure_names_the_command_and_gives_gits_reason_escaped() {
        let status = std::process::ExitStatus::default();
        let said = failure(&["diff", "--cached"], status, b"fatal: bad \x1b[2J\n");
        assert_eq!(said, "git diff failed: fatal: bad \\u{1b}[2J");
        // Without a word from git, its exit status.
        let said = failure(&["log"], status, b"");
        assert_eq!(said, format!("git log failed: {status}"));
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
