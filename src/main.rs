//! The `dewtrap` command line: parses arguments, walks files, prints reports and maps errors to
//! exit codes (0 clean, 1 findings at or above `--fail-on`, 2 tool error).

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use dewtrap::config::Config;
use dewtrap::rules::{RULES, Rule, Severity};
use dewtrap::scan::{self, Engine, Finding, Source};
use dewtrap::{fix, git, report};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

const IGNORE_FILE: &str = ".dewtrapignore";

#[derive(Parser)]
#[command(
    name = "dewtrap",
    version,
    about = "Fast, fully local code scanner for AI-era codebases"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan files, the staged change, or the commits since a ref.
    Scan(ScanArgs),
    /// List the built-in rules.
    Rules,
    /// Explain one rule: why it matters and how to fix it.
    Explain { rule_id: String },
    /// Manage git hooks.
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Files or directories (default: current directory). Ignored with --staged, --diff or
    /// --history.
    paths: Vec<PathBuf>,
    /// Scan only what is staged for the next commit, and only the added lines.
    #[arg(long, conflicts_with = "diff")]
    staged: bool,
    /// Scan only lines added on HEAD since it forked from REF (e.g. origin/main).
    #[arg(long, value_name = "REF")]
    diff: Option<String>,
    /// Scan the lines every commit added, deleted later or not: all commits reachable from HEAD,
    /// or REVSPEC (e.g. origin/main..HEAD; write --history=REVSPEC before paths). Each finding
    /// names its commit.
    #[arg(
        long,
        value_name = "REVSPEC",
        num_args = 0..=1,
        default_missing_value = "HEAD",
        conflicts_with_all = ["staged", "diff"]
    )]
    history: Option<String>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the report here instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Also write the report in FORMAT to PATH, from the same scan (repeatable):
    /// --report md=plan.md --report sarif=out.sarif. The main report still goes to stdout or -o.
    #[arg(long, value_name = "FORMAT=PATH", value_parser = parse_report,
          conflicts_with = "write_baseline")]
    report: Vec<(Format, PathBuf)>,
    /// Color the text report. auto: only on a terminal, and not when NO_COLOR is set
    /// (CLICOLOR_FORCE forces it). A file written with -o is never colored.
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    color: ColorChoice,
    /// Exit with 1 when a finding is at or above this severity [default: P1, or `fail_on` in
    /// .dewtrap.toml].
    #[arg(long)]
    fail_on: Option<Severity>,
    /// Use this config file instead of the nearest .dewtrap.toml.
    #[arg(long, value_name = "PATH", conflicts_with = "no_config")]
    config: Option<PathBuf>,
    /// Ignore .dewtrap.toml.
    #[arg(long)]
    no_config: bool,
    /// Suppressions without reason="..." do not suppress.
    #[arg(long)]
    require_reason: bool,
    /// Ignore findings whose fingerprint is listed in this file.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Write the fingerprints of all current findings to this file and exit 0.
    #[arg(long)]
    write_baseline: Option<PathBuf>,
    /// Fix what has a safe autofix. --fix prints the changes as a diff and writes nothing;
    /// --fix=apply writes them and reports what is left. Working tree only.
    #[arg(long, value_enum, num_args = 0..=1, require_equals = true, default_missing_value = "diff",
          value_name = "MODE", conflicts_with = "write_baseline")]
    fix: Option<FixMode>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FixMode {
    Diff,
    Apply,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
    Md,
    /// GitHub Actions workflow commands: annotations on the pull request.
    Github,
}

/// `FORMAT=PATH` for `--report`.
fn parse_report(s: &str) -> Result<(Format, PathBuf), String> {
    let (format, path) = s
        .split_once('=')
        .filter(|(_, path)| !path.is_empty())
        .ok_or("expected FORMAT=PATH, for example sarif=out.sarif")?;
    Ok((Format::from_str(format, true)?, PathBuf::from(path)))
}

#[derive(Clone, Copy, ValueEnum)]
enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Subcommand)]
enum HookAction {
    /// Install a pre-commit hook (and with --pre-push, a pre-push hook) that runs dewtrap.
    Install {
        #[arg(long)]
        pre_push: bool,
        /// Overwrite existing hooks.
        #[arg(long)]
        force: bool,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("dewtrap: error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Scan(args) => scan_cmd(&args),
        Command::Rules => {
            let line = |r: &Rule| format!("{:<9} {:?}  {}\n", r.id, r.severity, r.message);
            to_stdout(&RULES.iter().map(line).collect::<String>())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Explain { rule_id } => {
            let Some(r) = RULES.iter().find(|r| r.id.eq_ignore_ascii_case(&rule_id)) else {
                bail!("cannot explain {rule_id}: no such rule; `dewtrap rules` lists them");
            };
            to_stdout(&format!(
                "{} ({:?}) {}\n\nWhy: {}\nFix: {}\n\nFlagged:\n  {}\nFine:\n  {}\n",
                r.id,
                r.severity,
                r.message,
                r.why,
                r.fix,
                r.bad.join("\n  "),
                r.good.join("\n  ")
            ))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Hook {
            action: HookAction::Install { pre_push, force },
        } => {
            install_hooks(pre_push, force)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// The config to use: `--config`, else the nearest `.dewtrap.toml` from `start`, unless `--no-config`.
fn load_config(args: &ScanArgs, start: &Path) -> Result<Option<Config>> {
    if args.no_config {
        return Ok(None);
    }
    let config = match &args.config {
        Some(path) => Some(Config::load(path, false)?),
        None => Config::find(start)
            .map(|path| Config::load(&path, true))
            .transpose()?,
    };
    for w in config.iter().flat_map(Config::warnings) {
        eprintln!("dewtrap: warning: {w}");
    }
    Ok(config)
}

/// Whether the file at `path` is not what the base has (`None`: no such file). Reads at most one byte
/// more than the base's copy: in a change under review it can be a link to `/dev/zero`.
fn differs(path: &Path, at_base: Option<&[u8]>) -> bool {
    use std::io::Read;
    let cap = at_base.map_or(0, <[u8]>::len) as u64 + 1;
    let read = |file: std::fs::File| {
        let mut bytes = Vec::new();
        file.take(cap).read_to_end(&mut bytes).ok()?;
        Some(bytes)
    };
    std::fs::File::open(path).ok().and_then(read).as_deref() != at_base
}

/// The two ends of the change under review.
#[derive(Clone, Copy)]
struct Change<'a> {
    /// The ref that the change will be merged into, as given.
    base: &'a str,
    /// The newest commit of the change: HEAD, or the right-hand side of a --history range.
    tip: &'a str,
}

/// In --diff mode the config comes from where HEAD forked from `base`: the change under review
/// must not be able to turn off the rules that review it. `--config` and `--no-config` still win.
fn load_base_config(
    args: &ScanArgs,
    root: &Path,
    Change { base, tip }: Change<'_>,
) -> Result<Option<Config>> {
    if args.no_config || args.config.is_some() {
        return load_config(args, root);
    }
    let name = ".dewtrap.toml";
    let at_base = git::file_at(root, &git::fork(root, base, tip)?, name);
    if differs(&root.join(name), at_base.as_deref()) {
        eprintln!(
            "dewtrap: warning: {name} differs from the base ({base}); using the base version"
        );
    }
    let config = at_base
        .map(|bytes| Config::from_bytes(&bytes, root, &format!("{base}:{name}")))
        .transpose()?;
    for w in config.iter().flat_map(Config::warnings) {
        eprintln!("dewtrap: warning: {w}");
    }
    Ok(config)
}

fn scan_cmd(args: &ScanArgs) -> Result<ExitCode> {
    if args.fix.is_some() && (args.staged || args.diff.is_some() || args.history.is_some()) {
        bail!(
            "cannot fix with --staged, --diff or --history: fixes are written to the working tree; run `dewtrap scan --fix` without them"
        );
    }
    let engine = Engine::new().require_reason(args.require_reason);
    let (mut findings, config) = if let Some(spec) = &args.history {
        history(args, &engine, spec)?
    } else if args.staged || args.diff.is_some() {
        let root = git::root()?;
        let change = args
            .diff
            .as_deref()
            .map(|base| Change { base, tip: "HEAD" });
        let config = match change {
            Some(change) => load_base_config(args, &root, change)?,
            None => load_config(args, &root)?,
        };
        let ignore = Ignores::new(&root, change)?;
        let target = match &args.diff {
            Some(base) => git::Target::Since(base.clone()),
            None => git::Target::Staged,
        };
        let keep = |p: &str| {
            !ignore.ignored(p)
                && !config
                    .as_ref()
                    .is_some_and(|c| c.excluded(&root.join(p), false))
        };
        let mut findings = Vec::new();
        git::sources(&root, &target, keep, |sources| {
            findings.extend(engine.scan_all(sources));
        })?;
        scan::sort(&mut findings); // a chunk of files at a time is sorted, not the whole
        (findings, config)
    } else {
        // A mistyped path would otherwise scan nothing and report a clean result.
        for p in &args.paths {
            std::fs::symlink_metadata(p).with_context(|| format!("cannot scan {p:?}"))?;
        }
        let start = args.paths.first().map_or(Path::new("."), PathBuf::as_path);
        let config = load_config(args, start)?;
        let files = walk(&args.paths, config.clone())?;
        (engine.scan_loaded(&files, |p| load(p)), config)
    };
    let warnings = config.as_ref().map(Config::warnings).unwrap_or_default();
    if let Some(c) = &config {
        c.apply(&mut findings);
    }
    let fail_on = args
        .fail_on
        .or(config.as_ref().and_then(Config::fail_on))
        .unwrap_or(Severity::P1);

    if let Some(path) = &args.write_baseline {
        let mut fps: Vec<&str> = findings.iter().map(|f| f.fingerprint.as_str()).collect();
        fps.sort_unstable();
        fps.dedup();
        write_new(path, &(fps.join("\n") + "\n"))
            .with_context(|| format!("cannot write baseline {}", path.display()))?;
        eprintln!(
            "dewtrap: wrote {} fingerprints to {}",
            fps.len(),
            path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let change = match (&args.diff, &args.history) {
        (Some(base), _) => Some(Change { base, tip: "HEAD" }),
        (None, spec) => spec.as_deref().and_then(change_of),
    };
    let known = match &args.baseline {
        Some(path) => read_baseline(path, change)
            .with_context(|| format!("cannot read baseline {}", path.display()))?,
        None => String::new(),
    };
    let known: HashSet<&str> = known.lines().map(str::trim).collect();
    findings.retain(|f| !known.contains(f.fingerprint.as_str()));

    let mut diff = None;
    if let Some(mode) = args.fix {
        let rescan = |s: &[Source]| {
            let mut f = engine.scan_all(s);
            if let Some(c) = &config {
                c.apply(&mut f);
            }
            f.retain(|f| !known.contains(f.fingerprint.as_str()));
            f
        };
        match fix::run(
            findings.clone(),
            &args.paths,
            mode == FixMode::Apply,
            rescan,
        ) {
            fix::Outcome::Diff(d) => diff = Some(d),
            fix::Outcome::Applied(left) => findings = left,
        }
    }

    let render = |format, color| match format {
        Format::Text => report::text(&findings, color),
        Format::Json => report::json(&findings, &warnings),
        Format::Sarif => report::sarif(&findings),
        Format::Md => report::markdown(&findings),
        Format::Github => report::github(&findings),
    };
    for (format, path) in &args.report {
        write_new(path, &render(*format, false))
            .with_context(|| format!("cannot write report {}", path.display()))?;
    }
    let out =
        diff.unwrap_or_else(|| render(args.format, use_color(args.color, args.output.is_some())));
    match &args.output {
        Some(path) => {
            write_new(path, &out)
                .with_context(|| format!("cannot write report {}", path.display()))?;
            eprintln!("{}", report::summary(&findings));
        }
        None => to_stdout(&out)?,
    }
    Ok(if fails(&findings, fail_on) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// Prints to stdout. A reader that stops early (`| head`) is not an error: `print!` panicked there
/// and turned the exit code into 101.
fn to_stdout(text: &str) -> Result<()> {
    use std::io::{ErrorKind, Write};
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != ErrorKind::BrokenPipe => Err(e).context("cannot write to stdout"),
        _ => Ok(()),
    }
}

/// Writes a report or a baseline, but never through a symlink: the scanned repo can hold a
/// `report.md` that points at `~/.ssh/authorized_keys`, and the report carries text it chose.
/// `/dev/stdout` is a link too, and is the user's own.
fn write_new(path: &Path, text: &str) -> std::io::Result<()> {
    let link = path.symlink_metadata().is_ok_and(|m| m.is_symlink());
    if link && !path.starts_with("/dev") {
        return Err(std::io::Error::other(
            "it is a symlink, which could point anywhere; delete it or name its target",
        ));
    }
    std::fs::write(path, text)
}

/// The change that a `--history` range (`base..tip`, `base...tip`, `base..`) names, if it is one.
fn change_of(spec: &str) -> Option<Change<'_>> {
    let (base, tip) = spec.split_once("..")?;
    let tip = tip.strip_prefix('.').unwrap_or(tip);
    let tip = if tip.is_empty() { "HEAD" } else { tip };
    (!base.is_empty()).then_some(Change { base, tip })
}

/// Most of a baseline read from disk: three million fingerprints.
const MAX_BASELINE_BYTES: u64 = 64 << 20;

/// The fingerprints file. With a base (--diff, a --history range) a file that git tracks is read
/// where the change forked from it, like the config and the ignore files: the change under review
/// must not be able to add its own findings to the baseline.
fn read_baseline(path: &Path, change: Option<Change<'_>>) -> Result<String> {
    use std::io::Read;
    let whole = || {
        let mut bytes = Vec::new();
        let file = std::fs::File::open(path)?;
        file.take(MAX_BASELINE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BASELINE_BYTES {
            bail!("larger than 64 MiB");
        }
        String::from_utf8(bytes).context("not valid UTF-8")
    };
    let Some(Change { base, tip }) = change else {
        return whole();
    };
    let root = git::root()?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let inside = parent.canonicalize().ok().and_then(|dir| {
        let rel = dir.strip_prefix(root.canonicalize().ok()?).ok()?;
        let rel = rel.join(path.file_name()?);
        Some(rel.to_str()?.replace(std::path::MAIN_SEPARATOR, "/"))
    });
    let Some(name) = inside else {
        return whole();
    };
    let at_base = git::file_at(&root, &git::fork(&root, base, tip)?, &name);
    if at_base.is_none()
        && !["HEAD", tip]
            .iter()
            .any(|c| git::exists_at(&root, c, &name))
    {
        return whole(); // not in git: made by the user or the CI job
    }
    let at_base = at_base.unwrap_or_default();
    if differs(path, Some(&at_base)) {
        eprintln!(
            "dewtrap: warning: baseline {} differs from the base ({base}); using the base version",
            report::printable(&name)
        );
    }
    Ok(String::from_utf8_lossy(&at_base).into_owned())
}

/// Findings on the lines each commit in `spec` added, newest commit first. For a range
/// (`base..HEAD`) the config comes from the base, as in --diff: the commits under review must not
/// turn off the rules that scan them. A single rev uses the working tree's config, as --staged does.
fn history(args: &ScanArgs, engine: &Engine, spec: &str) -> Result<(Vec<Finding>, Option<Config>)> {
    let root = git::root()?;
    let change = change_of(spec);
    let config = match change {
        Some(change) => load_base_config(args, &root, change)?,
        None => load_config(args, &root)?,
    };
    let ignore = Ignores::new(&root, change)?;
    let mut findings = Vec::new();
    // Each commit's sources are scanned at once and dropped, so only findings pile up.
    git::history(
        &root,
        spec,
        |p| {
            !ignore.ignored(p)
                && !config
                    .as_ref()
                    .is_some_and(|c| c.excluded(&root.join(p), false))
        },
        |commit, sources| {
            findings.extend(engine.scan_all(&sources).into_iter().map(|mut f| {
                f.commit = Some(commit.to_string());
                f
            }));
        },
    )?;
    Ok((findings, config))
}

/// See <https://no-color.org> and <https://bixense.com/clicolors/>; NO_COLOR wins over CLICOLOR_FORCE.
fn use_color(choice: ColorChoice, to_file: bool) -> bool {
    use std::io::IsTerminal;
    let set = |name| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    !to_file
        && match choice {
            ColorChoice::Always => true,
            ColorChoice::Never => false,
            ColorChoice::Auto => {
                !set("NO_COLOR") && (set("CLICOLOR_FORCE") || std::io::stdout().is_terminal())
            }
        }
}

fn fails(findings: &[Finding], threshold: Severity) -> bool {
    findings.iter().any(|f| f.severity <= threshold)
}

/// The `.dewtrapignore` files of a git-mode scan: the root's and one per directory above a
/// changed file, as the directory walk reads them. With a `base` (--diff, or a --history range)
/// each is read where HEAD forked from the base, like the config: the change under review must
/// not be able to list its own files as ignored. Files are read on first use, once per directory.
struct Ignores<'a> {
    root: &'a Path,
    /// The base as given, the commit where HEAD forked from it, and the ignore files in it.
    base: Option<(&'a str, String, HashSet<String>)>,
    /// Directory (`""` is the root, else `a/b`) to its patterns, if it has an ignore file.
    by_dir: std::cell::RefCell<std::collections::HashMap<String, Option<Gitignore>>>,
}

impl<'a> Ignores<'a> {
    /// # Errors
    ///
    /// `base` looks like an option, or git cannot find where HEAD forked from it.
    fn new(root: &'a Path, change: Option<Change<'a>>) -> Result<Self> {
        let base = match change {
            Some(Change { base, tip }) => {
                let fork = git::fork(root, base, tip)?;
                let files = git::files_named(root, &fork, IGNORE_FILE)?;
                Some((base, fork, files))
            }
            None => None,
        };
        Ok(Self {
            root,
            base,
            by_dir: std::cell::RefCell::default(),
        })
    }

    fn load(&self, dir: &str) -> Option<Gitignore> {
        let name = if dir.is_empty() {
            IGNORE_FILE.to_string()
        } else {
            format!("{dir}/{IGNORE_FILE}")
        };
        let on_disk = scan::read_settings(&self.root.join(&name)).ok();
        let bytes = match &self.base {
            None => on_disk,
            Some((base, fork, files)) => {
                let at_base = files
                    .contains(&name)
                    .then(|| git::file_at(self.root, fork, &name))
                    .flatten();
                if on_disk != at_base {
                    eprintln!(
                        "dewtrap: warning: {} differs from the base ({base}); using the base version",
                        report::printable(&name)
                    );
                }
                at_base
            }
        };
        bytes.map(|bytes| {
            let mut b = GitignoreBuilder::new(self.root.join(dir));
            for line in String::from_utf8_lossy(&bytes).lines() {
                let _ = b.add_line(None, line); // a bad pattern is skipped, as in the directory walk
            }
            b.build().unwrap_or_else(|_| Gitignore::empty())
        })
    }

    /// Whether the directory walk would skip `path` (repo-relative, `/`-separated): the path or
    /// one of the directories above it is ignored. Once a directory is ignored nothing below it
    /// can be re-included, since the walk never enters it.
    fn ignored(&self, path: &str) -> bool {
        let ends = path.match_indices('/').map(|(i, _)| i);
        ends.chain([path.len()])
            .any(|end| self.matches(&path[..end], end < path.len()))
    }

    /// Whether the ignore files above `path` ignore this one entry. The deepest file with a
    /// matching pattern decides, so a sub-directory can re-include (`!name`) a parent's pattern.
    fn matches(&self, path: &str, is_dir: bool) -> bool {
        let mut dir = path;
        loop {
            dir = dir.rsplit_once('/').map_or("", |(parent, _)| parent);
            let mut by_dir = self.by_dir.borrow_mut();
            let ignore = by_dir
                .entry(dir.to_string())
                .or_insert_with(|| self.load(dir));
            let below = path[dir.len()..].trim_start_matches('/');
            match ignore.as_ref().map(|i| i.matched(below, is_dir)) {
                Some(ignore::Match::Ignore(_)) => return true,
                Some(ignore::Match::Whitelist(_)) => return false,
                _ if dir.is_empty() => return false,
                _ => {}
            }
        }
    }
}

/// Walks paths honoring .gitignore, .dewtrapignore and the config's excludes. Hidden files are
/// scanned (.github, .cursor rules), `.git` is not, and symlinks are never followed.
///
/// # Errors
///
/// An ignore file is not a regular file or is over the size cap. Reading it anyway never ends when
/// it is a link to `/dev/zero`; leaving it out would scan what the user excluded.
fn walk(paths: &[PathBuf], config: Option<Config>) -> Result<Vec<PathBuf>> {
    let default = [PathBuf::from(".")];
    let paths = if paths.is_empty() {
        &default[..]
    } else {
        paths
    };
    // Excludes are relative to the config's directory, which is canonical: match them against
    // each entry's real path. Resolving the given paths once is enough, since no link below them
    // is followed. Joining the working directory instead missed `../proj` and a symlinked root.
    let roots: Vec<(PathBuf, PathBuf)> = paths
        .iter()
        .filter_map(|p| Some((p.clone(), p.canonicalize().ok()?)))
        .collect();
    let bad_ignore: Arc<Mutex<Option<anyhow::Error>>> = Arc::default();
    let check = |dir: &Path| -> Result<()> {
        for name in [".gitignore", IGNORE_FILE, ".git/info/exclude"] {
            let path = dir.join(name);
            match scan::check_settings(&path) {
                // Missing or in a directory we cannot enter: the walker reports or skips those.
                Err(e) if e.kind() == std::io::ErrorKind::Other => {
                    return Err(e).with_context(|| format!("cannot read ignore file {path:?}"));
                }
                _ => {}
            }
        }
        Ok(())
    };
    // The walker reads the ignore files of every directory above the paths as well.
    for dir in roots.iter().flat_map(|(_, real)| real.ancestors()) {
        check(dir)?;
    }
    let excluded = move |e: &ignore::DirEntry| {
        let is_dir = e.file_type().is_some_and(|t| t.is_dir());
        config.as_ref().is_some_and(|c| {
            roots
                .iter()
                .find_map(|(given, real)| Some(real.join(e.path().strip_prefix(given).ok()?)))
                .is_some_and(|real| c.excluded(&real, is_dir))
        })
    };
    let excluded = Arc::new(excluded);
    let given_file_excluded = excluded.clone();
    let mut b = ignore::WalkBuilder::new(&paths[0]);
    for p in &paths[1..] {
        b.add(p);
    }
    b.hidden(false)
        .follow_links(false)
        .require_git(false)
        // `.ignore` is ripgrep's file: in a scanned repo it hid files without being documented, and
        // only from a directory scan.
        .ignore(false)
        .add_custom_ignore_filename(IGNORE_FILE);
    let failed = bad_ignore.clone();
    b.filter_entry(move |e| {
        if e.file_name() == ".git" || excluded(e) {
            return false;
        }
        // Called before the walker enters a directory, so before it opens the files in question.
        let mut failed = lock(&failed);
        if failed.is_none() && e.file_type().is_some_and(|t| t.is_dir()) {
            *failed = check(e.path()).err();
        }
        failed.is_none()
    });
    let files = Mutex::new(Vec::new());
    // The parallel walker opens an ignore file only on entering its directory. The sequential one
    // opens it in ignored directories too, before `filter_entry` can stop it.
    b.build_parallel().run(|| {
        Box::new(|e| {
            match e {
                Err(e) => eprintln!("dewtrap: warning: not scanned: {:?}", e.to_string()),
                Ok(e) if e.file_type().is_some_and(|t| t.is_file()) => {
                    // The walker does not filter the paths it was given, so a file named on the
                    // command line (the pre-commit framework passes every changed file) is checked
                    // here, and named.
                    if e.depth() == 0 && given_file_excluded(&e) {
                        scan::warn_not_scanned(
                            &e.path().to_string_lossy(),
                            "excluded by the config",
                        );
                    } else {
                        lock(&files).push(e.into_path());
                    }
                }
                Ok(_) => {}
            }
            ignore::WalkState::Continue
        })
    });
    if let Some(e) = lock(&bad_ignore).take() {
        return Err(e);
    }
    let mut files = std::mem::take(&mut *lock(&files));
    files.sort_unstable(); // so warnings come in the same order every time
    Ok(files)
}

/// The value behind a mutex; a thread that panicked with it aborts the scan anyway.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Reads a file that [`walk`] found, under the name that findings show.
fn load(path: &Path) -> Option<Source> {
    let shown = path
        .strip_prefix("./")
        .unwrap_or(path)
        .to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/"); // on Unix a backslash is part of the name
    scan::load(path, shown)
}

/// git gives the hook one line per pushed ref: `<local ref> <local sha> <remote ref> <remote sha>`.
/// Scanning HEAD whatever was pushed let `git push origin other-branch` through unscanned.
const PRE_PUSH: &str = r#"#!/bin/sh
# installed by dewtrap
base=$(git rev-parse --verify -q '@{push}' || git rev-parse --verify -q origin/HEAD) || {
  echo 'dewtrap: warning: pre-push: nothing scanned: no upstream branch and no origin/HEAD to compare with (git push -u sets one)' >&2
  exit 0
}
status=0
while read -r _ new _ old; do
  case "$new" in *[!0]*) ;; *) continue ;; esac # a deleted branch: nothing is sent
  if [ "$new" = "$(git rev-parse HEAD)" ] && git merge-base "$base" HEAD >/dev/null; then
    dewtrap scan --diff "$base" </dev/null || status=$?
  else # another branch, a tag or an orphan branch: --diff compares HEAD with what it forked from
    git cat-file -e "$old^{commit}" 2>/dev/null || old=$base
    dewtrap scan --history="$old..$new" </dev/null || status=$?
  fi
done
exit "$status"
"#;

fn install_hooks(pre_push: bool, force: bool) -> Result<()> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "--git-path", "hooks"])
        .output()
        .context("cannot install hooks: cannot run git")?;
    if !out.status.success() {
        bail!("cannot install hooks: not inside a git repository");
    }
    let dir = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    std::fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let mut hooks = vec![(
        "pre-commit",
        "#!/bin/sh\n# installed by dewtrap\nexec dewtrap scan --staged\n",
    )];
    if pre_push {
        hooks.push(("pre-push", PRE_PUSH));
    }
    for (name, body) in hooks {
        let path = dir.join(name);
        // symlink_metadata: a dangling symlink counts too, and is replaced, never written through.
        if path.symlink_metadata().is_ok() {
            if !force {
                bail!(
                    "cannot install {}: it exists; rerun with --force to replace it",
                    path.display()
                );
            }
            std::fs::remove_file(&path)
                .with_context(|| format!("cannot replace {}", path.display()))?;
        }
        std::fs::write(&path, body).with_context(|| format!("cannot write {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .with_context(|| format!("cannot make {} executable", path.display()))?;
        }
        eprintln!("dewtrap: installed {}", path.display());
    }
    Ok(())
}
