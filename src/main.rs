use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use dewtrap::rules::{RULES, Severity};
use dewtrap::scan::{self, Engine, Finding, Source};
use dewtrap::{git, report};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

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
    /// Files or directories (default: current directory). Ignored with --staged or --diff.
    paths: Vec<PathBuf>,
    /// Scan only what is staged for the next commit, and only the added lines.
    #[arg(long, conflicts_with = "diff")]
    staged: bool,
    /// Scan only lines added on HEAD since it forked from REF (e.g. origin/main).
    #[arg(long, value_name = "REF")]
    diff: Option<String>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the report here instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Exit with 1 when a finding is at or above this severity.
    #[arg(long, default_value = "P1")]
    fail_on: Severity,
    /// Ignore findings whose fingerprint is listed in this file.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Write the fingerprints of all current findings to this file and exit 0.
    #[arg(long)]
    write_baseline: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
    Md,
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
        Command::Scan(args) => scan_cmd(args),
        Command::Rules => {
            for r in RULES {
                println!("{:<9} {:?}  {}", r.id, r.severity, r.message);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Explain { rule_id } => {
            let Some(r) = RULES.iter().find(|r| r.id.eq_ignore_ascii_case(&rule_id)) else {
                bail!("unknown rule {rule_id}; run `dewtrap rules`");
            };
            println!(
                "{} ({:?}) {}\n\nWhy: {}\nFix: {}",
                r.id, r.severity, r.message, r.why, r.fix
            );
            println!(
                "\nFlagged:\n  {}\nFine:\n  {}",
                r.bad.join("\n  "),
                r.good.join("\n  ")
            );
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

fn scan_cmd(args: ScanArgs) -> Result<ExitCode> {
    let sources = if args.staged || args.diff.is_some() {
        let root = git::root()?;
        let ignore = ignore_file(&root);
        let target = match &args.diff {
            Some(base) => git::Target::Since(base.clone()),
            None => git::Target::Staged,
        };
        git::sources(&root, &target, |p| {
            !ignore.matched_path_or_any_parents(p, false).is_ignore()
        })?
    } else {
        walk(&args.paths)
    };

    let mut findings = Engine::new().scan_all(&sources);

    if let Some(path) = &args.write_baseline {
        let mut fps: Vec<&str> = findings.iter().map(|f| f.fingerprint.as_str()).collect();
        fps.sort_unstable();
        fps.dedup();
        std::fs::write(path, fps.join("\n") + "\n")
            .with_context(|| format!("writing {}", path.display()))?;
        eprintln!(
            "dewtrap: wrote {} fingerprints to {}",
            fps.len(),
            path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(path) = &args.baseline {
        let known =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let known: HashSet<&str> = known.lines().map(str::trim).collect();
        findings.retain(|f| !known.contains(f.fingerprint.as_str()));
    }

    let out = match args.format {
        Format::Text => report::text(&findings),
        Format::Json => report::json(&findings),
        Format::Sarif => report::sarif(&findings),
        Format::Md => report::markdown(&findings),
    };
    match &args.output {
        Some(path) => {
            std::fs::write(path, out).with_context(|| format!("writing {}", path.display()))?;
            eprintln!("{}", report::summary(&findings));
        }
        None => print!("{out}"),
    }
    Ok(if fails(&findings, args.fail_on) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn fails(findings: &[Finding], threshold: Severity) -> bool {
    findings.iter().any(|f| f.severity <= threshold)
}

fn ignore_file(root: &Path) -> Gitignore {
    let mut b = GitignoreBuilder::new(root);
    b.add(root.join(IGNORE_FILE)); // a missing file just adds no patterns
    b.build().unwrap_or_else(|_| Gitignore::empty())
}

/// Walks paths honoring .gitignore and .dewtrapignore. Hidden files are scanned (.github, .cursor
/// rules), `.git` is not, and symlinks are never followed.
fn walk(paths: &[PathBuf]) -> Vec<Source> {
    let default = [PathBuf::from(".")];
    let paths = if paths.is_empty() {
        &default[..]
    } else {
        paths
    };
    let mut b = ignore::WalkBuilder::new(&paths[0]);
    for p in &paths[1..] {
        b.add(p);
    }
    b.hidden(false)
        .follow_links(false)
        .require_git(false)
        .add_custom_ignore_filename(IGNORE_FILE)
        .filter_entry(|e| e.file_name() != ".git");
    let files: Vec<PathBuf> = b
        .build()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
        .map(|e| e.into_path())
        .collect();
    use rayon::prelude::*;
    files
        .par_iter()
        .filter_map(|p| {
            let shown = p
                .strip_prefix("./")
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/");
            scan::load(p, shown)
        })
        .collect()
}

fn install_hooks(pre_push: bool, force: bool) -> Result<()> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "--git-path", "hooks"])
        .output()?;
    if !out.status.success() {
        bail!("not inside a git repository");
    }
    let dir = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    std::fs::create_dir_all(&dir)?;
    let mut hooks = vec![(
        "pre-commit",
        "#!/bin/sh\n# installed by dewtrap\nexec dewtrap scan --staged\n",
    )];
    if pre_push {
        hooks.push((
            "pre-push",
            "#!/bin/sh\n# installed by dewtrap\n\
             base=$(git rev-parse --verify -q '@{push}' || git rev-parse --verify -q origin/HEAD) || exit 0\n\
             exec dewtrap scan --diff \"$base\"\n",
        ));
    }
    for (name, body) in hooks {
        let path = dir.join(name);
        if path.exists() && !force {
            bail!(
                "{} exists; rerun with --force to replace it",
                path.display()
            );
        }
        std::fs::write(&path, body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        }
        eprintln!("dewtrap: installed {}", path.display());
    }
    Ok(())
}
