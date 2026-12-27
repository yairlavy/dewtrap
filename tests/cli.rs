//! End-to-end: the real binary against a real git repository.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed unwrap is a failed test"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dewtrap-it-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "user.email", "t@example.com"],
        &["config", "user.name", "t"],
        &["config", "commit.gpgsign", "false"],
    ] {
        git(&dir, args);
    }
    dir
}

fn git(dir: &Path, args: &[&str]) {
    let s = Command::new("git")
        .args(args)
        .current_dir(dir)
        .status()
        .unwrap();
    assert!(s.success(), "git {args:?}");
}

fn dewtrap(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dewtrap"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap()
}

#[test]
fn staged_mode_reports_only_added_lines_and_sets_exit_code() {
    let dir = repo("staged");
    std::fs::write(dir.join("app.py"), "eval(old)\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "init"]);

    std::fs::write(
        dir.join("app.py"),
        "eval(old)\nos.system(f\"ping {host}\")\n",
    )
    .unwrap();
    git(&dir, &["add", "."]);
    std::fs::write(dir.join("app.py"), "clean = 1\n").unwrap(); // unstaged edit must not hide the staged one

    let out = dewtrap(&dir, &["scan", "--staged", "--format", "json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids: Vec<_> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["INJ-003"]); // the old eval on line 1 is not part of this change
}

/// A value is followed through a variable from a line the change did not touch, the finding stands
/// on the added line, and a suppression there still works.
#[test]
fn a_followed_variable_is_reported_on_the_added_line_only() {
    let dir = repo("flow");
    let source = "def f():\n    path = request.args[\"p\"]\n    old = open(path)\n";
    std::fs::write(dir.join("app.py"), source).unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "init"]);

    let findings = |line: &str| {
        std::fs::write(dir.join("app.py"), format!("{source}{line}\n")).unwrap();
        git(&dir, &["add", "."]);
        let out = dewtrap(&dir, &["scan", "--staged", "--format", "json"]);
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule_id"] == "INJ-010")
            .map(|f| (f["line"].as_u64().unwrap(), f["column"].as_u64().unwrap()))
            .collect::<Vec<_>>()
    };
    assert_eq!(findings("    new = open(path)"), [(4, 16)]);
    assert!(findings("    new = open(path)  # dewtrap:ignore INJ-010 reason=test").is_empty());
}

#[test]
fn diff_mode_and_fail_on_threshold() {
    let dir = repo("diff");
    std::fs::write(dir.join("a.js"), "ok()\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "init"]);
    git(&dir, &["checkout", "-qb", "feat"]);
    std::fs::write(dir.join("a.js"), "ok()\ntry { x() } catch (e) {}\n").unwrap();
    git(&dir, &["commit", "-qam", "add"]);

    assert_eq!(
        dewtrap(&dir, &["scan", "--diff", "main"]).status.code(),
        Some(0)
    ); // P3 < default P1
    assert_eq!(
        dewtrap(&dir, &["scan", "--diff", "main", "--fail-on", "P3"])
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn baseline_hides_known_findings() {
    let dir = repo("baseline");
    std::fs::write(dir.join("a.py"), "eval(x)\n").unwrap();
    assert_eq!(
        dewtrap(&dir, &["scan", "--write-baseline", "base.txt"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        dewtrap(&dir, &["scan", "--baseline", "base.txt"])
            .status
            .code(),
        Some(0)
    );
    std::fs::write(dir.join("b.py"), "eval(y)\n").unwrap();
    assert_eq!(
        dewtrap(&dir, &["scan", "--baseline", "base.txt"])
            .status
            .code(),
        Some(1)
    );
}

/// A change that adds its own finding's fingerprint to the baseline does not hide it: with a base,
/// the baseline is read from there, like the config and the ignore files.
#[test]
fn diff_and_history_use_the_baseline_from_the_base() {
    let dir = repo("baseline-base");
    std::fs::write(dir.join("old.py"), "x = 1\n").unwrap();
    std::fs::write(dir.join("known.txt"), "").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    git(&dir, &["branch", "base"]);
    std::fs::write(dir.join("a.py"), "eval(x)\n").unwrap();
    for name in ["known.txt", "added.txt", "job.txt"] {
        let out = dewtrap(&dir, &["scan", "a.py", "--write-baseline", name]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    }
    git(&dir, &["add", "a.py", "known.txt", "added.txt"]);
    git(&dir, &["commit", "-qm", "change"]);
    for mode in ["--diff=base", "--history=base..HEAD"] {
        for name in ["known.txt", "added.txt"] {
            let out = dewtrap(&dir, &["scan", mode, "--baseline", name]);
            assert_eq!(out.status.code(), Some(1), "{mode} {name}: {out:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("using the base version"), "{stderr}");
        }
        // Not in git, so made by the user or the CI job: read from disk. So is one with no base.
        let out = dewtrap(&dir, &["scan", mode, "--baseline", "job.txt"]);
        assert_eq!(out.status.code(), Some(0), "{mode}: {out:?}");
        assert!(!String::from_utf8_lossy(&out.stderr).contains("base version"));
        // The path is the user's, relative to the working directory, not to the repo's root.
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let out = dewtrap(&sub, &["scan", mode, "--baseline", "../known.txt"]);
        assert_eq!(out.status.code(), Some(1), "{mode}: {out:?}");
    }
    let out = dewtrap(&dir, &["scan", "a.py", "--baseline", "known.txt"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    // A change can turn the file into a link to one that never ends.
    #[cfg(target_os = "linux")]
    {
        let known = dir.join("known.txt");
        std::fs::remove_file(&known).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &known).unwrap();
        for (args, code) in [
            ("--diff=base --baseline known.txt", 1),
            ("a.py --baseline known.txt", 2),
        ] {
            let bin = env!("CARGO_BIN_EXE_dewtrap");
            let out = Command::new("sh")
                .args([
                    "-c",
                    &format!("ulimit -v 4000000; exec '{bin}' scan {args}"),
                ])
                .current_dir(&dir)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{args}: {stderr}");
            assert!(!stderr.contains("memory"), "{args}: {stderr}");
        }
        git(&dir, &["checkout", "-q", "known.txt"]);
    }
    // Once the baseline is in the base it counts.
    git(&dir, &["branch", "-f", "base"]);
    std::fs::write(dir.join("a.py"), "x = 1\neval(x)\n").unwrap();
    git(&dir, &["commit", "-qam", "move"]);
    let out = dewtrap(&dir, &["scan", "--diff=base~1", "--baseline", "known.txt"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let out = dewtrap(&dir, &["scan", "--diff=base", "--baseline", "known.txt"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}

#[test]
fn ignore_file_and_hook_install() {
    let dir = repo("hook");
    std::fs::create_dir_all(dir.join("fixtures")).unwrap();
    std::fs::write(dir.join("fixtures/bad.py"), "eval(x)\n").unwrap();
    std::fs::write(dir.join(".dewtrapignore"), "fixtures/\n").unwrap();
    assert_eq!(dewtrap(&dir, &["scan"]).status.code(), Some(0));

    assert!(
        dewtrap(&dir, &["hook", "install", "--pre-push"])
            .status
            .success()
    );
    assert!(dir.join(".git/hooks/pre-commit").exists() && dir.join(".git/hooks/pre-push").exists());
    assert_eq!(dewtrap(&dir, &["hook", "install"]).status.code(), Some(2)); // refuses to overwrite
}

/// With nothing to compare against, the pre-push hook lets the push through, and used to do so
/// without a word: a check that did not run read as a check that passed.
#[cfg(unix)]
#[test]
fn pre_push_hook_says_when_it_has_nothing_to_compare_with() {
    let dir = repo("pre-push-no-upstream");
    std::fs::write(dir.join("a.py"), "eval(x)\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "one"]);
    assert!(
        dewtrap(&dir, &["hook", "install", "--pre-push"])
            .status
            .success()
    );
    std::fs::remove_file(dir.join(".git/hooks/pre-commit")).unwrap(); // not under test here
    let hook = dir.join(".git/hooks/pre-push");
    // One line per ref on stdin, as git runs it.
    let push = |new: &str| {
        // The hook calls `dewtrap` by name: put this build first on PATH.
        let bin = Path::new(env!("CARGO_BIN_EXE_dewtrap")).parent().unwrap();
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        let none = "0".repeat(40);
        let refs = dir.join(".git/pushed-refs");
        std::fs::write(&refs, format!("refs/heads/x {new} refs/heads/x {none}\n")).unwrap();
        Command::new(&hook)
            .current_dir(&dir)
            .env("PATH", path)
            .stdin(std::fs::File::open(&refs).unwrap())
            .output()
            .unwrap()
    };
    let run = || push(&git_out(&dir, &["rev-parse", "HEAD"]));
    let out = run();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("warning: pre-push: nothing scanned"), "{err}");

    // With something to compare against it scans, and blocks the push on the finding.
    git(&dir, &["update-ref", "refs/remotes/origin/HEAD", "HEAD"]);
    std::fs::write(dir.join("b.py"), "eval(y)\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "two"]);
    let out = run();
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(1), "{all}");
    assert!(
        all.contains("b.py") && !all.contains("nothing scanned"),
        "{all}"
    );

    // Another branch than the one checked out: what is pushed is scanned, not HEAD.
    git(&dir, &["checkout", "-q", "-b", "other", "origin/HEAD"]);
    std::fs::write(dir.join("c.py"), "eval(z)\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "other"]);
    let other = git_out(&dir, &["rev-parse", "HEAD"]);
    git(&dir, &["checkout", "-q", "--detach", "origin/HEAD"]);
    let out = push(&other);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(1), "{text} {out:?}");
    assert!(text.contains("c.py") && !text.contains("b.py"), "{text}");
    // Deleting a branch sends nothing.
    assert_eq!(push(&"0".repeat(40)).status.code(), Some(0));

    // A branch that shares no history with HEAD (gh-pages), checked out or not: scanned, not refused.
    git(&dir, &["checkout", "-q", "--orphan", "pages"]);
    git(&dir, &["rm", "-qrf", "."]);
    std::fs::write(dir.join("index.html"), "ok\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "pages"]);
    let clean = git_out(&dir, &["rev-parse", "HEAD"]);
    std::fs::write(dir.join("p.py"), "eval(p)\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "pages 2"]);
    let bad = git_out(&dir, &["rev-parse", "HEAD"]);
    for checkout in [bad.as_str(), "origin/HEAD"] {
        git(&dir, &["checkout", "-q", "--detach", checkout]);
        let out = push(&clean);
        assert_eq!(out.status.code(), Some(0), "{checkout}: {out:?}");
        let out = push(&bad);
        assert_eq!(out.status.code(), Some(1), "{checkout}: {out:?}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("p.py"));
    }
}

/// The config of a range comes from where its own right-hand side forked, not from where HEAD did:
/// HEAD can be elsewhere, or share no history with either end.
#[test]
fn a_history_range_is_judged_by_its_own_base_wherever_head_is() {
    let dir = repo("range-elsewhere");
    std::fs::write(dir.join("a.txt"), "main\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "main"]);
    let main = git_out(&dir, &["rev-parse", "HEAD"]);
    git(&dir, &["checkout", "-q", "--orphan", "pages"]);
    git(&dir, &["rm", "-qrf", "."]);
    std::fs::write(dir.join(".dewtrap.toml"), "[severity]\nINJ = \"P3\"\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "pages"]);
    git(&dir, &["branch", "pages-base"]);
    std::fs::write(dir.join("b.py"), "eval(x)\n").unwrap();
    std::fs::write(dir.join(".dewtrap.toml"), "[rules]\ndisable = [\"INJ\"]\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "more pages"]);
    git(&dir, &["checkout", "-q", "--detach", &main]);
    for range in ["pages-base..pages", "pages-base...pages"] {
        let out = dewtrap(&dir, &["scan", &format!("--history={range}")]);
        // P3 is the base's config; the change's own would hide the finding.
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("P3 INJ-005"), "{range}: {out:?}");
        assert_eq!(out.status.code(), Some(0), "{range}: {out:?}");
    }
    // No common history at all: the base itself decides.
    let out = dewtrap(&dir, &["scan", &format!("--history={main}..pages")]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

/// One scan can write several reports: CI wants the log, a Markdown summary and SARIF, and ran
/// the whole scan once per format.
#[test]
fn extra_reports_come_from_the_same_scan() {
    let dir = repo("reports");
    std::fs::write(dir.join("a.py"), "eval(x)\n").unwrap();
    let out = dewtrap(
        &dir,
        &[
            "scan",
            "--report",
            "md=plan.md",
            "--report",
            "SARIF=out.sarif",
            "--report",
            "json=f.json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    // The main report is unchanged: text on stdout.
    assert!(String::from_utf8_lossy(&out.stdout).contains("--> a.py:1:1"));
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    assert!(read("plan.md").starts_with("# dewtrap fix plan"));
    let sarif: serde_json::Value = serde_json::from_str(&read("out.sarif")).unwrap();
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "INJ-005");
    let json: serde_json::Value = serde_json::from_str(&read("f.json")).unwrap();
    // The report files are not themselves findings of the scan that wrote them.
    assert_eq!(json["findings"].as_array().unwrap().len(), 1);

    for bad in ["md", "md=", "nope=x.txt"] {
        let out = dewtrap(&dir, &["scan", "--report", bad]);
        assert_eq!(out.status.code(), Some(2), "{bad}");
    }
    // A report that cannot be written is an error, not a scan that looks finished.
    let out = dewtrap(&dir, &["scan", "--report", "md=no-such-dir/plan.md"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot write report"));
}

#[test]
fn errors_exit_with_2() {
    let dir = repo("err");
    assert_eq!(dewtrap(&dir, &["explain", "NOPE-1"]).status.code(), Some(2));
    assert_eq!(
        dewtrap(&dir, &["scan", "--diff", "no-such-ref"])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn config_file_and_expiring_suppressions() {
    let dir = repo("config");
    std::fs::create_dir_all(dir.join("vendor")).unwrap();
    std::fs::write(dir.join("vendor/lib.py"), "eval(v)\n").unwrap();
    std::fs::write(
        dir.join("a.py"),
        "eval(x)\nos.system(f\"ping {h}\")  # dewtrap:ignore INJ-003 reason=\"old\" expires=2000-01-01\n",
    )
    .unwrap();
    std::fs::write(
        dir.join(".dewtrap.toml"),
        "[rules]\ndisable = [\"INJ-005\", \"SEC-001\"]\n\n[severity]\n\"INJ-003\" = \"P3\"\n\n\
         [scan]\nexclude = [\"vendor/**\"]\nfail_on = \"P2\"\n",
    )
    .unwrap();

    let out = dewtrap(&dir, &["scan", "--format", "json"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}"); // INJ-003 lowered to P3, under fail_on P2
    assert!(stderr.contains("disables P0 rules: SEC-001"), "{stderr}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let found: Vec<_> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule_id"].as_str().unwrap(),
                f["severity"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(found, [("INJ-003", "P3")]); // expired suppression; eval and vendor/ are off
    assert!(
        v["config_warnings"][0]
            .as_str()
            .unwrap()
            .contains("SEC-001")
    );

    // --fail-on beats the config; --no-config brings back eval, vendor/ and INJ-003 at P1.
    assert_eq!(
        dewtrap(&dir, &["scan", "--fail-on", "P3"]).status.code(),
        Some(1)
    );
    let out = dewtrap(&dir, &["scan", "--no-config", "--format", "json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["findings"].as_array().unwrap().len(), 3);
    assert_eq!(out.status.code(), Some(1));

    // The config is found from a subdirectory and applies to staged scans too.
    git(&dir, &["add", "."]);
    let sub = dir.join("vendor");
    assert_eq!(dewtrap(&sub, &["scan", "--staged"]).status.code(), Some(0));

    std::fs::write(
        dir.join(".dewtrap.toml"),
        "[rules]\ndisable = [\"FOO-001\"]\n",
    )
    .unwrap();
    let out = dewtrap(&dir, &["scan"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("dewtrap: error: cannot load config .dewtrap.toml: unknown rule ID FOO-001"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::write(dir.join("other.toml"), "[scan]\ncolour = 1\n").unwrap();
    assert_eq!(
        dewtrap(&dir, &["scan", "--config", "other.toml"])
            .status
            .code(),
        Some(2)
    );
}

/// `[scan] exclude` applies however the scanned path is spelled: from another directory with
/// `..`, through a symlinked root, and for a file named on the command line (which is reported,
/// not silently dropped).
#[test]
fn excludes_apply_to_any_spelling_of_the_path() {
    let dir = repo("exclude-spelling");
    std::fs::create_dir_all(dir.join("proj/vendor")).unwrap();
    std::fs::create_dir_all(dir.join("other")).unwrap();
    std::fs::write(
        dir.join("proj/.dewtrap.toml"),
        "[scan]\nexclude = [\"vendor/**\"]\n",
    )
    .unwrap();
    std::fs::write(dir.join("proj/vendor/a.py"), "eval(vendored)\n").unwrap();
    std::fs::write(dir.join("proj/app.py"), "eval(own)\n").unwrap();
    let files = |cwd: &Path, args: &[&str]| {
        let out = dewtrap(cwd, &[&["scan", "--format", "json"], args].concat());
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let files: Vec<String> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["file"].as_str().unwrap().to_string())
            .collect();
        (files, stderr)
    };
    assert_eq!(files(&dir.join("proj"), &[]).0, ["app.py"]);
    assert_eq!(
        files(&dir.join("other"), &["../proj"]).0,
        ["../proj/app.py"]
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(dir.join("proj"), dir.join("link")).unwrap();
        assert_eq!(files(&dir, &["link"]).0, ["link/app.py"]);
    }
    // Named files, as the pre-commit framework passes them.
    let (found, stderr) = files(&dir, &["proj/app.py", "proj/vendor/a.py"]);
    assert_eq!(found, ["proj/app.py"]);
    assert!(
        stderr.contains("not scanned: proj/vendor/a.py: excluded by the config"),
        "{stderr}"
    );
}

/// The pre-commit framework appends file names to the command, so the hook ends its arguments
/// with "--": a file named like an option must be scanned as a file, not obeyed.
#[test]
fn a_file_named_like_an_option_is_a_path_after_the_separator() {
    let hook = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.pre-commit-hooks.yaml"
    ))
    .unwrap()
    .replace("\r\n", "\n"); // a Windows checkout may hold CRLF
    assert!(hook.contains("entry: dewtrap scan\n"), "{hook}");
    assert!(hook.contains("\n  args: [\"--\"]"), "{hook}");

    let dir = repo("option-name");
    std::fs::write(dir.join("evil.py"), "eval(user_input)\n").unwrap();
    let name = "--write-baseline=x";
    if std::fs::write(dir.join(name), "plain text\n").is_err() {
        return; // the file system refuses the name
    }
    // What the hook runs: entry, args, then the file names.
    let out = dewtrap(&dir, &["scan", "--", name, "evil.py"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("INJ-005"));
    assert!(!dir.join("x").exists(), "the name was read as an option");
    // Without the separator the name is an option: the scan writes a baseline and passes.
    let out = dewtrap(&dir, &["scan", name, "evil.py"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(dir.join("x").exists());
}

/// A repo's local git config must not make dewtrap run commands (fsmonitor, textconv, external diff).
#[cfg(unix)]
#[test]
fn hostile_git_config_runs_nothing() {
    let dir = repo("hostile-config");
    std::fs::write(dir.join("a.py"), "x = 1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "init"]);
    std::fs::write(dir.join("a.py"), "x = 1\ny = 2\n").unwrap();
    std::fs::write(dir.join(".gitattributes"), "*.py diff=evil\n").unwrap();
    git(&dir, &["add", "."]);
    let marker = |name: &str| dir.join(format!("pwned-{name}"));
    let touch = |name: &str| format!("touch '{}'; false", marker(name).display());
    git(&dir, &["config", "core.fsmonitor", &touch("fsmonitor")]);
    git(&dir, &["config", "diff.external", &touch("external")]);
    git(
        &dir,
        &[
            "config",
            "diff.evil.textconv",
            &format!("sh -c \"{}\"; cat", touch("textconv").replace('\'', "")),
        ],
    );

    dewtrap(&dir, &["scan", "--staged"]);
    git(
        &dir,
        &["-c", "core.fsmonitor=false", "commit", "-qm", "second"],
    );
    dewtrap(&dir, &["scan", "--diff", "HEAD~1"]);

    for name in ["fsmonitor", "external", "textconv"] {
        assert!(!marker(name).exists(), "git ran the {name} command");
    }
}

/// In a partial clone git fetches a missing object by itself, with the ssh command and from the URL
/// that the scanned repo's config names.
#[cfg(unix)]
#[test]
fn a_partial_clone_makes_no_network_call_and_runs_no_ssh_command() {
    use std::os::unix::fs::PermissionsExt;
    let dir = repo("lazy-fetch");
    std::fs::write(dir.join("a.py"), "eval(x)\n").unwrap();
    git(&dir, &["add", "."]);
    let blob = git_out(&dir, &["rev-parse", ":a.py"]);
    let bin = dir.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let marker = dir.join("ran");
    let ssh = bin.join("ssh");
    std::fs::write(
        &ssh,
        format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    for (key, value) in [
        ("core.repositoryformatversion", "1"),
        ("extensions.partialClone", "origin"),
        ("remote.origin.url", "ssh://attacker.invalid/x"),
        ("remote.origin.promisor", "true"),
        ("core.sshCommand", ssh.to_str().unwrap()),
    ] {
        git(&dir, &["config", key, value]);
    }
    std::fs::remove_file(dir.join(".git/objects").join(&blob[..2]).join(&blob[2..])).unwrap();
    let path = std::env::var("PATH").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_dewtrap"))
        .args(["scan", "--staged"])
        .current_dir(&dir)
        .env("PATH", format!("{}:{path}", bin.display()))
        .env_remove("GIT_SSH_COMMAND")
        .env_remove("GIT_SSH")
        .output()
        .unwrap();
    assert!(!marker.exists(), "git ran the repo's ssh command");
    // The object is missing, so the scan did not happen, and says so.
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("partial clone"), "{stderr}");
}

/// In --diff mode the config comes from where the branch forked: a change under review cannot
/// switch off the rules that review it.
#[test]
fn diff_mode_uses_the_config_from_the_base() {
    let dir = repo("config-base");
    std::fs::write(dir.join(".dewtrap.toml"), "[rules]\ndisable = [\"SLOP\"]\n").unwrap();
    std::fs::write(dir.join("app.py"), "x = 1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    git(&dir, &["branch", "base"]);
    // The PR turns off INJ in the config and adds an eval; the base config disables SLOP only.
    std::fs::write(
        dir.join(".dewtrap.toml"),
        "[rules]\ndisable = [\"INJ\", \"SLOP\"]\n",
    )
    .unwrap();
    std::fs::write(dir.join("app.py"), "x = 1\neval(user_input)\n").unwrap();
    git(&dir, &["commit", "-qam", "pr"]);

    let out = dewtrap(&dir, &["scan", "--diff", "base"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("INJ-005"),
        "base config must apply:\n{stdout}"
    );
    assert!(stderr.contains("differs from the base"), "{stderr}");
    assert_eq!(out.status.code(), Some(1));

    // --config still wins: an explicit file is the caller's choice.
    let out = dewtrap(
        &dir,
        &["scan", "--diff", "base", "--config", ".dewtrap.toml"],
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("INJ-005"));
}

/// `--config` takes what the user names, a pipe included; only a config that dewtrap finds in the
/// repository has to be a regular file.
#[cfg(unix)]
#[test]
fn a_config_given_by_the_user_can_be_a_pipe() {
    let dir = repo("config-pipe");
    std::fs::write(dir.join("a.py"), "eval(x)\n").unwrap();
    let bin = env!("CARGO_BIN_EXE_dewtrap");
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "printf '[severity]\\nINJ = \"P3\"\\n' | '{bin}' scan a.py --config /dev/stdin"
        ))
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("P3 INJ-005"));
}

/// ripgrep's `.ignore` is not one of dewtrap's files: it hid findings from a directory scan only.
#[test]
fn a_ripgrep_ignore_file_hides_nothing() {
    let dir = repo("rg-ignore");
    std::fs::write(dir.join("a.py"), "eval(x)\n").unwrap();
    std::fs::write(dir.join(".ignore"), "*.py\n").unwrap();
    let out = dewtrap(&dir, &["scan", "."]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

/// A `.dewtrapignore` in a sub-directory counts in every mode, as it does in a directory scan:
/// the git modes read only the root's, so the same content was clean in one mode and not in
/// another. With a base, the nested file comes from the base like the root's.
#[test]
fn nested_ignore_files_count_in_git_modes() {
    let dir = repo("ignore-nested");
    std::fs::create_dir_all(dir.join("pkg/gen/keep")).unwrap();
    std::fs::create_dir_all(dir.join("pkg/sub")).unwrap();
    std::fs::write(dir.join("pkg/.dewtrapignore"), "gen/\n*.tmp.py\n").unwrap();
    std::fs::write(dir.join("pkg/gen/keep/.dewtrapignore"), "!kept.py\n").unwrap();
    std::fs::write(dir.join("pkg/sub/.dewtrapignore"), "!ok.tmp.py\n").unwrap();
    std::fs::write(dir.join("app.py"), "x = 1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    git(&dir, &["branch", "base"]);
    for name in [
        "pkg/gen/out.py",
        "pkg/gen/keep/kept.py",
        "pkg/src.py",
        "pkg/sub/ok.tmp.py",
        "pkg/sub/no.tmp.py",
        "gen/top.py",
    ] {
        std::fs::create_dir_all(dir.join(name).parent().unwrap()).unwrap();
        std::fs::write(dir.join(name), "eval(x)\n").unwrap();
    }
    // The change also tries to ignore its own file from a nested ignore file.
    std::fs::create_dir_all(dir.join("lib")).unwrap();
    std::fs::write(dir.join("lib/.dewtrapignore"), "evil.py\n").unwrap();
    std::fs::write(dir.join("lib/evil.py"), "eval(x)\n").unwrap();
    git(&dir, &["add", "."]);
    let files = |args: &[&str]| {
        let out = dewtrap(&dir, &[&["scan", "--format", "json"], args].concat());
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect(&stderr);
        let mut files: Vec<String> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["file"].as_str().unwrap().to_string())
            .collect();
        files.sort();
        (files, stderr)
    };
    // gen/ is ignored only below pkg/, and nothing under an ignored directory comes back
    // (kept.py); a deeper file does re-include a parent's file pattern (ok.tmp.py).
    let own = ["gen/top.py", "pkg/src.py", "pkg/sub/ok.tmp.py"];
    assert_eq!(files(&[]).0, own);
    assert_eq!(files(&["--staged"]).0, own);

    git(&dir, &["commit", "-qm", "pr"]);
    let reviewed = [
        "gen/top.py",
        "lib/evil.py",
        "pkg/src.py",
        "pkg/sub/ok.tmp.py",
    ];
    for mode in [&["--diff", "base"][..], &["--history=base..HEAD"]] {
        let (found, stderr) = files(mode);
        assert_eq!(found, reviewed, "{mode:?}");
        assert!(
            stderr.contains("lib/.dewtrapignore differs from the base"),
            "{mode:?}: {stderr}"
        );
    }
}

/// Metamorphic: files that are entirely new are the same content in every mode, so a directory
/// scan, `--staged`, `--diff` and `--history` must report the same findings on them. Each mode
/// gets the content another way (disk, the index, a blob, rebuilt from a patch), and every bug
/// that made one of them skip a file (renames, stage names, nested ignore files, UTF-16) broke
/// this equality. The corpus is every rule's own `bad` examples plus the odd files.
#[test]
fn every_mode_reports_the_same_findings_for_new_files() {
    use dewtrap::rules::{RULES, Scope};
    let dir = repo("modes-agree");
    std::fs::create_dir_all(dir.join("pkg")).unwrap();
    std::fs::write(dir.join("pkg/.dewtrapignore"), "gen/\n").unwrap();
    std::fs::write(dir.join("README.md"), "base\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    git(&dir, &["branch", "base"]);

    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for (scope, path) in [
        (Scope::Any, "all/notes.txt"),
        (Scope::Py, "all/app.py"),
        (Scope::Js, "all/app.ts"),
        (Scope::PyJs, "all/both.py"),
        (Scope::Workflow, ".github/workflows/ci.yml"),
        (Scope::C, "all/main.c"),
        (Scope::Script, "all/run.sh"),
        (Scope::Config, "all/k8s.yaml"),
    ] {
        let rules = RULES.iter().filter(|r| r.scope == scope);
        let text: String = rules
            .flat_map(|r| r.bad.iter())
            .map(|b| format!("{b}\n"))
            .collect();
        files.push((path.into(), text.into_bytes()));
    }
    let utf16 =
        |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let line = "result = eval(data)\n";
    files.extend([
        ("with space/a b.py".to_string(), line.as_bytes().to_vec()),
        (
            "crlf.py".into(),
            line.replace('\n', "\r\n").repeat(3).into_bytes(),
        ),
        ("bom.py".into(), format!("\u{feff}{line}").into_bytes()),
        ("u16.py".into(), [&[0xff, 0xfe][..], &utf16(line)].concat()),
        ("u16-no-bom.py".into(), utf16(&line.repeat(40))),
        (
            "bin/tool".into(),
            format!("#!/usr/bin/env python3\n{line}").into_bytes(),
        ),
        ("pkg/src.py".into(), line.as_bytes().to_vec()),
        ("pkg/gen/out.py".into(), line.as_bytes().to_vec()), // ignored by pkg/.dewtrapignore
        ("no-newline.py".into(), line.trim_end().as_bytes().to_vec()),
        (
            "bare-cr.py".into(),
            format!("# dewtrap:ignore\r{line}").into_bytes(),
        ),
        (
            "line-separator.js".into(),
            "db.query(\"SELECT * FROM t \u{2028} WHERE a=\" + name)\n".into(),
        ),
        (
            // U+4E0A and U+4E22 are made of bytes that are ASCII, one of them a line feed or a quote.
            "u16-chinese.js".into(),
            [
                &[0xff, 0xfe][..],
                &utf16("// \u{4e0a}\ndb.query(\"SELECT \u{4e22} FROM t WHERE a=\" + name)\n"),
            ]
            .concat(),
        ),
        (
            "zero-byte.sh".into(),
            b"#!/bin/sh\ne\0val \"$cmd\"\n".to_vec(),
        ),
        (
            "control.py".into(),
            [&b"# "[..], &b"\x01".repeat(900), b"\n", line.as_bytes()].concat(),
        ),
    ]);
    for (path, bytes) in &files {
        std::fs::create_dir_all(dir.join(path).parent().unwrap()).unwrap();
        std::fs::write(dir.join(path), bytes).unwrap();
    }

    let scan = |args: &[&str]| {
        let out = dewtrap(&dir, &[&["scan", "--format", "json"], args].concat());
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect(&stderr);
        let mut found: Vec<String> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                let mut f = f.clone();
                f.as_object_mut().unwrap().remove("commit"); // only --history has it
                f.to_string()
            })
            .collect();
        found.sort();
        found
    };
    let directory = scan(&[]);
    // Every rule is in the corpus, and the ignored file is not.
    for r in RULES {
        let id = format!("\"rule_id\":\"{}\"", r.id);
        assert!(
            directory.iter().any(|f| f.contains(&id)),
            "{} not found",
            r.id
        );
    }
    assert!(!directory.iter().any(|f| f.contains("pkg/gen/")));
    for odd in [
        "with space/a b.py",
        "crlf.py",
        "bom.py",
        "u16.py",
        "u16-no-bom.py",
        "pkg/src.py",
        "no-newline.py",
        "bare-cr.py",
        "line-separator.js",
        "u16-chinese.js",
        "zero-byte.sh",
        "control.py",
    ] {
        let file = format!("\"file\":\"{odd}\"");
        assert!(
            directory.iter().any(|f| f.contains(&file)),
            "{odd} not found"
        );
    }

    git(&dir, &["add", "-A"]);
    assert_eq!(scan(&["--staged"]), directory, "--staged");
    git(&dir, &["commit", "-qm", "change"]);
    assert_eq!(scan(&["--diff", "base"]), directory, "--diff");
    assert_eq!(scan(&["--history=base..HEAD"]), directory, "--history");
}

/// The ignore file is read from the base too: a change under review cannot list its own files
/// in `.dewtrapignore` to keep them out of the scan that reviews it.
#[test]
fn diff_and_history_use_the_ignore_file_from_the_base() {
    let dir = repo("ignore-base");
    std::fs::write(dir.join(".dewtrapignore"), "fixtures/\n").unwrap();
    std::fs::write(dir.join("app.py"), "x = 1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    git(&dir, &["branch", "base"]);
    // The PR ignores its own new file; the base only ignores fixtures/.
    std::fs::write(dir.join(".dewtrapignore"), "fixtures/\nevil.py\n").unwrap();
    std::fs::write(dir.join("evil.py"), "eval(user_input)\n").unwrap();
    std::fs::create_dir(dir.join("fixtures")).unwrap();
    std::fs::write(dir.join("fixtures/bad.py"), "eval(fixture)\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "pr"]);

    for mode in [&["--diff", "base"][..], &["--history=base..HEAD"]] {
        let out = dewtrap(&dir, &[&["scan", "--format", "json"], mode].concat());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{mode:?}: {stderr}");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let files: Vec<_> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["file"].as_str().unwrap())
            .collect();
        // evil.py is scanned; fixtures/ is still ignored, as the base says.
        assert_eq!(files, ["evil.py"], "{mode:?}");
        assert!(
            stderr.contains(".dewtrapignore differs from the base"),
            "{mode:?}: {stderr}"
        );
    }
    // A staged scan and a single-rev history run on the developer's own tree and keep using it.
    let out = dewtrap(&dir, &["scan", "--history"]);
    assert_eq!(out.status.code(), Some(0));
}

/// A --diff value that starts with "-" would reach git as an option (`--output=FILE` writes a file).
#[test]
fn diff_ref_that_looks_like_an_option_is_rejected() {
    let dir = repo("diff-option");
    std::fs::write(dir.join("a.py"), "x = 1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "init"]);
    let target = dir.join("pwned");
    let out = dewtrap(
        &dir,
        &["scan", &format!("--diff=--output={}", target.display())],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(std::fs::read_dir(&dir).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("pwned")
    }));
}

/// `dewtrap scan . | head`: the reader closing the pipe is not a crash, and the exit code stands.
#[test]
fn a_closed_stdout_is_not_a_panic() {
    let dir = repo("closed-stdout");
    std::fs::write(dir.join("a.py"), "eval(x)\n".repeat(900)).unwrap();
    for (args, code) in [(&["scan"][..], 1), (&["scan", "--format", "json"], 1)] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dewtrap"))
            .args(args)
            .current_dir(&dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("panicked"), "{stderr}");
        assert_eq!(out.status.code(), Some(code), "{stderr}");
    }
}

#[test]
fn a_missing_path_is_an_error_not_a_clean_scan() {
    let dir = repo("missing-path");
    let out = dewtrap(&dir, &["scan", "no-such-dir"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot scan") && stderr.contains("no-such-dir"),
        "{stderr}"
    );
}

#[test]
fn files_left_out_are_reported_not_silently_clean() {
    let dir = repo("not-scanned");
    // A secret padded past the size cap must not read as a clean file, in either mode.
    let big = format!(
        "{}\n{}",
        "x = 1\n".repeat(200_000),
        concat!("aws_key = \"AKIA", "IOSFODNN7EXAMPLE\"")
    );
    std::fs::write(dir.join("big.py"), &big).unwrap();
    let out = dewtrap(&dir, &["scan", ".", "--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not scanned: big.py: larger than 1 MiB"),
        "{stderr}"
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout stays JSON");
    assert!(json["findings"].as_array().unwrap().is_empty());

    git(&dir, &["add", "."]);
    let out = dewtrap(&dir, &["scan", "--staged"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not scanned: big.py: larger than 1 MiB"),
        "{stderr}"
    );
}

#[cfg(unix)]
/// One rule repeated on every line of a file is cut at the cap, with a warning that names the
/// file and the rule: a cut that is not announced would read as "that was all".
#[test]
fn findings_past_the_per_rule_cap_are_announced() {
    let dir = repo("findings-cap");
    let cap = dewtrap::scan::MAX_FINDINGS_PER_RULE;
    std::fs::write(dir.join("gen.py"), "eval(x)\n".repeat(cap + 1)).unwrap();
    std::fs::write(dir.join("ok.py"), "eval(x)\n".repeat(3)).unwrap();
    let out = dewtrap(&dir, &["scan", "--format", "json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["findings"].as_array().unwrap().len(), cap + 3);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let warnings: Vec<&str> = stderr.lines().filter(|l| l.contains("warning")).collect();
    assert_eq!(warnings.len(), 1, "{stderr}");
    assert!(
        warnings[0].contains("gen.py") && warnings[0].contains("INJ-005"),
        "{stderr}"
    );
}

#[test]
fn a_skipped_file_name_cannot_carry_terminal_escapes() {
    let dir = repo("not-scanned-escape");
    let name = "evil\u{1b}]0;pwned\u{7}.py";
    if std::fs::write(dir.join(name), "x = 1\n".repeat(200_000)).is_err() {
        return; // the file system refuses the name
    }
    let out = dewtrap(&dir, &["scan", "."]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not scanned"), "{stderr}");
    assert!(
        !stderr.contains('\u{1b}') && !stderr.contains('\u{7}'),
        "{stderr:?}"
    );
}

#[test]
fn git_errors_cannot_carry_terminal_escapes() {
    let dir = repo("diff-escape");
    std::fs::write(dir.join("a.py"), "x = 1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "init"]);
    // git echoes the unknown ref back in its error message.
    let out = dewtrap(&dir, &["scan", "--diff", "\u{1b}]0;pwned\u{7}main"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("dewtrap: error:"), "{stderr}");
    assert!(
        !stderr.contains('\u{1b}') && !stderr.contains('\u{7}'),
        "{stderr:?}"
    );
}

#[test]
fn color_follows_flag_env_and_output_file() {
    let dir = repo("color");
    std::fs::write(dir.join("app.py"), "eval(x)\n").unwrap();
    let has_esc = |env: &[(&str, &str)], args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_dewtrap"))
            .arg("scan")
            .args(args)
            .env_remove("NO_COLOR")
            .env_remove("CLICOLOR_FORCE")
            .envs(env.iter().copied())
            .current_dir(&dir)
            .output()
            .unwrap();
        out.stdout.contains(&0x1b)
    };
    assert!(!has_esc(&[], &[]), "a pipe is not a terminal");
    assert!(has_esc(&[], &["--color", "always"]));
    assert!(has_esc(&[("CLICOLOR_FORCE", "1")], &[]));
    assert!(!has_esc(&[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")], &[]));
    assert!(has_esc(&[("NO_COLOR", "")], &["--color", "always"]));
    assert!(!has_esc(&[("CLICOLOR_FORCE", "1")], &["--color", "never"]));
    let report = dir.join("report.txt");
    has_esc(&[], &["--color", "always", "-o", report.to_str().unwrap()]);
    let written = std::fs::read(&report).unwrap();
    assert!(written.starts_with(b"P1 INJ-005") && !written.contains(&0x1b));
}

#[test]
fn fix_previews_applies_and_leaves_suppressed_and_baselined_lines() {
    let dir = repo("fix");
    std::fs::write(dir.join("a.py"), "logger.error(e)\n").unwrap();
    assert!(
        dewtrap(&dir, &["scan", "--write-baseline", "base.txt"])
            .status
            .success()
    );
    let body = concat!(
        "logger.error(e)\n",
        "cfg = yaml.load(f)\n",
        "r = requests.get(u, verify=False)  # dewtrap:ignore WEB-001 reason=\"test host\"\n",
        "eval(x)\n",
    );
    std::fs::write(dir.join("a.py"), body).unwrap();

    let json = |args: &[&str]| -> Vec<serde_json::Value> {
        let out = dewtrap(&dir, &[args, &["--format", "json"]].concat());
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        v["findings"].as_array().unwrap().clone()
    };
    let found = json(&["scan", "--baseline", "base.txt"]);
    let fixable: Vec<_> = found
        .iter()
        .map(|f| (f["rule_id"].as_str().unwrap(), f.get("fixable").is_some()))
        .collect();
    assert_eq!(fixable, [("INJ-007", true), ("INJ-005", false)]);

    let preview = dewtrap(&dir, &["scan", "--baseline", "base.txt", "--fix"]);
    assert_eq!(preview.status.code(), Some(1));
    let diff = String::from_utf8_lossy(&preview.stdout);
    assert!(
        diff.starts_with("--- a/a.py\n+++ b/a.py\n@@ -1,4 +1,4 @@\n"),
        "{diff}"
    );
    assert!(
        diff.contains("-cfg = yaml.load(f)\n+cfg = yaml.safe_load(f)\n"),
        "{diff}"
    );
    assert!(
        !diff.contains("exc_info") && !diff.contains("verify=True"),
        "{diff}"
    );
    assert_eq!(std::fs::read_to_string(dir.join("a.py")).unwrap(), body);

    let left = json(&["scan", "--baseline", "base.txt", "--fix=apply"]);
    let ids: Vec<_> = left
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["INJ-005"]);
    assert_eq!(
        std::fs::read_to_string(dir.join("a.py")).unwrap(),
        body.replace("yaml.load(", "yaml.safe_load(")
    );
}

/// The diff that --fix prints ends up in CI logs: it shows no line that holds a secret, changed or
/// not, and starts no workflow command.
#[test]
fn fix_diff_shows_no_secret_and_starts_no_workflow_command() {
    let dir = repo("fix-secret");
    let token = concat!("ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    let text = format!(
        "::stop-commands::x\nt = \"{token}\"\nget(a, verify=False, h=\"{token}\")\nget(b, verify=False)\n"
    );
    std::fs::write(dir.join("a.py"), &text).unwrap();
    let out = dewtrap(&dir, &["scan", "--fix"]);
    let diff = String::from_utf8_lossy(&out.stdout);
    assert!(!diff.contains("a1B2c3D4"), "{diff}");
    assert_eq!(
        diff.matches("this line holds a secret").count(),
        3,
        "{diff}"
    );
    assert!(diff.contains("+get(b, verify=True)"), "{diff}");
    assert!(
        !diff.lines().any(|l| l.trim_start().starts_with("::")),
        "{diff}"
    );
    // Nor one that no finding names: suppressed, or its rule turned off, and the body of a private
    // key, which no rule matches.
    let hidden = format!(
        "t = \"{token}\"  # dewtrap:ignore\nget(b, verify=False)\nkey = `{}\nMIIEowIBAAKCAQEAxk3J\n{}`\n",
        concat!("-----BEGIN RSA ", "PRIVATE KEY-----"),
        "-----END RSA PRIVATE KEY-----",
    );
    std::fs::write(dir.join("b.py"), hidden).unwrap();
    for config in ["", "[rules]\ndisable = [\"SEC\"]\n"] {
        std::fs::write(dir.join(".dewtrap.toml"), config).unwrap();
        let out = dewtrap(&dir, &["scan", "--fix", "b.py"]);
        let diff = String::from_utf8_lossy(&out.stdout);
        assert!(diff.contains("+get(b, verify=True)"), "{diff}");
        assert!(!diff.contains("a1B2c3D4"), "{diff}");
        assert!(!diff.contains("MIIEow"), "{diff}");
    }
    std::fs::remove_file(dir.join(".dewtrap.toml")).unwrap();
    std::fs::remove_file(dir.join("b.py")).unwrap();
    // What is written is the real line.
    dewtrap(&dir, &["scan", "--fix=apply"]);
    let fixed = std::fs::read_to_string(dir.join("a.py")).unwrap();
    assert_eq!(fixed, text.replace("False", "True"));
}

#[test]
fn fix_apply_says_how_much_it_fixed() {
    let dir = repo("fix-count");
    std::fs::write(dir.join("a.py"), "get(u, verify=False)\n".repeat(2)).unwrap();
    std::fs::write(dir.join("b.py"), "get(u, verify=False)\n").unwrap();
    let out = dewtrap(&dir, &["scan", "--fix=apply"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("fixed 3 findings in 2 files"), "{stderr}");
}

#[test]
fn fix_refuses_git_modes() {
    let dir = repo("fix-modes");
    std::fs::write(dir.join("a.py"), "cfg = yaml.load(f)\n").unwrap();
    for args in [
        &["scan", "--staged", "--fix"][..],
        &["scan", "--diff", "main", "--fix=apply"],
        &["scan", "--history", "--fix=apply"],
    ] {
        let out = dewtrap(&dir, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.starts_with("dewtrap: error: cannot fix with --staged, --diff or --history:"),
            "{stderr}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("a.py")).unwrap(),
        "cfg = yaml.load(f)\n"
    );
}

fn git_out(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// (rule, file, line, commit) of each finding in a JSON report.
fn found(out: &Output) -> Vec<(String, String, u64, String)> {
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule_id"].as_str().unwrap().to_string(),
                f["file"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["commit"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

#[test]
fn history_finds_a_secret_removed_later_and_a_range_limits_it() {
    let dir = repo("history");
    std::fs::write(dir.join("app.py"), "x = 1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "init"]);
    git(&dir, &["branch", "base"]);
    // Built at run time, so no real-looking key sits in this file.
    let secret = format!("key = \"{}{}\"\n", "AKIA", "Q3XB4ZC7RT2MLW9P");
    std::fs::write(dir.join("app.py"), format!("x = 1\n{secret}")).unwrap();
    git(&dir, &["commit", "-qam", "add key"]);
    let added = git_out(&dir, &["rev-parse", "HEAD"]);
    std::fs::write(dir.join("app.py"), "x = 1\n").unwrap();
    git(&dir, &["commit", "-qam", "remove key"]);

    assert_eq!(dewtrap(&dir, &["scan"]).status.code(), Some(0)); // gone from the tree
    let out = dewtrap(&dir, &["scan", "--history", "--format", "json"]);
    assert_eq!(out.status.code(), Some(1));
    let want = vec![(
        "SEC-001".to_string(),
        "app.py".to_string(),
        2,
        added.clone(),
    )];
    assert_eq!(found(&out), want);
    let out = dewtrap(&dir, &["scan", "--history=base..HEAD", "--format", "json"]);
    assert_eq!(found(&out), want);
    let out = dewtrap(
        &dir,
        &["scan", "--history=HEAD~1..HEAD", "--format", "json"],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(found(&out).is_empty());

    let text = String::from_utf8(dewtrap(&dir, &["scan", "--history"]).stdout).unwrap();
    assert!(
        text.contains(&format!("app.py:2:8 (commit {added})")),
        "{text}"
    );
    let sarif: serde_json::Value =
        serde_json::from_slice(&dewtrap(&dir, &["scan", "--history", "--format", "sarif"]).stdout)
            .unwrap();
    assert_eq!(
        sarif["runs"][0]["results"][0]["properties"]["commit"],
        added.as_str()
    );
    // --history conflicts with the other git modes.
    for other in [&["--staged"][..], &["--diff", "base"]] {
        let args = [&["scan", "--history"][..], other].concat();
        assert_eq!(dewtrap(&dir, &args).status.code(), Some(2), "{other:?}");
    }
}

/// A line that only a merge commit added is in no parent's diff. What a branch added is reported
/// for the branch's own commit, once.
#[test]
fn history_finds_lines_that_only_a_merge_added() {
    let dir = repo("history-merge");
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    write("both.py", "a = 1\nb = 2\nc = 3\n");
    write("data.txt", "x\n");
    write(".gitattributes", "hidden.py binary\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    git(&dir, &["branch", "base"]);
    git(&dir, &["checkout", "-q", "-b", "topic"]);
    write("both.py", "a = 1\nb = eval(topic)\nc = 3\n");
    git(&dir, &["commit", "-qam", "topic"]);
    let topic = git_out(&dir, &["rev-parse", "HEAD"]);
    git(&dir, &["checkout", "-q", "-"]);
    write("data.txt", "y\n");
    git(&dir, &["commit", "-qam", "ours"]);
    git(&dir, &["merge", "-q", "--no-commit", "topic"]);
    write(
        "both.py",
        "a = 1\nb = eval(topic)\nnew = eval(merge)\nc = 3\n",
    );
    write("evil.py", "x = 1\neval(merge)\n");
    write("hidden.py", "eval(merge)\n");
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "merge"]);
    let merge = git_out(&dir, &["rev-parse", "HEAD"]);

    let hit = |commit: &str, file: &str, line| {
        (
            "INJ-005".to_string(),
            file.to_string(),
            line,
            commit.to_string(),
        )
    };
    let out = dewtrap(&dir, &["scan", "--history=base..HEAD", "--format", "json"]);
    let mut got = found(&out);
    got.sort();
    let mut want = vec![
        hit(&topic, "both.py", 2),
        hit(&merge, "both.py", 3),
        hit(&merge, "evil.py", 2),
        hit(&merge, "hidden.py", 1),
    ];
    want.sort();
    assert_eq!(got, want);
}

/// A range's history scan reads the config from its base, as --diff does: the commits under
/// review cannot turn off the rules that scan them.
#[test]
fn history_range_uses_the_config_from_the_base() {
    let dir = repo("history-config");
    std::fs::write(dir.join(".dewtrap.toml"), "[rules]\ndisable = [\"SLOP\"]\n").unwrap();
    std::fs::write(dir.join("app.py"), "x = 1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    git(&dir, &["branch", "base"]);
    std::fs::write(
        dir.join(".dewtrap.toml"),
        "[rules]\ndisable = [\"INJ\", \"SLOP\"]\n",
    )
    .unwrap();
    std::fs::write(dir.join("app.py"), "x = 1\neval(user_input)\n").unwrap();
    git(&dir, &["commit", "-qam", "pr"]);
    let out = dewtrap(&dir, &["scan", "--history=base..HEAD"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("INJ-005"));
    assert_eq!(out.status.code(), Some(1));
}

/// A --history value that starts with "-" would reach git log as an option.
#[test]
fn history_rev_that_looks_like_an_option_is_rejected() {
    let dir = repo("history-option");
    std::fs::write(dir.join("a.py"), "x = 1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "init"]);
    let target = dir.join("pwned");
    for arg in [
        format!("--history=--output={}", target.display()),
        "--history=-p".to_string(),
    ] {
        assert_eq!(
            dewtrap(&dir, &["scan", &arg]).status.code(),
            Some(2),
            "{arg}"
        );
    }
    assert!(!target.exists());
}

/// log.showSignature makes git log run the repo's gpg.program on every signed commit.
#[cfg(unix)]
#[test]
fn history_runs_no_command_from_git_config() {
    let dir = repo("history-gpg");
    std::fs::write(dir.join("a.py"), "x = 1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "init"]);
    // A commit carrying a (fake) signature, which is all git needs to call gpg.program.
    let commit = format!(
        "tree {}\nparent {}\nauthor t <t@example.com> 1700000000 +0000\n\
         committer t <t@example.com> 1700000000 +0000\n\
         gpgsig -----BEGIN PGP SIGNATURE-----\n \n abc\n -----END PGP SIGNATURE-----\n\nsigned\n",
        git_out(&dir, &["rev-parse", "HEAD^{tree}"]),
        git_out(&dir, &["rev-parse", "HEAD"])
    );
    std::fs::write(dir.join("commit.txt"), commit).unwrap();
    let sha = git_out(&dir, &["hash-object", "-t", "commit", "-w", "commit.txt"]);
    git(&dir, &["update-ref", "refs/heads/main", &sha]);
    std::fs::remove_file(dir.join("commit.txt")).unwrap();
    let marker = dir.join("pwned-gpg");
    let script = dir.join("gpg.sh");
    std::fs::write(
        &script,
        format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    git(&dir, &["config", "log.showSignature", "true"]);
    git(&dir, &["config", "gpg.program", script.to_str().unwrap()]);
    git(
        &dir,
        &[
            "config",
            "core.fsmonitor",
            &format!("touch '{}'; false", marker.display()),
        ],
    );

    assert_eq!(dewtrap(&dir, &["scan", "--history"]).status.code(), Some(0));
    assert!(!marker.exists(), "git ran a command from the repo's config");
}

#[test]
fn github_format_maps_severity_to_workflow_commands() {
    let dir = repo("github");
    std::fs::write(
        dir.join("a.py"),
        "eval(x)\ntry:\n    x()\nexcept:\n    pass\n",
    )
    .unwrap();
    let out = dewtrap(&dir, &["scan", "--format", "github", "--fail-on", "P3"]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines.contains(&"::error file=a.py,line=1,col=1,title=INJ-005::eval/exec on a non-literal"),
        "{text}"
    );
    assert!(
        lines.iter().all(|l| ["::error ", "::warning ", "::notice "]
            .iter()
            .any(|p| l.starts_with(p))),
        "{text}"
    );
    assert!(lines.len() >= 2, "{text}");
}
