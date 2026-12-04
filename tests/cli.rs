//! End-to-end: the real binary against a real git repository.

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
