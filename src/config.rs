//! `.dewtrap.toml`: rules to turn off, severity overrides, extra excludes and a default `--fail-on`.
//!
//! The file comes from the scanned repo, so it is hostile input: unknown keys and rule IDs are
//! errors, a symlinked config is refused, and turning off or lowering a P0 rule is always reported.

use crate::report::printable;
use crate::rules::{RULES, Severity};
use crate::scan::Finding;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// The file name [`Config::find`] looks for.
pub const CONFIG_FILE: &str = ".dewtrap.toml";

/// A bad or unreadable config file.
#[derive(Debug)]
pub struct ConfigError {
    path: String,
    message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Both parts can carry text from the file: escape it before it reaches a terminal.
        write!(
            f,
            "cannot load config {}: {}",
            printable(&self.path),
            printable(&self.message)
        )
    }
}

impl std::error::Error for ConfigError {}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct File {
    rules: RulesSection,
    severity: BTreeMap<String, Severity>,
    scan: ScanSection,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RulesSection {
    disable: Vec<String>,
    enable_only: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct ScanSection {
    exclude: Vec<String>,
    fail_on: Option<Severity>,
}

/// A loaded and validated `.dewtrap.toml`.
#[derive(Clone)]
pub struct Config {
    dir: PathBuf,
    disable: Vec<String>,
    enable_only: Option<Vec<String>>,
    severity: BTreeMap<String, Severity>,
    exclude: Gitignore,
    fail_on: Option<Severity>,
}

/// `entry` names rule `id` itself or its family (`LOG` covers `LOG-001`).
fn covers(entry: &str, id: &str) -> bool {
    entry.eq_ignore_ascii_case(id)
        || id
            .split_once('-')
            .is_some_and(|(family, _)| entry.eq_ignore_ascii_case(family))
}

impl Config {
    /// The nearest `.dewtrap.toml` in `start` or its parents, stopping at the git root
    /// (the first directory holding `.git`) so a file outside the repo is never picked up.
    pub fn find(start: &Path) -> Option<PathBuf> {
        let start = start.canonicalize().ok()?;
        let start = if start.is_dir() {
            start.as_path()
        } else {
            start.parent()?
        };
        for dir in start.ancestors() {
            let candidate = dir.join(CONFIG_FILE);
            if candidate.symlink_metadata().is_ok() {
                return Some(candidate);
            }
            if dir.join(".git").exists() {
                break;
            }
        }
        None
    }

    /// Reads and validates a config. `discovered` is true when [`Config::find`] chose the file
    /// rather than the user: then a symlink is refused, since it could point anywhere.
    ///
    /// # Errors
    ///
    /// The file is unreadable, a symlink (when discovered), not valid TOML, or holds an unknown
    /// key, rule ID, severity or a bad exclude pattern.
    pub fn load(path: &Path, discovered: bool) -> Result<Self, ConfigError> {
        // Show the path relative to the working directory. Try the canonical form too: on Windows
        // a discovered path is canonical (\\?\C:\...) while current_dir() is not.
        let cwd = std::env::current_dir().ok();
        let canonical_cwd = cwd.as_ref().and_then(|c| c.canonicalize().ok());
        let shown = [cwd, canonical_cwd]
            .into_iter()
            .flatten()
            .find_map(|c| path.strip_prefix(c).ok())
            .unwrap_or(path)
            .display()
            .to_string();
        let err = |message: String| ConfigError {
            path: shown.clone(),
            message,
        };
        if discovered
            && path
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(err("it is a symlink, which could point anywhere".into()));
        }
        // One the user names can be a pipe: `--config <(...)`, `--config /dev/stdin`.
        let bytes = if discovered {
            crate::scan::read_settings(path)
        } else {
            std::fs::read(path)
        };
        let bytes = bytes.map_err(|e| err(e.to_string()))?;
        let text = String::from_utf8(bytes).map_err(|_| err("not valid UTF-8".into()))?;
        let dir = path
            .parent()
            .map_or_else(|| Path::new(".").to_path_buf(), Path::to_path_buf);
        let dir = dir.canonicalize().unwrap_or(dir);
        Self::parse(&text, dir).map_err(err)
    }

    /// A config read from git rather than disk; `shown` names it in errors, `dir` anchors excludes.
    ///
    /// # Errors
    ///
    /// The bytes are not UTF-8, not valid TOML, or hold an unknown key, rule ID, severity or a
    /// bad exclude pattern.
    pub fn from_bytes(bytes: &[u8], dir: &Path, shown: &str) -> Result<Self, ConfigError> {
        let err = |message: String| ConfigError {
            path: shown.to_string(),
            message,
        };
        let text = std::str::from_utf8(bytes).map_err(|_| err("not valid UTF-8".into()))?;
        Self::parse(text, dir.to_path_buf()).map_err(err)
    }

    fn parse(text: &str, dir: PathBuf) -> Result<Self, String> {
        let file: File = toml::from_str(text).map_err(|e| {
            // Only the message and line: the TOML error's source excerpt would echo file content.
            let line = e
                .span()
                .map_or(0, |s| text[..s.start].matches('\n').count() + 1);
            format!("line {line}: {}", e.message().trim())
        })?;
        let named = file
            .rules
            .disable
            .iter()
            .chain(file.rules.enable_only.iter().flatten())
            .chain(file.severity.keys());
        for entry in named {
            if !RULES.iter().any(|r| covers(entry, r.id)) {
                return Err(format!("unknown rule ID {entry}"));
            }
        }
        let mut b = GitignoreBuilder::new(&dir);
        for pattern in &file.scan.exclude {
            b.add_line(None, pattern)
                .map_err(|e| format!("bad exclude pattern {pattern:?}: {e}"))?;
        }
        let exclude = b.build().map_err(|e| format!("bad exclude pattern: {e}"))?;
        Ok(Self {
            dir,
            disable: file.rules.disable,
            enable_only: file.rules.enable_only,
            severity: file.severity,
            exclude,
            fail_on: file.scan.fail_on,
        })
    }

    /// `[scan] fail_on`, used when `--fail-on` is not given.
    pub fn fail_on(&self) -> Option<Severity> {
        self.fail_on
    }

    fn enabled(&self, id: &str) -> bool {
        self.enable_only
            .as_ref()
            .is_none_or(|only| only.iter().any(|e| covers(e, id)))
            && !self.disable.iter().any(|e| covers(e, id))
    }

    /// The overridden severity of rule `id`; an entry for the rule beats one for its family.
    fn severity_of(&self, id: &str) -> Option<Severity> {
        let mut family = None;
        for (entry, &sev) in &self.severity {
            if entry.eq_ignore_ascii_case(id) {
                return Some(sev);
            }
            if covers(entry, id) {
                family = Some(sev);
            }
        }
        family
    }

    /// Drops findings of turned-off rules and applies severity overrides.
    pub fn apply(&self, findings: &mut Vec<Finding>) {
        findings.retain(|f| self.enabled(f.rule_id));
        for f in findings {
            if let Some(sev) = self.severity_of(f.rule_id) {
                f.severity = sev;
            }
        }
    }

    /// Whether `path` (absolute, or relative to the config's directory) matches `[scan] exclude`.
    pub fn excluded(&self, path: &Path, is_dir: bool) -> bool {
        let rel = if path.is_absolute() {
            match path.strip_prefix(&self.dir) {
                Ok(rel) => rel,
                Err(_) => return false, // outside the config's tree
            }
        } else {
            path
        };
        // The ignore crate panics on a path with a root or prefix (e.g. "/x" on Windows) and
        // cannot place "..": neither can be inside the config's tree.
        let inside = rel
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
        inside
            && !rel.as_os_str().is_empty()
            && self
                .exclude
                .matched_path_or_any_parents(rel, is_dir)
                .is_ignore()
    }

    /// Warnings that must never be silent: P0 rules this config turns off or lowers.
    pub fn warnings(&self) -> Vec<String> {
        let p0 = || RULES.iter().filter(|r| r.severity == Severity::P0);
        let off: Vec<&str> = p0().filter(|r| !self.enabled(r.id)).map(|r| r.id).collect();
        let lowered: Vec<&str> = p0()
            .filter(|r| self.enabled(r.id))
            .filter(|r| self.severity_of(r.id).is_some_and(|s| s != Severity::P0))
            .map(|r| r.id)
            .collect();
        let mut out = Vec::new();
        if !off.is_empty() {
            out.push(format!("config disables P0 rules: {}", off.join(", ")));
        }
        if !lowered.is_empty() {
            out.push(format!("config lowers P0 rules: {}", lowered.join(", ")));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An absolute path on every OS ("/repo" is relative on Windows).
    fn repo() -> PathBuf {
        std::env::temp_dir().join("repo")
    }

    fn parse(text: &str) -> Result<Config, String> {
        Config::parse(text, repo())
    }

    fn finding(rule_id: &'static str, severity: Severity) -> Finding {
        Finding {
            rule_id,
            severity,
            file: "a.py".into(),
            line: 1,
            column: 1,
            message: "",
            snippet: String::new(),
            fix: "",
            fingerprint: String::new(),
            commit: None,
            span: None,
            fixable: false,
        }
    }

    #[test]
    fn empty_config_changes_nothing() {
        let c = parse("").unwrap();
        let mut f = vec![finding("SEC-001", Severity::P0)];
        c.apply(&mut f);
        assert_eq!(f.len(), 1);
        assert!(c.warnings().is_empty() && c.fail_on().is_none());
    }

    #[test]
    fn disable_by_id_and_family_and_override_severity() {
        let c = parse(
            r#"
            [rules]
            disable = ["SLOP-001", "LOG"]
            [severity]
            "INJ-005" = "P3"
            INJ = "P2"
            [scan]
            fail_on = "P2"
            "#,
        )
        .unwrap();
        let mut f = vec![
            finding("SLOP-001", Severity::P3),
            finding("LOG-001", Severity::P3),
            finding("INJ-005", Severity::P1),
            finding("INJ-001", Severity::P0),
            finding("SEC-001", Severity::P0),
        ];
        c.apply(&mut f);
        let got: Vec<_> = f.iter().map(|f| (f.rule_id, f.severity)).collect();
        assert_eq!(
            got,
            [
                ("INJ-005", Severity::P3),
                ("INJ-001", Severity::P2),
                ("SEC-001", Severity::P0)
            ]
        );
        assert_eq!(c.fail_on(), Some(Severity::P2));
    }

    #[test]
    fn enable_only_keeps_listed_rules() {
        let c = parse("[rules]\nenable_only = [\"SEC\"]\ndisable = [\"SEC-002\"]").unwrap();
        assert!(c.enabled("SEC-001") && !c.enabled("SEC-002") && !c.enabled("INJ-001"));
    }

    #[test]
    fn turning_off_p0_rules_warns() {
        let c =
            parse("[rules]\ndisable = [\"SEC-001\"]\n[severity]\n\"SEC-002\" = \"P3\"").unwrap();
        let w = c.warnings();
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].contains("disables") && w[0].contains("SEC-001"));
        assert!(w[1].contains("lowers") && w[1].contains("SEC-002"));
    }

    #[test]
    fn rejects_unknown_keys_ids_and_severities() {
        for (text, want) in [
            (
                "[rules]\ndisable = [\"FOO-001\"]",
                "unknown rule ID FOO-001",
            ),
            ("[severity]\nNOPE = \"P1\"", "unknown rule ID NOPE"),
            ("[rules]\ndisabled = []", "line 2: unknown field `disabled`"),
            ("verbose = true", "unknown field `verbose`"),
            ("[scan]\nfail_on = \"P9\"", "line 2"),
            ("[severity]\n\"SEC-001\" = \"high\"", "unknown variant"),
            ("[scan]\nexclude = [\"a/{b\"]", "bad exclude pattern"),
        ] {
            let e = parse(text).err().unwrap_or_default();
            assert!(e.contains(want), "{text:?} gave {e:?}");
        }
    }

    #[test]
    fn excludes_match_gitignore_style() {
        let c = parse("[scan]\nexclude = [\"vendor/**\", \"*.min.js\"]").unwrap();
        assert!(c.excluded(Path::new("vendor/lib/a.js"), false));
        assert!(c.excluded(&repo().join("web/app.min.js"), false));
        assert!(!c.excluded(&repo().join("web/app.js"), false));
        let elsewhere = std::env::temp_dir().join("elsewhere/vendor/a.js");
        assert!(!c.excluded(&elsewhere, false));
        // Paths the ignore crate cannot place must not panic (a rooted path on Windows, "..").
        assert!(!c.excluded(Path::new("/vendor/a.js"), false));
        assert!(!c.excluded(Path::new("../vendor/a.js"), false));
    }

    #[test]
    fn error_display_escapes_control_characters() {
        let e = ConfigError {
            path: ".dewtrap.toml".into(),
            message: "unknown rule ID \u{1b}[2J".into(),
        };
        assert!(!e.to_string().contains('\u{1b}'));
    }
}
