//! Snapshot tests for every output format, over findings the real engine produces from fixed inputs,
//! so any change to the output fails a test. After an intended change, re-bless the golden files:
//!
//!     DEWTRAP_BLESS=1 cargo test --test report
//!
//! Also validates the SARIF against the official SARIF 2.1.0 schema vendored in tests/schema/.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed unwrap is a failed test"
)]

use dewtrap::report;
use dewtrap::scan::{Engine, Finding, Source};
use serde_json::Value;
use std::path::Path;

fn findings() -> Vec<Finding> {
    let src = |path: &str, text: &str| Source {
        path: path.into(),
        text: text.into(),
        added: None,
    };
    let python = [
        "import logging",
        concat!("aws_key = \"AKIA", "Q3XB4ZC7RT2MLW9P\""),
        "result = eval(user_input)  # ``` fence breaker",
        r#"logger.info(f"user {user} logged in")"#,
        "# TODO handle errors",
        "",
    ]
    .join("\n");
    let found = Engine::new().scan_all(&[
        src("app/views.py", &python),
        src("web/app.js", "el.innerHTML = userInput;\n"),
    ]);
    let mut sevs: Vec<_> = found.iter().map(|f| format!("{:?}", f.severity)).collect();
    sevs.sort();
    sevs.dedup();
    assert!(
        sevs.len() >= 3,
        "inputs should cover several severities: {sevs:?}"
    );
    found
}

/// The crate version changes on every release; keep it out of the snapshots.
fn without_version(json: &str, version: impl Fn(&mut Value) -> &mut Value) -> Value {
    let mut v: Value = serde_json::from_str(json).expect("valid JSON");
    *version(&mut v) = "<version>".into();
    v
}

fn check(name: &str, actual: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var_os("DEWTRAP_BLESS").is_some() {
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}; create it with DEWTRAP_BLESS=1", path.display()));
    // A Windows checkout may have turned the golden file's newlines into CRLF.
    assert_eq!(
        expected.replace("\r\n", "\n"),
        actual,
        "{name} changed; if intended, re-bless with DEWTRAP_BLESS=1 cargo test --test report"
    );
}

#[test]
fn text_snapshot() {
    check("findings.txt", &report::text(&findings(), false));
}

#[test]
fn markdown_snapshot() {
    check("findings.md", &report::markdown(&findings()));
}

#[test]
fn json_snapshot() {
    let v = without_version(&report::json(&findings(), &[]), |v| &mut v["version"]);
    assert_eq!(v["schema_version"], 1);
    check("findings.json", &serde_json::to_string_pretty(&v).unwrap());
}

#[test]
fn sarif_snapshot() {
    let mut v = without_version(&report::sarif(&findings()), |v| {
        &mut v["runs"][0]["tool"]["driver"]["version"]
    });
    // Keep only the rules the results use, so adding or rewording an unrelated rule needs no re-bless.
    let used: Vec<Value> = v["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["ruleId"].clone())
        .collect();
    v["runs"][0]["tool"]["driver"]["rules"]
        .as_array_mut()
        .unwrap()
        .retain(|r| used.contains(&r["id"]));
    check("findings.sarif", &serde_json::to_string_pretty(&v).unwrap());
}

#[test]
fn sarif_matches_official_schema() {
    let schema: Value =
        serde_json::from_str(include_str!("schema/sarif-schema-2.1.0.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).expect("schema compiles");
    // The validator does reject a log without its required `runs`.
    assert!(!validator.is_valid(&serde_json::json!({ "version": "2.1.0" })));
    for found in [findings(), Vec::new()] {
        let sarif: Value = serde_json::from_str(&report::sarif(&found)).unwrap();
        let errors: Vec<String> = validator
            .iter_errors(&sarif)
            .map(|e| format!("{} at {}", e, e.instance_path()))
            .collect();
        assert!(errors.is_empty(), "{errors:#?}");
    }
}
