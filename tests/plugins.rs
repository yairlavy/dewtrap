//! The Claude Code, Codex and Gemini CLI plugin manifests stay valid and in step with the crate.

use serde_json::Value;
use std::path::Path;

fn json(path: &str) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn assert_exists(path: &str, from: &str) {
    assert!(
        Path::new(path).exists(),
        "{from} points to missing path {path}"
    );
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[test]
fn manifests_agree_on_version_and_point_to_real_files() {
    let claude = json(".claude-plugin/marketplace.json");
    let entry = &claude["plugins"][0];
    assert_eq!(entry["version"], VERSION, "Claude marketplace version");
    for key in ["skills", "agents"] {
        for p in entry[key].as_array().expect(key) {
            assert_exists(p.as_str().unwrap(), "Claude marketplace");
        }
    }

    let codex = json(".codex-plugin/plugin.json");
    assert_eq!(codex["version"], VERSION, "Codex plugin version");
    assert_exists(codex["skills"].as_str().unwrap(), "Codex plugin");
    let codex_market = json(".agents/plugins/marketplace.json");
    assert_exists(
        codex_market["plugins"][0]["source"]["path"]
            .as_str()
            .unwrap(),
        "Codex marketplace",
    );

    let gemini = json("gemini-extension.json");
    assert_eq!(gemini["version"], VERSION, "Gemini extension version");
    assert_exists(
        gemini["contextFileName"].as_str().unwrap(),
        "Gemini extension",
    );
}

#[test]
fn every_skill_has_matching_name_and_every_gemini_command_names_a_skill() {
    let skills: Vec<String> = std::fs::read_dir("skills")
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!skills.is_empty());
    // A skill folder the Claude marketplace does not list is never installed (Codex takes the
    // whole folder), and one without a Gemini command cannot be called there.
    let listed = json(".claude-plugin/marketplace.json");
    let listed: Vec<&str> = listed["plugins"][0]["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    let commands: String = std::fs::read_dir("commands/dewtrap")
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    for s in &skills {
        assert!(
            listed.contains(&format!("./skills/{s}").as_str()),
            "skills/{s} is not in the Claude marketplace"
        );
        assert!(
            commands.contains(&format!("`{s}`")),
            "skills/{s} has no Gemini command"
        );
    }
    for s in &skills {
        // Windows checkouts may turn LF into CRLF.
        let md = std::fs::read_to_string(format!("skills/{s}/SKILL.md"))
            .unwrap()
            .replace("\r\n", "\n");
        assert!(
            md.starts_with("---\n"),
            "skills/{s}/SKILL.md has no frontmatter"
        );
        assert!(
            md.contains(&format!("\nname: {s}\n")),
            "skills/{s}: name must match the folder"
        );
        assert!(
            md.contains("\ndescription: "),
            "skills/{s}: description missing"
        );
    }
    for cmd in std::fs::read_dir("commands/dewtrap").unwrap() {
        let path = cmd.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            skills.iter().any(|s| text.contains(&format!("`{s}`"))),
            "{} names no existing skill",
            path.display()
        );
    }
}
