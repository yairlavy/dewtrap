#![no_main]

use dewtrap::report;
use dewtrap::scan::{Engine, Source};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static ENGINE: LazyLock<Engine> = LazyLock::new(Engine::new);

/// Nothing from the scanned repo may reach a terminal or a CI log as a control or bidi character.
fn clean(s: &str) -> bool {
    !s.chars().any(|c| {
        (c.is_control() && c != '\n' && c != '\t')
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}')
    })
}

fuzz_target!(|input: (&str, &str)| {
    // A hostile file name and a hostile comment on a line that is always reported.
    let (name, comment) = input;
    let found = ENGINE.scan(&Source {
        path: format!("{name}.py"),
        text: format!(
            "result = eval(data) # {}\n",
            comment.replace(['\n', '\r'], " ")
        ),
        added: None,
    });
    if found.is_empty() {
        return; // suppressed by a `dewtrap:ignore` in the comment
    }
    assert!(clean(&report::printable(name)), "{name:?}");
    for out in [report::text(&found, false), report::markdown(&found)] {
        assert!(clean(&out), "{out:?}");
    }
    // One workflow command per finding: a name cannot start a second one on its own line.
    let github = report::github(&found);
    assert!(clean(&github), "{github:?}");
    assert_eq!(github.lines().count(), found.len(), "{github:?}");
    assert!(github.lines().all(|l| l.starts_with("::")), "{github:?}");
    // The serializer escapes every control character; only its own line breaks remain.
    for out in [report::json(&found, &[]), report::sarif(&found)] {
        assert!(clean(&out), "{out:?}");
    }
});
