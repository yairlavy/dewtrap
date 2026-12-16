#![no_main]

use dewtrap::config::Config;
use libfuzzer_sys::fuzz_target;

/// No terminal escape, bidi control or line break from a hostile `.dewtrap.toml` may reach a
/// message that is printed.
fn clean(s: &str) -> bool {
    !s.chars().any(|c| {
        (c.is_control() && c != '\t')
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

fuzz_target!(|data: &[u8]| {
    let dir = std::env::temp_dir();
    match Config::from_bytes(data, &dir, "fuzz/.dewtrap.toml") {
        Ok(config) => {
            for w in config.warnings() {
                assert!(clean(&w), "{w:?}");
            }
            let _ = config.fail_on();
            let _ = config.excluded(&dir.join("src/a.py"), false);
            let _ = config.excluded(&dir.join("vendor"), true);
            config.apply(&mut Vec::new());
        }
        Err(e) => {
            let message = e.to_string();
            assert!(clean(&message), "{message:?}");
        }
    }
});
