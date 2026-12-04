#![no_main]

use dewtrap::scan::{Engine, from_bytes};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static ENGINE: LazyLock<Engine> = LazyLock::new(Engine::new);

/// One path per rule scope, so every rule family gets fuzzed.
const PATHS: &[&str] = &[
    "a.py",
    "a.ts",
    ".github/workflows/ci.yml",
    "a.c",
    "Dockerfile",
    "run.sh",
    "notes.md",
    "k8s.yaml",
];

fuzz_target!(|data: &[u8]| {
    // The first byte picks the file kind, the rest is the file.
    let Some((&kind, bytes)) = data.split_first() else {
        return;
    };
    let path = PATHS[usize::from(kind) % PATHS.len()];
    if let Some(src) = from_bytes(path.into(), bytes, None) {
        let lines = src.text.lines().count();
        for f in ENGINE.scan(&src) {
            assert!(f.line >= 1 && f.line <= lines && f.column >= 1, "{f:?}");
        }
    }
});
