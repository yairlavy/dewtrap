#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|diff: &str| {
    for (path, ranges) in dewtrap::git::parse_diff(diff) {
        assert!(!path.is_empty() && !ranges.is_empty());
        assert!(
            ranges.iter().all(|&(start, end)| start <= end),
            "{ranges:?}"
        );
    }
});
