#![no_main]

use dewtrap::suppress::suppressed;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&str, u32)| {
    let (line, today) = input;
    let id = "INJ-005";
    let lax = suppressed(line, id, today, false);
    let strict = suppressed(line, id, today, true);
    // Asking for a reason can only silence less.
    assert!(lax || !strict, "{line:?}");
    // Only the marker silences anything.
    assert!(line.contains("dewtrap:ignore") || !lax, "{line:?}");
    // A date in the past ends the suppression, whatever comes before it, also after a reason
    // whose quote was never closed. (Inside a closed `reason="..."` a date is only text, so
    // quotes are taken out first.)
    let text = line.replace(['\n', '"'], " ");
    for expired in [
        format!("x # dewtrap:ignore {text} expires=1999-01-01"),
        format!("x # dewtrap:ignore {text} reason=\"{text} expires=1999-01-01"),
    ] {
        assert!(
            !suppressed(&expired, id, today.max(19_990_102), false),
            "{expired:?}"
        );
    }
});
