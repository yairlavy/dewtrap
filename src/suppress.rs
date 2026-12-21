//! Inline suppressions: `dewtrap:ignore [ID...] [reason="..."] [expires=YYYY-MM-DD]`.

/// A date as the number `YYYYMMDD`, so dates compare as integers.
pub type Day = u32;

/// Today in UTC, from the system clock.
pub fn today() -> Day {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    civil(secs / 86_400)
}

/// Days since 1970-01-01 to `YYYYMMDD` (Howard Hinnant's `civil_from_days`).
fn civil(days: u64) -> Day {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y * 10_000 + m * 100 + d) as Day
}

/// `YYYY-MM-DD` to `YYYYMMDD`; `None` if malformed.
fn parse_day(s: &str) -> Option<Day> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<u32>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    ((1..=12).contains(&m) && (1..=31).contains(&d)).then_some(y * 10_000 + m * 100 + d)
}

/// Whether a `dewtrap:ignore` comment on `line` silences rule `id` on `today`.
///
/// Without IDs (or when free text comes first) it silences every rule. IDs match in any case. A suppression past its
/// `expires` date, or with a malformed one, silences nothing, and so does one without a
/// `reason="..."` when `require_reason` is set.
pub fn suppressed(line: &str, id: &str, today: Day, require_reason: bool) -> bool {
    let Some((_, rest)) = line.split_once("dewtrap:ignore") else {
        return false;
    };
    // The reason may hold spaces, commas and dashes: cut it out before splitting into IDs.
    let (rest, reason) = match rest.split_once("reason=\"") {
        Some((before, after)) => match after.split_once('"') {
            Some((reason, tail)) => (format!("{before} {tail}"), Some(reason)),
            // No closing quote: the rest is the reason, and is still read for `expires=`. Cut
            // off instead, a forgotten quote made the suppression outlive its date.
            None => (format!("{before} {after}"), Some(after)),
        },
        None => (rest.to_string(), None),
    };
    if require_reason && reason.is_none_or(|r| r.trim().is_empty()) {
        return false;
    }
    // The IDs come first; what follows them is free text, where a word such as `well-known` or a
    // rule named in passing is not an ID.
    let (mut ids, mut listing) = (Vec::new(), true);
    for t in rest
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|t| !t.is_empty())
    {
        match (t.strip_prefix("expires="), rule_id(t)) {
            (Some(date), _) if parse_day(date).is_none_or(|d| d < today) => return false,
            (Some(_), _) => {}
            (None, Some(known)) if listing => ids.push(known),
            (None, _) => listing = false,
        }
    }
    ids.is_empty() || ids.iter().any(|known| known.eq_ignore_ascii_case(id))
}

/// `token` if it has the shape of a rule ID (`FAMILY-NNN` in any case), without the punctuation
/// prose puts after it (`inj-005.`). Judged by shape, not by the rule list: a mistyped or retired
/// ID must silence nothing, while `well-known` and `-->` stay free text.
fn rule_id(token: &str) -> Option<&str> {
    let token = token.trim_end_matches(['.', ':', ';']);
    let (family, number) = token.split_once('-')?;
    let all = |s: &str, ok: fn(&u8) -> bool| !s.is_empty() && s.bytes().all(|b| ok(&b));
    (all(family, u8::is_ascii_alphabetic) && all(number, u8::is_ascii_digit)).then_some(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TODAY: Day = 20261204;

    fn s(line: &str, id: &str) -> bool {
        suppressed(line, id, TODAY, false)
    }

    #[test]
    fn civil_date_math() {
        assert_eq!(civil(0), 19700101);
        assert_eq!(civil(59), 19700301);
        assert_eq!(civil(11_016), 20000229);
        assert_eq!(civil(19_722), 20231231);
        assert_eq!(civil(19_723), 20240101);
        assert_eq!(civil(20_791), 20261204);
        assert_eq!(civil(47_540), 21000228);
        assert_eq!(civil(47_541), 21000301); // 2100 is not a leap year
    }

    #[test]
    fn parses_dates_strictly() {
        assert_eq!(parse_day("2027-01-31"), Some(20270131));
        for bad in [
            "2027-13-01",
            "2027-1-01",
            "27-01-01",
            "next-week",
            "2027-01-00",
            "",
        ] {
            assert_eq!(parse_day(bad), None, "{bad}");
        }
    }

    #[test]
    fn both_dashes_of_a_date_are_checked_and_today_is_a_day() {
        assert_eq!(parse_day("2027/01-31"), None);
        assert_eq!(parse_day("2027-01/31"), None);
        // An expiry is compared with this: a wrong unit would end no suppression, or all of them.
        assert!((20_261_201..21_000_101).contains(&today()), "{}", today());
    }

    #[test]
    fn plain_and_id_forms_still_work() {
        assert!(s("eval(x)  # dewtrap:ignore", "INJ-005"));
        assert!(s(
            "eval(x)  # dewtrap:ignore INJ-005 trusted input",
            "INJ-005"
        ));
        assert!(s("x  // dewtrap:ignore rule example", "INJ-005"));
        assert!(s("x  # dewtrap:ignore SEC-001, INJ-005", "INJ-005"));
        assert!(!s("eval(x)  # dewtrap:ignore SEC-001", "INJ-005"));
        assert!(!s("eval(x)", "INJ-005"));
    }

    #[test]
    fn free_text_that_only_looks_like_an_id_is_a_reason() {
        // A hyphenated first word is free text, not an ID list that names no rule.
        assert!(s("eval(x)  # dewtrap:ignore well-known reason", "INJ-005"));
        assert!(s("<!-- dewtrap:ignore -->", "INJ-005"));
        assert!(s("/* dewtrap:ignore INJ-005 */", "INJ-005"));
        // IDs match in any case and with the punctuation a sentence puts after them.
        assert!(s("eval(x)  # dewtrap:ignore inj-005", "INJ-005"));
        assert!(s("eval(x)  # dewtrap:ignore INJ-005.", "INJ-005"));
        assert!(s("eval(x)  # dewtrap:ignore INJ-005: trusted", "INJ-005"));
        assert!(s(
            "eval(x)  # dewtrap:ignore sec-001, Inj-005; fine",
            "INJ-005"
        ));
        // Still closed: another rule's ID, in any spelling, silences only that rule.
        assert!(!s("eval(x)  # dewtrap:ignore sec-001.", "INJ-005"));
        assert!(!s("eval(x)  # dewtrap:ignore INJ-0055", "INJ-005"));
        assert!(!s("eval(x)  # dewtrap:ignore XINJ-005", "INJ-005"));
        // An ID inside the free text after the IDs is prose, not part of the list.
        assert!(!s("x  # dewtrap:ignore SEC-001 same as INJ-005", "INJ-005"));
    }

    #[test]
    fn every_rule_id_is_read_as_an_id() {
        for r in crate::rules::RULES {
            assert_eq!(rule_id(r.id), Some(r.id), "{}", r.id);
            let prose = format!("{}.", r.id.to_lowercase());
            assert!(rule_id(&prose).is_some_and(|t| t.eq_ignore_ascii_case(r.id)));
        }
        for text in [
            "well-known",
            "one-off",
            "-->",
            "INJ-",
            "-005",
            "A-1-2",
            "*/",
        ] {
            assert_eq!(rule_id(text), None, "{text}");
        }
        // Shaped like an ID, so it names (no) rule and silences nothing: a typo fails closed.
        assert!(!s("eval(x)  # dewtrap:ignore INJ-999 typo", "INJ-005"));
        assert!(!s("eval(x)  # dewtrap:ignore UTF-8 test data", "INJ-005"));
    }

    #[test]
    fn reason_and_expiry() {
        let line = r#"# dewtrap:ignore INJ-005 reason="one-off, see #12" expires=2026-12-04"#;
        assert!(s(line, "INJ-005"));
        assert!(!s(line, "SEC-001"));
        assert!(!s(&line.replace("2026-12-04", "2026-12-03"), "INJ-005"));
        assert!(!s("# dewtrap:ignore INJ-005 expires=soon", "INJ-005"));
        assert!(s(r#"# dewtrap:ignore reason="trusted-input""#, "INJ-005"));
        assert!(s("# dewtrap:ignore expires=2027-01-01", "INJ-005"));
    }

    #[test]
    fn an_unclosed_reason_does_not_swallow_the_expiry() {
        let open = r#"# dewtrap:ignore INJ-005 reason="legacy code expires=2026-12-03"#;
        assert!(!s(open, "INJ-005"));
        assert!(s(&open.replace("12-03", "12-04"), "INJ-005"));
        assert!(!s(r#"# dewtrap:ignore reason=" expires=soon"#, "INJ-005"));
        // It still counts as a reason, and a date inside a closed reason is only text.
        assert!(suppressed(
            &open.replace("12-03", "12-04"),
            "INJ-005",
            TODAY,
            true
        ));
        assert!(s(
            r#"# dewtrap:ignore reason="was expires=1999-01-01 before""#,
            "INJ-005"
        ));
    }

    #[test]
    fn require_reason() {
        assert!(!suppressed(
            "# dewtrap:ignore INJ-005",
            "INJ-005",
            TODAY,
            true
        ));
        assert!(!suppressed(
            r#"# dewtrap:ignore reason="""#,
            "INJ-005",
            TODAY,
            true
        ));
        assert!(suppressed(
            r#"# dewtrap:ignore INJ-005 reason="constant table""#,
            "INJ-005",
            TODAY,
            true
        ));
    }
}
