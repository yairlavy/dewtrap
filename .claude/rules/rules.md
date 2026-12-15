---
paths:
  - "src/rules.rs"
---

# Writing or changing a rule

- `bad` examples hold the most common real shape and the known bypasses, not only what the regex was written for: a call inside the arguments, the other quote type, the JavaScript spelling next to the Python one, a prefixed name (`db_password`; `_` is a word character, so `\bpassword` does not match it). `good` examples hold the nearest safe look-alike.
- Each `unless` gets a `bad` example for the most dangerous case it must not hide.
- Examples are checked against the pattern only, not the scope. Check `Scope::applies` for the file names real projects use (`.mts`, `App.PY`, `action.yml`, `Containerfile`).
- Write `\b`; the engine makes it ASCII. Never a Unicode boundary, no look-around, `regex` crate only.
- Prefer a narrow scope. A `Scope::Any` rule is paid by every file kind; sets are chunked at `RULES_PER_SET`; never raise `dfa_size_limit`. A new `Scope` variant also needs the groups in `Engine::new`, `tests/properties.rs` and the fuzz targets.
- Before the PR run the `rule-bench` skill: time and hits before and after, and read every new hit. Tighten the rule until the new hits are mostly real (the first SEC-006 widening added three false positives on Juice Shop and was narrowed to lower-case prefixes).
- Write in the PR which forms the rule still misses.
- An example the self-scan flags gets `// dewtrap:ignore rule example`; secret-shaped examples are split with `concat!`.
- IDs are `FAMILY-NNN`, public, never reused. A new rule also needs its README table row and the badge count (`readme_lists_every_rule_and_the_right_count`); new rules start at P3 unless the pattern is unambiguous.
