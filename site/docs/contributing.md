# Contributing

Contributions are welcome. dewtrap has to stay deterministic, offline and fast, so every change is checked for all three. The full guide is [CONTRIBUTING.md](https://github.com/yairlavy/dewtrap/blob/main/CONTRIBUTING.md); the Rust standards are in [docs/CODE_STANDARDS.md](https://github.com/yairlavy/dewtrap/blob/main/docs/CODE_STANDARDS.md).

## Build and test

You need stable Rust from [rustup](https://rustup.rs) with `rustfmt` and `clippy`.

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo run --release -- scan . --fail-on P2   # dewtrap scans itself
```

## Adding a rule

Every rule lives in [`src/rules.rs`](https://github.com/yairlavy/dewtrap/blob/main/src/rules.rs) with its ID, severity, scope, regex, message, why, fix, and examples of lines it must flag and lines it must not. `cargo test` fails if a rule misses one of its `bad` examples or flags a `good` one. IDs are `FAMILY-NNN`, are public API and are never reused. New rules start at P3 unless the pattern is unambiguous.

The rule pages on this site are generated from that file, so a new rule gets its page with no extra work.

## Building this site

The site lives in `site/` and uses [Material for MkDocs](https://squidfunk.github.io/mkdocs-material/). From the repository root:

```sh
cargo run --example rule_docs -- site/docs/rules       # generate the rule pages
pip install --require-hashes -r site/requirements.txt
mkdocs build --strict -f site/mkdocs.yml               # or: mkdocs serve -f site/mkdocs.yml
```

`site/docs/rules/` is generated and ignored by git; edit `src/rules.rs` instead. Pushes to `main` publish the site to GitHub Pages.

## Commits and pull requests

Use [Conventional Commits](https://www.conventionalcommits.org) (`feat(rules): ...`, `fix: ...`), one topic per branch named `type/short-desc`, and small pull requests. Security issues go through the [security policy](security.md#reporting-a-vulnerability), not public issues.
