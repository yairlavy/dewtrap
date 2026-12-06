# dewtrap for VS Code

Shows findings from [dewtrap](https://github.com/yairlavy/dewtrap), the fast, fully local security and code-quality scanner, as problems in the editor. dewtrap runs on your machine, needs no network and never runs the code it scans.

<!-- Screenshot to add before the first Marketplace release: the Problems panel with a P1 finding
     (red squiggle on an `eval(...)` line), the hover showing the rule ID as a link, and the
     "Suppress INJ-005 with a reason" quick fix open. Take it from a real run; no mock-ups. -->

## What it does

- Scans each workspace folder with `dewtrap scan --format json` when the workspace opens and after every save (debounced), and shows each finding on its line.
- Severity: P0 and P1 are errors, P2 warnings, P3 information.
- The rule ID on each problem links to its page at `https://yairlavy.github.io/dewtrap/rules/<ID>/`.
- Quick fix **Suppress RULE-ID with a reason** asks for a reason and appends `dewtrap:ignore RULE-ID reason="..."` to the line, in the comment syntax of the file's language (`#`, `//`, `--`, `<!-- -->`, `/* */`). It is not offered for JSON, `.env` or `.properties` files, where a trailing comment is not safe.
- Commands: **dewtrap: Scan workspace** and **dewtrap: Explain rule** (prints `dewtrap explain` for the rule under the cursor or one you type).

Your `.dewtrap.toml`, `.dewtrapignore` and existing `dewtrap:ignore` comments apply as on the command line.

## Requirements

The `dewtrap` binary, installed as described in the [dewtrap README](https://github.com/yairlavy/dewtrap#install). The extension does not download it.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `dewtrap.path` | `dewtrap` | The executable: a name looked up on `PATH`, or an absolute path |
| `dewtrap.minimumSeverity` | `P3` | Show findings at or above this severity |
| `dewtrap.scanOnSave` | `true` | Scan again when a file is saved |

## Security

A workspace is untrusted input: anything in it may have been written by an attacker.

- In [Restricted Mode](https://code.visualstudio.com/docs/editor/workspace-trust), `dewtrap.path` from the workspace's own settings is ignored; only your user setting or `PATH` is used.
- The binary is resolved to an absolute path before it runs. Relative paths and relative `PATH` entries such as `.` are refused, so a `dewtrap.exe` committed to the repository is never picked up (Windows looks in the current directory first otherwise).
- The process is started with an argument array, never through a shell, and is stopped after 2 minutes or 64 MiB of output.
- Report fields are treated as untrusted text: control and bidirectional-override characters are removed, nothing is rendered as HTML or Markdown, file paths that leave the workspace folder are dropped, and only well-formed rule IDs are used in links or written into a file.

## Known limits

- No language server yet: the whole folder is scanned on save, not the unsaved buffer. Files changed outside the editor (for example by `git checkout`) are picked up at the next save or with **dewtrap: Scan workspace**.
- Columns can be off by one after characters outside the Basic Multilingual Plane (dewtrap counts characters, VS Code counts UTF-16 units).

## Development

```sh
npm ci
npm run typecheck
npm test          # pure modules, with node --test; no VS Code download
npm run package   # builds dewtrap-<version>.vsix
```

The `publisher` in `package.json` is `yairlavy`. Publishing needs the repository owner's own Visual Studio Marketplace publisher with that ID (and an Open VSX namespace of the same name).

## License

MIT OR Apache-2.0, at your option. See `LICENSE`.
