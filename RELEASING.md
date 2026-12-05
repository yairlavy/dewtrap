# Releasing dewtrap

The checklist for cutting a release. The branching and tag policy behind it is in [docs/BRANCHING.md](docs/BRANCHING.md#5-releases): releases are cut from `main` by a signed `vX.Y.Z` tag, built on hosted CI only, and a tag is never moved or reused.

Below, `X.Y.Z` is the new version and `vX.Y.Z` its tag.

## 1. Pre-flight

- [ ] `main` is green: the `ci` workflow passed on the commit you will tag, and the latest `quality` and `fuzz` runs are clean.
- [ ] The release workflow builds and smoke-tests every target as a dry run: `gh workflow run release.yml --ref main --repo yairlavy/dewtrap`, then `gh run watch`. A manual run never publishes.
- [ ] `CHANGELOG.md` `## [Unreleased]` lists every user-visible change since the last release, most important first, with security fixes under `### Security`.
- [ ] The version is the same in `Cargo.toml` and the three plugin manifests that carry one: `.claude-plugin/marketplace.json` (`plugins[0].version`), `.codex-plugin/plugin.json` and `gemini-extension.json`. `.agents/plugins/marketplace.json` has no version. `tests/plugins.rs` fails if they disagree.
- [ ] The README rules table and the `rules-N` badge match the rules (`readme_lists_every_rule_and_the_right_count` checks this).
- [ ] Locally, on an up-to-date `main`:

  ```sh
  cargo fmt --check
  cargo clippy --all-targets -- -D warnings
  cargo test --locked
  cargo run --release -- scan . --fail-on P2
  cargo deny check
  cargo publish --dry-run   # only if you will publish to crates.io
  ```

## 2. Prepare the release PR

Branch `chore/release-vX.Y.Z` from `main` and make one commit, `chore(release): vX.Y.Z`:

1. **Version** (skip for 0.1.0: everything already says `0.1.0`). Set `version = "X.Y.Z"` in `Cargo.toml` and in the three manifests above, then refresh the lock file so `--locked` builds keep working:

   ```sh
   cargo check   # updates the dewtrap entry in Cargo.lock
   cargo test --locked --test plugins
   ```

   Follow SemVer. Before 1.0, a MINOR bump (0.2.0) may break things; rule IDs, exit codes, the JSON `schema_version` and SARIF fingerprints are public API, so call out any change to them.

2. **Changelog.** Under the `## [Unreleased]` heading, insert a dated heading for the release so the existing notes move under it, and leave `Unreleased` empty above it:

   ```markdown
   ## [Unreleased]

   ## [X.Y.Z] - YYYY-MM-DD

   ...the notes that were under Unreleased...
   ```

   Then fix the link references at the bottom. For 0.1.0, replace the single `[Unreleased]` line with:

   ```markdown
   [Unreleased]: https://github.com/yairlavy/dewtrap/compare/v0.1.0...HEAD
   [0.1.0]: https://github.com/yairlavy/dewtrap/releases/tag/v0.1.0
   ```

   For later releases, point `[Unreleased]` at `compare/vX.Y.Z...HEAD` and add `[X.Y.Z]: https://github.com/yairlavy/dewtrap/compare/vPREV...vX.Y.Z`.

3. Open the PR, get it reviewed, and squash-merge it. CI must pass.

## 3. Tag and push

On the squash commit in `main`:

```sh
git switch main && git pull --ff-only
git log -1 --oneline                    # must be "chore(release): vX.Y.Z"
git tag -s vX.Y.Z -m "vX.Y.Z"           # signed and annotated
git tag -v vX.Y.Z                       # check the signature
git push origin vX.Y.Z
```

## 4. What the release workflow does

`.github/workflows/release.yml` runs on the pushed tag:

1. **build** (one job per target): `cargo build --release --locked` for x86_64 and aarch64 Linux (musl, static), macOS and Windows.
2. **smoke test**: on every runner that can execute the binary, runs `dewtrap --version` (on a tag it must print `dewtrap X.Y.Z`, so a missed version bump fails the release) and scans a one-line fixture that must give exit code 1 and an `INJ-005` finding. Targets and why:

   | Target | Runner | Executed |
   |---|---|---|
   | `x86_64-unknown-linux-musl` | `ubuntu-latest` | yes |
   | `aarch64-unknown-linux-musl` | `ubuntu-24.04-arm` | yes |
   | `x86_64-apple-darwin` | `macos-latest` (arm64) | through Rosetta; skipped with a warning if Rosetta is missing |
   | `aarch64-apple-darwin` | `macos-latest` | yes |
   | `x86_64-pc-windows-msvc` | `windows-latest` | yes |
   | `aarch64-pc-windows-msvc` | `windows-latest` (x64) | no: built only |

3. **package**: `dewtrap-<target>.tar.gz` (`.zip` on Windows) with the binary, README and licenses, plus a `.sha256` file for each archive.
4. **publish** (tags only): signs a build-provenance attestation for every archive, then creates the GitHub Release `vX.Y.Z` with all archives and checksums and generated notes.

After it finishes, replace the generated notes with the changelog section:

```sh
# Save the "## [X.Y.Z]" section of CHANGELOG.md to notes.md first.
gh release edit vX.Y.Z --repo yairlavy/dewtrap --notes-file notes.md
```

## 5. Verify the release

```sh
mkdir /tmp/dewtrap-vX.Y.Z && cd /tmp/dewtrap-vX.Y.Z
gh release download vX.Y.Z --repo yairlavy/dewtrap
ls                                   # 6 archives + 6 .sha256 files
sha256sum -c ./*.sha256              # macOS: shasum -a 256 -c ./*.sha256
for f in dewtrap-*.tar.gz dewtrap-*.zip; do
  gh attestation verify "$f" --repo yairlavy/dewtrap \
    --signer-workflow yairlavy/dewtrap/.github/workflows/release.yml
done
```

Check the release page shows the right notes and that it is marked **Latest**: `install.sh`, `install.ps1` and the Action's default `version: latest` follow it.

## 6. Test the installers and the Action

Install into a throwaway directory, pinned and latest:

```sh
# Linux / macOS, from the tag's script
DEWTRAP_VERSION=vX.Y.Z DEWTRAP_INSTALL_DIR="$(mktemp -d)" sh install.sh
# the documented one-liner (installs to ~/.local/bin; check `dewtrap --version`)
curl -fsSL https://raw.githubusercontent.com/yairlavy/dewtrap/main/install.sh | sh
```

```powershell
# Windows
$env:DEWTRAP_VERSION = 'vX.Y.Z'; $env:DEWTRAP_INSTALL_DIR = "$env:TEMP\dewtrap-test"
./install.ps1
& "$env:TEMP\dewtrap-test\dewtrap.exe" --version
```

Each must print `dewtrap X.Y.Z`. Then a quick scan: `d=$(mktemp -d) && printf 'result = eval(user_input)\n' > "$d/t.py" && dewtrap scan "$d"` exits 1 with `INJ-005`.

The Action: in a scratch repository, open a pull request with a workflow that uses the tag's commit (`git rev-parse vX.Y.Z^{commit}`):

```yaml
- uses: yairlavy/dewtrap@<commit-sha> # vX.Y.Z
  with:
    version: vX.Y.Z
```

The "Install dewtrap" step must download the release; the warning "building it from source with cargo" means it did not find the binary. Re-running the `action-test` workflow on any PR that touches `action.yml` covers the same path on Linux and macOS.

## 7. crates.io (optional)

Needs a crates.io API token with publish rights for `dewtrap` (`cargo login`). Publishing is permanent: a version can be yanked but never deleted or replaced.

```sh
git switch --detach vX.Y.Z
cargo publish --dry-run --locked     # packs about 29 files; tests/plugins.rs and repo tooling are excluded on purpose
cargo publish --locked
```

Then check `cargo install dewtrap --version X.Y.Z --locked` in a clean environment.

## 8. Announce

Plugins install from the repository, so users of the Claude Code, Codex and Gemini CLI plugins get the new version from `main`. Update anything that pins a version or SHA in docs or examples outside this repo.

## Rollback

Default: **roll forward**. Fix on `main` and release `vX.Y.(Z+1)` (see [docs/BRANCHING.md](docs/BRANCHING.md#6-hotfixes)). Tags are not reused.

If a release is broken or unsafe and must stop being installed now:

```sh
# Hide it from users first: install.sh, install.ps1 and the Action's `latest`
# fall back to the previous release.
gh release edit vX.Y.Z --repo yairlavy/dewtrap --draft=true

# Delete the release outright (and, with --cleanup-tag, its tag). The v* tag ruleset
# blocks tag deletion, so a repository admin has to bypass it.
gh release delete vX.Y.Z --repo yairlavy/dewtrap --cleanup-tag --yes

# crates.io: stop new installs; existing Cargo.lock files keep working.
cargo yank --version X.Y.Z dewtrap
```

Then add a `### Security` or `### Fixed` note for the patch release that says what was wrong with `X.Y.Z`. If the workflow failed before the **publish** job, nothing was released: fix `main` and release the next PATCH.
