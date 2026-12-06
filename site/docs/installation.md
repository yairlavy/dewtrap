# Installation

## Prebuilt binaries

Binaries for Linux, macOS and Windows (x86_64 and ARM64) are on the [releases page](https://github.com/yairlavy/dewtrap/releases), each with a SHA-256 checksum and a signed build-provenance attestation. The install scripts pick the right one, verify the checksum, and install to your user directory without root.

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/yairlavy/dewtrap/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/yairlavy/dewtrap/main/install.ps1 | iex
```

Prefer to read a script before running it? Download it, look, then run `sh install.sh`.

## Verify provenance

Each release archive carries a build-provenance attestation signed by GitHub Actions:

```sh
gh attestation verify dewtrap-*.tar.gz --repo yairlavy/dewtrap
```

## From source

Needs Rust 1.85 or newer:

```sh
cargo install --git https://github.com/yairlavy/dewtrap dewtrap --locked
```

## Check it works

```sh
dewtrap --version
dewtrap rules        # list the built-in rules
```
