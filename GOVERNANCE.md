# Governance

dewtrap is maintained by Yair Lavy ([@yairlavy](https://github.com/yairlavy)), who has final say on what is merged and released. The project wants more maintainers: two or more active maintainers make the project safer for its users and are required for the OpenSSF Best Practices gold level.

## How decisions are made

- Day-to-day changes go through pull requests. A change merges when CI is green and a maintainer approves it.
- Changes to security controls (see [docs/ASSURANCE_CASE.md](docs/ASSURANCE_CASE.md)), to rule IDs, or to output formats need a description of the impact on users in the pull request.
- Larger changes (a new rule family, a new output format, the AI layer) start as an issue so the design can be discussed before code is written.

## Becoming a maintainer

Contributors who have landed several substantial pull requests and reviewed others' work can be invited to become maintainers. Maintainers get merge rights and are listed here and in `.github/CODEOWNERS`.

## Security issues

Vulnerabilities are reported privately as described in [SECURITY.md](SECURITY.md) and are handled by the maintainers before any public discussion.

## Releases

Releases follow Semantic Versioning. A maintainer pushes a `v*` tag; the release workflow builds the binaries, checksums and provenance. User-visible changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Code of conduct

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).
