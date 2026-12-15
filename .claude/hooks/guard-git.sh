#!/bin/sh
# PreToolUse (Bash): git and GitHub actions this repo never takes from an agent session.
# Matches the text of the whole hook input, so it also fires on a command that only quotes one.
input=$(cat)
block() {
  echo "guard-git: $1 (see CLAUDE.md, Hard rules)" >&2
  exit 2
}
has() { printf '%s' "$input" | grep -Eq -- "$1"; }

if has 'git[^|;&]* push'; then
  has 'push[^|;&]*(--force|--force-with-lease|[[:space:]]-f([[:space:]]|\\|"|$)|[[:space:]]\+[A-Za-z0-9_./-]+)' &&
    block "never force-push or rewrite a pushed branch: add a commit on top"
  has 'push[^|;&]*[[:space:]:](main|master)([[:space:]]|\\|"|$)' &&
    block "never push to main: push a type/short-desc branch and open a PR"
fi
has '--no-verify' && block "never skip hooks with --no-verify"
has 'git[^|;&]* tag[[:space:]]+(-[asfm][^|;&]*[[:space:]]+)?v[0-9]' && block "tags are the owner's step (RELEASING.md)"
has 'gh[^|;&]* release (create|delete|edit)|/releases([[:space:]]|"|\\)[^|;&]*-X[[:space:]]*(POST|DELETE)|-X[[:space:]]*(POST|DELETE)[^|;&]*/releases' &&
  block "releases are the owner's step (RELEASING.md)"
has 'unblock-secret|push-protection-bypass|secret-scanning/push-protection-bypasses' &&
  block "never bypass push protection: split the literal with concat! and rewrite unpushed history"
exit 0
