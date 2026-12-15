#!/bin/sh
# Stop: the one check that takes about a second. Only when the tree has changes; never twice in a row.
input=$(cat)
printf '%s' "$input" | grep -Eq '"stop_hook_active"[[:space:]]*:[[:space:]]*true' && exit 0
cd "${CLAUDE_PROJECT_DIR:-.}" || exit 0
command -v cargo >/dev/null 2>&1 || exit 0
[ -n "$(git status --porcelain -- '*.rs' 2>/dev/null)" ] || exit 0
if ! out=$(cargo fmt --check 2>&1); then
  echo "cargo fmt --check fails; run cargo fmt. The full check is in CLAUDE.md." >&2
  printf '%s\n' "$out" | head -n 20 >&2
  exit 2
fi
exit 0
