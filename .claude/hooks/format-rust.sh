#!/bin/sh
# PostToolUse (Edit|Write): rustfmt on the edited Rust file. Never blocks.
input=$(cat)
path=$(printf '%s' "$input" | sed -n 's/.*"file_path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 | tr '\\' '/' | sed 's|//|/|g')
case $path in
  *.rs) ;;
  *) exit 0 ;;
esac
[ -f "$path" ] || exit 0
command -v rustfmt >/dev/null 2>&1 || exit 0
root=${CLAUDE_PROJECT_DIR:-.}
edition=$(sed -n 's/^edition[[:space:]]*=[[:space:]]*"\([0-9]*\)".*/\1/p' "$root/Cargo.toml" | head -n 1)
rustfmt --edition "${edition:-2024}" -- "$path" >/dev/null 2>&1
exit 0
