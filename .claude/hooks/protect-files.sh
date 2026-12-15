#!/bin/sh
# PreToolUse (Edit|Write): golden files are written only by DEWTRAP_BLESS=1 cargo test --test report.
# Exit 2 blocks the edit and shows stderr to Claude. Input that cannot be read blocks too.
input=$(cat)
path=$(printf '%s' "$input" | sed -n 's/.*"file_path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
if [ -z "$path" ]; then
  echo "protect-files: no file_path in the hook input; refusing the edit" >&2
  exit 2
fi
# JSON doubles a Windows backslash: turn both into single forward slashes.
case $(printf '%s' "$path" | tr '\\' '/' | sed 's|//*|/|g') in
  tests/golden/* | */tests/golden/*)
    echo "protect-files: tests/golden/ is generated. Run DEWTRAP_BLESS=1 cargo test --test report and read the diff." >&2
    exit 2
    ;;
esac
exit 0
