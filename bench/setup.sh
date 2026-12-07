#!/usr/bin/env bash
# Fetches every benchmark target at its pinned commit and installs the comparison tools.
# Usage: bench/setup.sh            (BENCH_DIR defaults to /tmp/bench)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
B=${BENCH_DIR:-/tmp/bench}
T=$B/tools
mkdir -p "$B/vuln" "$T"

# fetch <dir> <url> <commit>: shallow checkout of exactly that commit (re-runs only verify it).
fetch() {
  if [ ! -d "$1/.git" ]; then
    git init -q "$1"
    git -C "$1" fetch -q --depth 1 "$2" "$3"
    git -C "$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
  fi
  local head; head=$(git -C "$1" rev-parse HEAD)
  [ "$head" = "$3" ] || { echo "cannot use $1: at $head, want $3" >&2; exit 1; }
}

grep -v '^#' "$here/targets.tsv" | while IFS=$'\t' read -r name group url sha; do
  if [ "$group" = vuln ]; then fetch "$B/vuln/$name" "$url" "$sha"; else fetch "$B/$name" "$url" "$sha"; fi
done
fetch "$T/semgrep-rules" https://github.com/semgrep/semgrep-rules 8eb1ac1eaf0926a8b0434a68552f74edcda40db4

[ -x "$T/venv/bin/semgrep" ] || {
  python3 -m venv "$T/venv"
  "$T/venv/bin/pip" install -q semgrep==1.188.0 zizmor==1.33.1 detect-secrets==1.5.0
}
[ -x "$T/bin/hyperfine" ] || cargo install --locked hyperfine@2.0.0 --root "$T"

# Semgrep rules for the languages dewtrap covers (Python, JS/TS, C, shell, Dockerfile, YAML incl.
# GitHub Actions, JSON, Terraform, secrets in any file, AI/LLM rules); test fixtures left out.
R=$T/semgrep-rules-dewtrap-langs
rm -rf "$R" && mkdir -p "$R"
( cd "$T/semgrep-rules"
  find python javascript typescript c bash dockerfile yaml json terraform generic \
       ai/python ai/typescript ai/generic ai/ai-best-practices \
       -name '*.yaml' ! -name '*.test.yaml' ! -path '*/fixtures/*' -print0 \
    | xargs -0 grep -l '^rules:' | while read -r f; do
        mkdir -p "$R/$(dirname "$f")"; cp "$f" "$R/$f"; done )
echo "semgrep rule files: $(find "$R" -name '*.yaml' | wc -l)"

# Versions, for the record.
"$here/../target/release/dewtrap" --version 2>/dev/null || echo "build dewtrap: cargo build --release"
"$T/venv/bin/semgrep" --version; "$T/venv/bin/zizmor" --version
"$T/venv/bin/detect-secrets" --version; "$T/bin/hyperfine" --version
