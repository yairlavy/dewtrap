#!/usr/bin/env bash
# Runs dewtrap (and Semgrep, unless NO_SEMGREP=1) on the intentionally vulnerable apps and prints
# findings per family and severity. Raw JSON goes to $BENCH_DIR/vuln/<app>.<tool>.json (not
# committed: Juice Shop's planted keys would trip push protection).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
B=${BENCH_DIR:-/tmp/bench}
D=$here/../target/release/dewtrap
apps=$(awk -F'\t' '$2 == "vuln" { print $1 }' "$here/targets.tsv")
for a in $apps; do
  "$D" scan "$B/vuln/$a" --no-config --fail-on P3 --format json -o "$B/vuln/$a.dewtrap.json" || true
  if [ "${NO_SEMGREP:-}" != 1 ]; then
    "$B/tools/venv/bin/semgrep" scan --metrics=off --disable-version-check --quiet \
      --config "$B/tools/semgrep-rules-dewtrap-langs" --json -o "$B/vuln/$a.semgrep.json" "$B/vuln/$a" || true
  fi
done
python3 -I "$here/quality.py" tally "$B/vuln" $apps
