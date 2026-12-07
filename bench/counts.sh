#!/usr/bin/env bash
# Like-for-like finding counts: dewtrap's CICD rules vs zizmor on .github/workflows, and dewtrap's
# SEC rules vs detect-secrets. Prints Markdown tables; counts only, no file names.
# Usage: bench/counts.sh   (after bench/setup.sh; Grafana is left out of the secrets table because
# one detect-secrets run on it takes ~13 minutes on 2 cores)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
B=${BENCH_DIR:-/tmp/bench}
T=$B/tools
D=$here/../target/release/dewtrap
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "| Repository | Workflow files | dewtrap CICD | zizmor (offline, --no-config) | zizmor by audit |"
echo "|---|---:|---:|---:|---|"
for t in lc curl express grafana; do
  w=$B/$t/.github/workflows
  "$D" scan "$w" --no-config --fail-on P3 --format json -o "$tmp/d.json" 2>/dev/null || true
  "$T/venv/bin/zizmor" --offline --no-config --format json "$w" > "$tmp/z.json" 2>/dev/null || true
  python3 -I - "$t" "$(ls "$w" | wc -l)" "$tmp/d.json" "$tmp/z.json" <<'EOF'
import collections, json, sys
t, n, d, z = sys.argv[1:]
d = collections.Counter(f["rule_id"] for f in json.load(open(d))["findings"])
z = collections.Counter(f["ident"] for f in json.load(open(z)))
fmt = lambda c: ", ".join(f"{k} {v}" for k, v in c.most_common()) or "none"
print(f"| {t} | {n} | {sum(d.values())} ({fmt(d)}) | {sum(z.values())} | {fmt(z)} |")
EOF
done

echo
echo "| Repository | dewtrap SEC findings | detect-secrets findings | detect-secrets files with a finding |"
echo "|---|---:|---:|---:|"
for r in lc curl express vuln/juiceshop; do
  "$D" scan "$B/$r" --config "$here/sec-only.toml" --fail-on P3 --format json -o "$tmp/d.json" 2>/dev/null || true
  # detect-secrets scans nothing when given a path outside the working directory.
  (cd "$B/$r" && "$T/venv/bin/detect-secrets" scan --all-files . > "$tmp/s.json")
  python3 -I - "$r" "$tmp/d.json" "$tmp/s.json" <<'EOF'
import json, sys
r, d, s = sys.argv[1:]
d = json.load(open(d))["findings"]
s = json.load(open(s))["results"]
print(f"| {r.split('/')[-1]} | {len(d)} | {sum(len(v) for v in s.values())} | {len(s)} |")
EOF
done
