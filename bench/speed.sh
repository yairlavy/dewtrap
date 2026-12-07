#!/usr/bin/env bash
# Times dewtrap and the comparison tools on the speed targets with hyperfine; JSON per target and
# tool group goes to bench/results/. Usage: bench/speed.sh [target...]   (default: all speed targets)
# Slow tools get fewer runs on big repos: SEMGREP_RUNS_<target>, DS_RUNS_<target> override them.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
B=${BENCH_DIR:-/tmp/bench}
T=$B/tools
D=$here/../target/release/dewtrap
H="$T/bin/hyperfine -N -i --style basic"
out=$here/results
mkdir -p "$out"
targets=${*:-$(awk -F'\t' '$2 == "speed" { print $1 }' "$here/targets.tsv")}

runs() { local v="${1}_RUNS_$2"; echo "${!v:-$3}"; }
# Defaults from one probe run each (2 cores): detect-secrets takes ~60 s on LangChain and curl and
# 10 min on Grafana; Semgrep takes 84 s per run on Express and minutes on the larger repos.
DS_RUNS_lc=${DS_RUNS_lc:-3} DS_RUNS_curl=${DS_RUNS_curl:-3} DS_RUNS_grafana=${DS_RUNS_grafana:-1}
SEMGREP_CAP_grafana=${SEMGREP_CAP_grafana:-600}
SEMGREP_RUNS_curl=${SEMGREP_RUNS_curl:-3} SEMGREP_RUNS_lc=${SEMGREP_RUNS_lc:-3} SEMGREP_RUNS_grafana=${SEMGREP_RUNS_grafana:-1}

for t in $targets; do
  r=$B/$t
  echo "== $t: $(python3 -I "$here/count-files.py" "$r") files, $(nproc) cores, load $(cut -d' ' -f1-3 /proc/loadavg)"
  $H --warmup 2 --runs 10 --export-json "$out/speed-$t-dewtrap.json" \
    -n dewtrap "$D scan $r --no-config --fail-on P3 --format json -o /dev/null" \
    -n dewtrap-secrets "$D scan $r --config $here/sec-only.toml --fail-on P3 --format json -o /dev/null"
  $H --warmup 1 --runs 5 --export-json "$out/speed-$t-workflows.json" \
    -n dewtrap-workflows "$D scan $r/.github/workflows --no-config --fail-on P3 --format json -o /dev/null" \
    -n zizmor "$T/venv/bin/zizmor --offline --format json $r/.github/workflows"
  n=$(runs DS "$t" 5)
  # detect-secrets scans nothing when given a path outside the working directory, so cd first
  # (shell mode: a few ms of overhead on a multi-second run).
  $T/bin/hyperfine --shell=default -i --style basic --runs "$n" $( [ "$n" -gt 1 ] && echo --warmup 1 ) \
    --export-json "$out/speed-$t-detect-secrets.json" \
    -n detect-secrets "cd $r && $T/venv/bin/detect-secrets scan --all-files ."
  n=$(runs SEMGREP "$t" 5)
  cap=$(runs SEMGREP_CAP "$t" 0)
  if [ "$cap" -gt 0 ]; then
    # One capped run instead of hyperfine: a run past the cap is reported, not waited for.
    s=$(date +%s)
    if timeout "$cap" "$T/venv/bin/semgrep" scan --metrics=off --disable-version-check --quiet \
        --config "$T/semgrep-rules-dewtrap-langs" --json -o /dev/null "$r"; then
      echo "semgrep on $t: $(( $(date +%s) - s )) s (1 run)"
    else
      echo "semgrep on $t: did not finish within ${cap} s"
      pkill -f semgrep-core || true
    fi
    continue
  fi
  $H --runs "$n" --export-json "$out/speed-$t-semgrep.json" \
    -n semgrep "$T/venv/bin/semgrep scan --metrics=off --disable-version-check --quiet --config $T/semgrep-rules-dewtrap-langs --json -o /dev/null $r"
done
python3 -I "$here/summarize.py" "$out"/speed-*.json
