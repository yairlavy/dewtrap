"""Markdown table from hyperfine 2.x JSON exports: wall time mean ± stddev, CPU time, peak memory.
Usage: python3 -I bench/summarize.py bench/results/speed-*.json
"""

import json
import os
import sys

print("| Target | Tool | Runs | Wall time (s) | CPU time user+sys (s) | Peak RSS (MB) |")
print("|---|---|---:|---:|---:|---:|")
for path in sys.argv[1:]:
    target = os.path.basename(path).split("-")[1]
    for r in json.load(open(path))["results"]:
        s = r["summary"]
        w, c = s["time_wall_clock"], s["time_cpu"]
        sd = f" ± {w['stddev']:.2f}" if w["stddev"] is not None else " (1 run)"
        name = r.get("name") or r["command"].split()[0].rsplit("/", 1)[-1]
        print(f"| {target} | {name} | {w['count']} | {w['mean']:.2f}{sd} | {c['mean']:.2f} | "
              f"{s['memory_peak_resident']['mean'] / 1e6:.0f} |")
