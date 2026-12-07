"""Detection-quality helpers for docs/BENCHMARKS.md.

  quality.py tally  DIR APP...                  findings per family and severity, per tool
  quality.py sample DIR TOOL N SEED APP...      seeded random sample as CSV (label it by hand)
  quality.py census DIR TOOL FAMILIES APP...    every finding of the given families (comma list), as CSV
  quality.py score  LABELS.csv...               precision per family with Wilson 95% intervals
  quality.py recall DIR GROUNDTRUTH.csv          documented flaws each tool reports (same file, line in range)

DIR holds <app>.dewtrap.json and <app>.semgrep.json (bench/quality.sh writes them).
Run with python3 -I. Labels: tp, fp or debatable; precision counts debatable as not-tp
(strict) and as tp (lenient).
"""

import collections
import csv
import json
import math
import os
import random
import sys


def load(d, tool, app):
    """Findings as dicts with app, rule, family, severity, file (relative to the app), line."""
    path = os.path.join(d, f"{app}.{tool}.json")
    if not os.path.exists(path):
        return []
    data = json.load(open(path))
    out = []
    if tool == "dewtrap":
        for f in data["findings"]:
            out.append(dict(rule=f["rule_id"], family=f["rule_id"].split("-")[0],
                            severity=f["severity"], file=f["file"], line=f["line"]))
    else:
        for r in data["results"]:
            meta = r["extra"].get("metadata", {})
            cwe = meta.get("cwe") or [meta.get("category", "other")]
            cwe = cwe if isinstance(cwe, list) else [cwe]
            out.append(dict(rule=r["check_id"].rsplit(".", 1)[-1], family=cwe[0].split(":")[0],
                            severity=r["extra"]["severity"], file=r["path"], line=r["start"]["line"]))
    for f in out:
        f["app"] = app
        f["file"] = f["file"].split(f"/{app}/", 1)[-1].removeprefix(f"{app}/")
    out.sort(key=lambda f: (f["file"], f["line"], f["rule"]))
    return out


def tally(d, apps):
    for tool in ("dewtrap", "semgrep"):
        rows = {a: load(d, tool, a) for a in apps}
        if not any(rows.values()):
            continue
        print(f"\n### {tool}\n\n| App | Findings | By severity | By family |\n|---|---:|---|---|")
        for a, fs in rows.items():
            sev = collections.Counter(f["severity"] for f in fs)
            fam = collections.Counter(f["family"] for f in fs)
            print(f"| {a} | {len(fs)} | " + ", ".join(f"{k} {v}" for k, v in sorted(sev.items()))
                  + " | " + ", ".join(f"{k} {v}" for k, v in fam.most_common()) + " |")


def sample(d, tool, n, seed, apps, families=None):
    pool = [f for a in apps for f in load(d, tool, a)]
    if families:
        picked = [f for f in pool if f["family"] in families]
    else:
        picked = random.Random(seed).sample(pool, min(n, len(pool)))
    w = csv.writer(sys.stdout, lineterminator="\n")
    w.writerow(["tool", "app", "rule", "family", "severity", "file", "line", "label", "note"])
    for f in sorted(picked, key=lambda f: (f["app"], f["file"], f["line"], f["rule"])):
        w.writerow([tool, f["app"], f["rule"], f["family"], f["severity"], f["file"], f["line"], "", ""])


# Third-party libraries copied into the apps (jQuery, Materialize, html5shiv, raphael).
VENDORED = ("/vendor/", "sqli/static/js/")


def wilson(k, n, z=1.96):
    """95% Wilson score interval for k successes out of n."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (max(0.0, c - h), min(1.0, c + h))


def score(paths):
    rows = [r for p in paths for r in csv.DictReader(open(p))]
    bad = [r for r in rows if r["label"] not in ("tp", "fp", "debatable")]
    if bad:
        sys.exit(f"cannot score: {len(bad)} rows without a tp/fp/debatable label")
    for tool in sorted({r["tool"] for r in rows}):
        groups = collections.defaultdict(list)
        for r in rows:
            if r["tool"] == tool:
                groups[r["family"]].append(r["label"])
                groups["ALL"].append(r["label"])
                if not any(v in r["file"] for v in VENDORED):
                    groups["ALL outside vendored JS"].append(r["label"])
        print(f"\n### {tool}\n\n| Family | n | TP | FP | Debatable | Precision (strict) | 95% CI | Precision (lenient) |")
        print("|---|---:|---:|---:|---:|---:|---|---:|")
        for fam in sorted(groups, key=lambda k: (k.startswith("ALL"), -len(groups[k]), k)):
            ls = groups[fam]
            c = collections.Counter(ls)
            n, tp = len(ls), c["tp"]
            lo, hi = wilson(tp, n)
            name = f"**{fam}**" if fam.startswith("ALL") else fam
            print(f"| {name} | {n} | {tp} | {c['fp']} | {c['debatable']} | {tp / n:.0%} | "
                  f"{lo:.0%}–{hi:.0%} | {(tp + c['debatable']) / n:.0%} |")


def recall(d, gt_path):
    gt = list(csv.DictReader(open(gt_path)))
    ids = list(dict.fromkeys(g["id"] for g in gt))
    found = {}
    for tool in ("dewtrap", "semgrep"):
        cache = {}
        for g in gt:
            fs = cache.setdefault(g["app"], load(d, tool, g["app"]))
            hit = sorted({f["rule"] for f in fs if f["file"] == g["file"]
                          and int(g["first_line"]) <= f["line"] <= int(g["last_line"])})
            found.setdefault((tool, g["id"]), set()).update(hit)
    print("| Flaw | Class | dewtrap | Semgrep |\n|---|---|---|---|")
    for i in ids:
        g = next(x for x in gt if x["id"] == i)
        cells = [", ".join(sorted(found[(t, i)])) or "missed" for t in ("dewtrap", "semgrep")]
        print(f"| {g['app']}: {i} | {g['class']} | {cells[0]} | {cells[1]} |")
    for tool in ("dewtrap", "semgrep"):
        k = sum(bool(found[(tool, i)]) for i in ids)
        lo, hi = wilson(k, len(ids))
        print(f"\n{tool}: {k}/{len(ids)} = {k / len(ids):.0%} (95% CI {lo:.0%}–{hi:.0%})")


if __name__ == "__main__":
    # Self-check against a published value: Wilson(8, 10) = 0.490-0.943.
    assert [round(x, 3) for x in wilson(8, 10)] == [0.49, 0.943]
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "tally":
        tally(args[0], args[1:])
    elif cmd == "sample":
        sample(args[0], args[1], int(args[2]), int(args[3]), args[4:])
    elif cmd == "census":
        sample(args[0], args[1], 0, 0, args[3:], set(args[2].split(",")))
    elif cmd == "score":
        score(args)
    elif cmd == "recall":
        recall(args[0], args[1])
    else:
        sys.exit(__doc__)
