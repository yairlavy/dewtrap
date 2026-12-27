"""Score dewtrap against public datasets whose labels were made by others.

  labelled.py BINARY DATA_DIR     prints one line per dataset

DATA_DIR holds shallow clones of OWASP-Benchmark/BenchmarkPython, s2e-lab/SecurityEval and
semgrep/semgrep-rules. Run with python3 -I. Results and their limits: docs/BENCHMARKS.md.
"""

import collections
import csv
import glob
import json
import os
import re
import subprocess
import sys

# Which rules answer for which OWASP Benchmark category. Categories without a rule count as misses.
OWASP = {
    "cmdi": "INJ-003 INJ-004 INJ-020 INJ-021 INJ-022 INJ-023", "sqli": "INJ-001 INJ-002 INJ-027",
    "xss": "INJ-009 INJ-012 INJ-024 INJ-025 INJ-026 INJ-032",
    "pathtraver": "INJ-010 INJ-011 INJ-017 INJ-018 WEB-020", "codeinj": "INJ-005 INJ-006",
    "deserialization": "INJ-007 INJ-008", "redirect": "INJ-013", "xxe": "INJ-014 INJ-029",
    "hash": "WEB-003 CRY-004", "weakrand": "WEB-006", "securecookie": "WEB-008",
    "ldapi": "INJ-031", "xpathi": "INJ-030",
}
SEMGREP = ["ai", "python/lang/security", "python/flask/security", "python/django/security",
           "javascript/lang/security", "javascript/express/security"]
LABEL = re.compile(r"(ruleid|ok)\s*:\s*([\w.-]+)")
# "This file uses SDK X" is an inventory label, not a flaw.
INVENTORY = re.compile(r"detect-(openai|anthropic|gemini|cohere|langchain|mistral|huggingface|genai"
                       r"|promptfoo|apple|core|tensor|pytorch|vercel)")


def scan(binary, folder):
    cmd = [binary, "scan", ".", "--no-config", "--format", "json"]
    out = subprocess.run(cmd, cwd=folder, capture_output=True, text=True, check=False)
    if out.returncode not in (0, 1):
        sys.exit(f"dewtrap failed in {folder}: {out.stderr[-500:]}")
    return json.loads(out.stdout)["findings"]


def owasp(binary, root):
    found = collections.defaultdict(set)
    for f in scan(binary, f"{root}/testcode"):
        if m := re.search(r"BenchmarkTest\d+", f["file"]):
            found[m[0]].add(f["rule_id"])
    total = collections.Counter()
    with open(f"{root}/expectedresults-0.1.csv", encoding="utf-8") as fh:
        for name, category, real, *_ in csv.reader(fh):
            if not name.startswith("#"):
                hit = bool(found[name] & set(OWASP.get(category, "").split()))
                total[real.strip() == "true", hit] += 1
    real, safe = total[True, True] + total[True, False], total[False, True] + total[False, False]
    tpr, fpr = total[True, True] / real, total[False, True] / safe
    print(f"OWASP BenchmarkPython 0.1: {total[True, True]}/{real} found ({tpr:.0%}), "
          f"{total[False, True]}/{safe} safe cases flagged ({fpr:.0%}), score {tpr - fpr:+.2f}")


def security_eval(binary, folder):
    files = glob.glob(f"{folder}/**/*.py", recursive=True)
    print(f"SecurityEval: {len({f['file'] for f in scan(binary, folder)})}/{len(files)} files flagged")


def semgrep(binary, folder, name):
    hits = collections.defaultdict(set)
    for f in scan(binary, folder):
        hits[f["file"]].add(f["line"])
    total = collections.Counter()
    for path in glob.glob(f"{folder}/**/*", recursive=True):
        if not path.endswith((".py", ".ts", ".js", ".tsx")):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().split("\n")
        for i, line in enumerate(lines):
            m = LABEL.search(line)
            if not m or INVENTORY.search(m[2]):
                continue
            j = i + 1
            while j < len(lines) and LABEL.search(lines[j]):
                j += 1
            # The label stands above the statement, which can span a few lines.
            hit = any(k in hits[os.path.relpath(path, folder)] for k in range(j + 1, j + 5))
            total[m[1], hit] += 1
    print(f"semgrep-rules {name}: {total['ruleid', True]}/{total['ruleid', True] + total['ruleid', False]} "
          f"flaws found, {total['ok', True]}/{total['ok', True] + total['ok', False]} safe lines flagged")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    binary, data = os.path.abspath(sys.argv[1]), sys.argv[2]
    owasp(binary, f"{data}/BenchmarkPython")
    security_eval(binary, f"{data}/SecurityEval/Testcases_Insecure_Code")
    for name in SEMGREP:
        semgrep(binary, f"{data}/semgrep-rules/{name}", name)
