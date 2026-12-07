"""Counts the files dewtrap scans in a directory: walked like dewtrap (gitignore, hidden files
included, .git skipped), minus files over 1 MiB and binary files.

shortcut: binary = NUL byte in the first 8 KiB, close to but not exactly dewtrap's is_binary;
the count can differ by a few files on repos with UTF-16 or control-heavy text.
Usage: python3 -I bench/count-files.py DIR
"""

import subprocess
import sys

MAX = 1 << 20
root = sys.argv[1]
paths = subprocess.run(
    ["rg", "--files", "--hidden", "--no-require-git", "-g", "!.git", root],
    capture_output=True, check=True, text=True,
).stdout.splitlines()
n = 0
for p in paths:
    try:
        with open(p, "rb") as f:
            data = f.read(MAX + 1)
    except OSError:
        continue
    if len(data) <= MAX and b"\0" not in data[:8192]:
        n += 1
print(n)
