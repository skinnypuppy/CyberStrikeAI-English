#!/usr/bin/env python3
"""Re-apply the zh->en map to Go string literals after a merge from upstream.

Only replaces whole quoted literals, so it never rewrites identifiers or
comments. Run after `git merge upstream/main`, then rebuild and test.
"""
import json, os, re, sys

MAP_PATH = os.path.join(os.path.dirname(__file__), "zh-en-map.json")
M = json.load(open(MAP_PATH, encoding="utf-8"))
changed_files = 0; applied = 0
for dirpath, _, fns in os.walk("internal"):
    for fn in fns:
        if not fn.endswith(".go") or fn.endswith("_test.go"): continue
        path = os.path.join(dirpath, fn)
        src = open(path, encoding="utf-8").read()
        new = src
        for zh, en in M.items():
            new = new.replace(f'"{zh}"', f'"{en}"')
        if new != src:
            open(path, "w", encoding="utf-8").write(new)
            changed_files += 1; applied += 1
print(f"applied to {changed_files} file(s); map size {len(M)}")
