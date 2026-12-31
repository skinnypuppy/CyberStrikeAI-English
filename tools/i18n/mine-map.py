#!/usr/bin/env python3
"""Mine zh->en translation pairs from this fork's own git history.

Every translation pass replaced a Chinese string literal with an English one.
Diffing each translation commit gives us (zh, en) pairs — the map is rebuilt
from history, so it survives reboots and lost temp files.
"""
import json, re, subprocess, sys

# commits that performed translation work (adjust as passes are added)
COMMITS = [
    "ad2be4f1", "835fb36c", "25772dd5", "62ad5667", "eec64c0a",
    "9802899e", "ce99235c", "b74200cd",
]

HAN = re.compile(r'[\u4e00-\u9fff]')
STR = re.compile(r'"((?:[^"\\\n]|\\.)*)"')

def literals(line):
    return [m.group(1) for m in STR.finditer(line)]

def mine(sha):
    diff = subprocess.run(["git", "show", sha, "--unified=0", "--no-color"],
                          capture_output=True, text=True).stdout
    pairs = {}
    removed, added = [], []
    for line in diff.splitlines():
        if line.startswith("+++") or line.startswith("---") or line.startswith("diff "):
            continue
        if line.startswith("-"):
            removed.append(line[1:])
        elif line.startswith("+"):
            added.append(line[1:])
        else:
            if removed and added:
                pairs.setdefault((tuple(removed), tuple(added)), 0)
            removed, added = [], []
    out = {}
    for key in pairs:
        rms, adds = key
        for r in rms:
            zh = [l for l in literals(r) if HAN.search(l)]
            if not zh:
                continue
            for a in adds:
                en = [l for l in literals(a) if not HAN.search(l) and l.strip()]
                # same count of literals, same templates -> treat as the pair
                if len(en) == len(zh):
                    for z, e in zip(zh, en):
                        if z.strip() and e.strip() and z != e:
                            out[z] = e
    return out

def main():
    total = {}
    for sha in COMMITS:
        try:
            pairs = mine(sha)
            total.update(pairs)
            print(f"{sha}: {len(pairs)} mined (cumulative {len(total)})")
        except Exception as exc:
            print(f"{sha}: skipped ({exc})", file=sys.stderr)
    with open("tools/i18n/zh-en-map.json", "w", encoding="utf-8") as fh:
        json.dump(total, fh, ensure_ascii=False, indent=0, sort_keys=True)
    print(f"wrote tools/i18n/zh-en-map.json with {len(total)} entries")

if __name__ == "__main__":
    main()
