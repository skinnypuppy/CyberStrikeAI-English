#!/usr/bin/env python3
"""Audit: list user-facing Chinese string literals that survived translation.

- Go sources (non-test): Han inside string literals, skipping comment-only
  lines and log lines (zap/log) — those stay untranslated by policy.
- Frontend src: Han outside of t() fallback args.

Exit code 1 when any residue is found (CI-friendly).
"""
import argparse, json, os, re, sys

HAN = re.compile(r'[\u4e00-\u9fff]')
STR = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
LOG = re.compile(r'(zap\.|log\.|logger\.|\.Debug\(|\.Info\(|\.Warn\(|\.Fatal\(|'
                  r'\.Debugf\(|\.Infof\(|\.Warnf\(|\.Fatalf\()')

def strip_comments(src):
    out, i, n, inb = [], 0, len(src), False
    while i < n:
        if inb:
            if src.startswith('*/', i): inb, i = False, i + 2
            else: i += 1
            continue
        if src.startswith('//', i):
            i = n if (j := src.find('\n', i)) < 0 else j
            continue
        if src.startswith('/*', i): inb, i = True, i + 2; continue
        out.append(src[i]); i += 1
    return ''.join(out)

def scan_go(root='internal'):
    hits = {}
    for dirpath, _, fns in os.walk(root):
        for fn in fns:
            if not fn.endswith('.go') or fn.endswith('_test.go'): continue
            path = os.path.join(dirpath, fn)
            for li, line in enumerate(strip_comments(open(path, encoding='utf-8', errors='replace').read()).split('\n'), 1):
                if LOG.search(line): continue
                for m in STR.finditer(line):
                    if HAN.search(m.group(1)):
                        hits.setdefault(path, []).append((li, m.group(1)))
    return hits

def scan_web(root='web/frontend/src'):
    hits = {}
    for dirpath, _, fns in os.walk(root):
        for fn in fns:
            if not fn.endswith(('.jsx', '.js', '.ts')): continue
            path = os.path.join(dirpath, fn)
            text = open(path, encoding='utf-8').read()
            out = []
            for li, line in enumerate(text.split('\n'), 1):
                # skip pure fallback args: t('...', null, '中文')
                probe = re.sub(r"t\('[^']+',\s*[^,]*,\s*'[^']*[\u4e00-\u9fff][^']*'\)", "T()", line)
                if HAN.search(probe):
                    out.append((li, line.strip()[:100]))
            if out: hits[path] = out
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--web', action='store_true', help='scan the frontend instead of Go')
    args = ap.parse_args()
    hits = scan_web() if args.web else scan_go()
    total = sum(len(v) for v in hits.values())
    for path, items in sorted(hits.items(), key=lambda kv: -len(kv[1])):
        print(f"{len(items):4}  {path}")
        if args.verbose_flag if False else total < 80:
            for li, lit in items[:6]: print(f"     L{li}: {lit[:90]}")
    print(f"total: {total} literal(s) in {len(hits)} file(s)")
    sys.exit(1 if total else 0)

main()
