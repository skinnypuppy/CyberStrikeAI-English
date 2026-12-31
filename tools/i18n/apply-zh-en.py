#!/usr/bin/env python3
"""Apply the zh->en literal map to Go sources and report leftovers."""
import json, os, re, sys

MAP = json.load(open('/tmp/kilo/zh_en_map.json'))
HAN = re.compile(r'[\u4e00-\u9fff]')
STR = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
LOG = re.compile(r'(zap\.|log\.|logger\.|\.Debug\(|\.Info\(|\.Warn\(|\.Fatal\(|\.Debugf\(|\.Infof\(|\.Warnf\(|\.Fatalf\()')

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

def residue():
    hits = {}
    for dirpath, _, fns in os.walk('internal'):
        for fn in fns:
            if not fn.endswith('.go') or fn.endswith('_test.go'): continue
            path = os.path.join(dirpath, fn)
            for li, line in enumerate(strip_comments(open(path, encoding='utf-8').read()).split('\n'), 1):
                if LOG.search(line): continue
                for m in STR.finditer(line):
                    if HAN.search(m.group(1)):
                        hits.setdefault(path, []).append((li, m.group(1)))
    return hits

def main():
    changed = 0
    for path, lits in residue().items():
        lines = open(path, encoding='utf-8').readlines()
        dirty = False
        for li, lit in lits:
            if lit in MAP:
                lines[li-1] = lines[li-1].replace('"' + lit + '"', '"' + MAP[lit] + '"')
                dirty = True
                changed += 1
            else:
                print('NO-MAP', path, li, lit[:80])
        if dirty:
            open(path, 'w', encoding='utf-8').writelines(lines)
    print('replaced:', changed)

if __name__ == '__main__':
    main()
