#!/usr/bin/env python3
"""dbit64_pycmp.py — xcheck dbit64dump 출력("n 트윅16진|- x16진 y16진")을 독립 Python FF1(bench/review_v3/ff1_ref.py)과 대조한다.
키 000102…0f, radix 2. C 구현과 코드를 나누지 않는다(AES 는 cryptography 의 AES-ECB). 2026-12-06, Dbit64(n ≤ 64) 검증용.
  ./xcheck dbit64dump 100 | python3 ../../test/dbit64_pycmp.py
"""
import collections
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "review_v3"))
from ff1_ref import FF1  # noqa: E402

f = FF1(bytes(range(16)), 2)
tot = collections.Counter()
bad = collections.Counter()
for line in sys.stdin:
    if not line.strip():
        continue
    ns, tws, xs, ys = line.split()
    n, x, y = int(ns), int(xs, 16), int(ys, 16)
    tw = b"" if tws == "-" else bytes.fromhex(tws)
    X = [(x >> (n - 1 - i)) & 1 for i in range(n)]
    yy = 0
    for d in f.encrypt(X, tw):
        yy = (yy << 1) | d
    tot[(n, len(tw))] += 1
    bad[(n, len(tw))] += yy != y
ns = sorted({k[0] for k in tot})
print(f"n = {ns[0]}..{ns[-1]} ({len(ns)}개), 트윅 길이 {sorted({k[1] for k in tot})}: {sum(tot.values())} 개 중 불일치 {sum(bad.values())}")
for k in sorted(tot):
    if bad[k]:
        print(f"  불일치 n={k[0]} t={k[1]}: {bad[k]}/{tot[k]}")
sys.exit(0 if sum(bad.values()) == 0 and sum(tot.values()) > 0 else 1)
