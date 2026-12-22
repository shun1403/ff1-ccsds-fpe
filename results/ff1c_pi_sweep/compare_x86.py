#!/usr/bin/env python3
"""compare_x86.py — Pi 스윕(이 폴더)과 x86 스윕(../ff1c_x86_sweep)을 점마다 견준다 (2026-11-23).

    python3 compare_x86.py      (두 폴더의 summary.csv, raw_runs.csv 를 읽고 compare_x86.md 를 쓴다)

두 캠페인 모두 -O2, 트윅 8 B, AES-128, 같은 격자(sweep_grid.txt), 같은 C 소스(host_bench.c a983c514…).
"""
import csv
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
X86 = HERE.parent / "ff1c_x86_sweep"
MODES = "A C D D32 Dbit Y".split()


def load(d):
    S = {}
    for r in csv.DictReader(open(d / "summary.csv")):
        if r["part"] == "sweep":
            S[(r["mode"], int(r["radix"]), int(r["n"]))] = float(r["mean_us"])
    return S


def sinks(d):
    s = {}
    for r in csv.DictReader(open(d / "raw_runs.csv")):
        if r["part"] == "sweep":
            s.setdefault((r["mode"], r["radix"], r["n"]), set()).add(r["sink"])
    return s


X, P = load(X86), load(HERE)
sx, sp = sinks(X86), sinks(HERE)
same = sum(1 for k in sp if len(sp[k]) == 1 and sp[k] == sx.get(k))
pts = sorted({(k[1], k[2]) for k in P if k[0] == "D"})
allp = sorted({(k[1], k[2]) for k in P})

md = ["# Pi 3B 대 x86 radix·n 스윕 비교 (-O2, 트윅 8 B, AES-128)", "",
      f"- 출력 요약값(sink): Pi {len(sp)} 점 가운데 {same} 점이 rep 5 회 모두 하나이고 x86 과 같다.",
      f"- D 가 다루는 점 {len(pts)} 개, 전체 {len(allp)} 개.", ""]

yx = [X[("Y",) + p] / X[("D",) + p] for p in pts]
yp = [P[("Y",) + p] / P[("D",) + p] for p in pts]
md += ["## 1. D 가 다루는 점에서 Y/D", "",
       "| 플랫폼 | Y 가 D 보다 빠른 점 | Y/D 최솟값 | Y/D 최댓값 |", "|---|---|---|---|",
       f"| x86 | {sum(v < 1 for v in yx)} / {len(pts)} | {min(yx):.2f} | {max(yx):.2f} |",
       f"| Pi 3B | {sum(v < 1 for v in yp)} / {len(pts)} | {min(yp):.2f} | {max(yp):.2f} |", ""]

md += ["## 2. 점마다 가장 빠른 FF1 구성의 개수", "", "| 플랫폼 | " + " | ".join(MODES) + " |", "|---" * (len(MODES) + 1) + "|"]
for name, S in (("x86", X), ("Pi 3B", P)):
    c = Counter()
    for p in allp:
        v = {m: S[(m,) + p] for m in MODES if (m,) + p in S}
        c[min(v, key=v.get)] += 1
    md.append(f"| {name} | " + " | ".join(str(c[m]) for m in MODES) + " |")
md.append("")

md += ["## 3. D 경계 바로 다음 n 에서 늘어나는 시간 (µs, 모든 radix 의 최소–최대)", "",
       "트윅 8 B 에서 b = 8 B 가 되면 Q 가 두 블록이 되어 라운드마다 AES 가 하나 늘어난다 (10 회).", "",
       "| 플랫폼 | Y 증가 | A 증가 |", "|---|---|---|"]
for name, S in (("x86", X), ("Pi 3B", P)):
    jy, ja = [], []
    for r in sorted({k[1] for k in S}):
        ns = sorted({k[2] for k in S if k[1] == r})
        nm = max(n for n in ns if ("D", r, n) in S)
        nx = min(n for n in ns if n > nm)
        jy.append(S[("Y", r, nx)] - S[("Y", r, nm)]); ja.append(S[("A", r, nx)] - S[("A", r, nm)])
    md.append(f"| {name} | {min(jy):.2f}–{max(jy):.2f} | {min(ja):.2f}–{max(ja):.2f} |")
md.append("")

md += ["## 4. 프로젝트 영역 (radix 2, n 27) 의 Pi/x86 시간 비", "", "| 구성 | Pi µs | x86 µs | Pi/x86 |", "|---|---|---|---|"]
for m in MODES:
    md.append(f"| {m} | {P[(m, 2, 27)]:.3f} | {X[(m, 2, 27)]:.3f} | {P[(m, 2, 27)] / X[(m, 2, 27)]:.2f} |")
md.append("")

ad_x = [X[("A",) + p] / X[("D",) + p] for p in pts]
ad_p = [P[("A",) + p] / P[("D",) + p] for p in pts]
md += ["## 5. A/D (D 가 다루는 점)", "", "| 플랫폼 | 최솟값 | 최댓값 |", "|---|---|---|",
       f"| x86 | {min(ad_x):.2f} | {max(ad_x):.2f} |", f"| Pi 3B | {min(ad_p):.2f} | {max(ad_p):.2f} |", ""]

(HERE / "compare_x86.md").write_text("\n".join(md) + "\n")
print("\n".join(md))
