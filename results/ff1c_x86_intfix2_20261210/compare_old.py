#!/usr/bin/env python3
"""compare_old.py — 12-10 재측정(이 폴더: 나눗셈 중복·Q 0채우기 고침)을 12-09 재측정과 2026-12-07 까지의 x86 캠페인에 견준다. 새 측정 없음.

    python3 compare_old.py      → compare_old.md

1. 틀 확인: 바뀌지 않은 구성(A, B, C, Y, ctr, gcm, conv)의 평균이 기준 캠페인과 같은지(비 new/old)와 sink(출력 요약)가 같은지.
2. 12-10 에 바뀐 구성(D, D32, Dbit, Dbit64)의 비 new/old.
기준은 둘: 12-09 재측정(../ff1c_x86_intfix_20261209) 과 옛 캠페인(반쪽 정수화 이전 코드).
3. 스윕: uint64 경로(D)가 다룰 수 있는 점에서 Yang(Y)이 D 보다 빠른 점의 수, 66개 점에서 Y 가 가장 빠른 점의 수 (옛·새).
입력: main/, dbit64/, sweep/ 의 raw_runs.csv·summary.csv (이 폴더),
      ../ff1c_x86/, ../ff1c_x86_dbit64/, ../ff1c_x86_sweep/ (옛 캠페인).
"""
import collections
import csv
import os
import statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.dirname(HERE)
CHANGED = {"D", "D32", "Dbit", "Dbit64"}


def rows(p):
    return list(csv.DictReader(open(p)))


def mean_by(rs, keys):
    g = collections.defaultdict(list)
    s = collections.defaultdict(set)
    for r in rs:
        k = tuple(r[x] for x in keys)
        g[k].append(float(r["mean_us"]))
        s[k].add(r["sink"])
    return {k: (st.mean(v), st.stdev(v) if len(v) > 1 else 0.0, len(v)) for k, v in g.items()}, s


def table(old_rs, new_rs, keys, title, L):
    om, osk = mean_by(old_rs, keys)
    nm, nsk = mean_by(new_rs, keys)
    L += ["## " + title, "", "| " + " | ".join(keys) + " | 옛 평균 (µs) | 새 평균 (µs) | 새/옛 | sink 같음 |",
          "|" + "---|" * (len(keys) + 4)]
    same, diff, worst = [], [], 0.0
    for k in sorted(set(om) & set(nm)):
        r = nm[k][0] / om[k][0]
        sk = "예" if osk[k] == nsk[k] else "아니오"
        L.append("| " + " | ".join(k) + " | %.4f | %.4f | %.3f | %s |" % (om[k][0], nm[k][0], r, sk))
        mode = k[keys.index("mode")]
        (diff if mode in CHANGED else same).append((r, sk, k))
    if same:
        rs = [x[0] for x in same]
        L += ["", "- 바뀌지 않은 구성 %d 개: 새/옛 %.3f–%.3f, sink 다름 %d 개." % (
            len(same), min(rs), max(rs), sum(1 for x in same if x[1] != "예"))]
    if diff:
        rs = [x[0] for x in diff]
        L += ["- 바뀐 구성(D·D32·Dbit·Dbit64) %d 개: 새/옛 %.3f–%.3f, sink 다름 %d 개." % (
            len(diff), min(rs), max(rs), sum(1 for x in diff if x[1] != "예"))]
    L.append("")


def sweep_counts(rs, L, label):
    m = collections.defaultdict(dict)
    for r in rs:
        if r["part"] != "sweep" or r["tw"] != "8" or r["keybits"] != "128":
            continue
        m[(int(r["radix"]), int(r["n"]))].setdefault(r["mode"], []).append(float(r["mean_us"]))
    m = {k: {md: st.mean(v) for md, v in d.items()} for k, d in m.items()}
    d_pts = [k for k in m if "D" in m[k]]
    y_beats_d = [k for k in d_pts if m[k]["Y"] < m[k]["D"]]
    y_best = [k for k in m if min(m[k], key=m[k].get) == "Y"]
    fw_best = [k for k in m if min(m[k], key=m[k].get) in ("D", "D32", "Dbit")]
    L.append("- %s: 점 %d 개, D 가 다루는 점 %d 개 중 Y < D 인 점 %d 개; Y 가 가장 빠른 점 %d 개; 고정폭(D·D32·Dbit)이 가장 빠른 점 %d 개."
             % (label, len(m), len(d_pts), len(y_beats_d), len(y_best), len(fw_best)))
    return m


def main():
    L = ["# x86 재측정(12-10, 나눗셈 중복·Q 0채우기 고침) 과 12-09 재측정·옛 캠페인 비교", "",
         "새: 이 폴더 (bench/ff1c/build/intfix2_20261210, 2026-12-10). 기준 1: results/ff1c_x86_intfix_20261209 (12-09, 반쪽 정수 첫 판). "
         "기준 2: results/ff1c_x86 (11-10), ff1c_x86_dbit64 (12-06), ff1c_x86_sweep (11-20) — 반쪽 정수화 이전 코드. "
         "모두 x86 i7-12700F WSL2, CPU 19 고정, 30 rep × 100,000. 12-10 에 바뀐 코드는 D·D32·Dbit·Dbit64 뿐이다.", ""]
    P = os.path.join(R, "ff1c_x86_intfix_20261209")
    for ref, lab, oldmain, olddb, oldsw in (
            (P, "12-09", os.path.join(P, "main"), os.path.join(P, "dbit64"), os.path.join(P, "sweep")),
            (R, "옛", os.path.join(R, "ff1c_x86"), os.path.join(R, "ff1c_x86_dbit64"), os.path.join(R, "ff1c_x86_sweep"))):
        L += ["# 기준: %s" % lab, ""]
        table(rows(os.path.join(oldmain, "raw_runs.csv")), rows(os.path.join(HERE, "main", "raw_runs.csv")),
              ["opt", "mode", "tw"], "1. 주 캠페인 (기수 2, n = 27) — 기준 " + lab, L)
        table(rows(os.path.join(olddb, "raw_runs.csv")), rows(os.path.join(HERE, "dbit64", "raw_runs.csv")),
              ["part", "mode", "tw", "n"], "2. Dbit64 캠페인 (기수 2, n = 20…64) — 기준 " + lab, L)
        old = rows(os.path.join(oldsw, "raw_runs.csv"))
        new = rows(os.path.join(HERE, "sweep", "raw_runs.csv"))
        table(old, new, ["part", "opt", "mode", "tw", "radix", "n", "keybits"], "3. 스윕과 AES-256 캠페인 — 기준 " + lab, L)
        L += ["## 4. 스윕 셈 (트윅 8 B, AES-128, -O2; 스윕 캠페인만) — 기준 " + lab, ""]
        sweep_counts(old, L, "기준 " + lab)
        sweep_counts(new, L, "새 (12-10)")
        L.append("")
    open(os.path.join(HERE, "compare_old.md"), "w").write("\n".join(L) + "\n")


if __name__ == "__main__":
    main()
