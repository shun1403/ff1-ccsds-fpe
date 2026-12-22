#!/usr/bin/env python3
"""compare_old.py — Pi 재측정 12-12 판(이 폴더, 반쪽 정수화 + 12-10 고침 둘)을 12-09 Pi 판과 옛 Pi 캠페인에 견준다. 새 측정 없음.

    python3 compare_old.py      → compare_old.md

기준 둘:
  12-09 판: ../ff1c_pi_intfix_20261209/ (반쪽 정수 첫 판; D·D32 나눗셈 두 번, D·D32·Dbit·Dbit64 Q 64 B memset). 대체됨.
  옛 캠페인: ../ff1c_pi/ (11-19, 30 rep), ../ff1c_pi_dbit64/ (12-07, 10 rep), ../ff1c_pi_sweep/ (11-23, 5 rep) — 반쪽 정수화 이전 코드.
바뀐 코드: 12-09 판 대비 D·D32·Dbit·Dbit64, 옛 캠페인 대비 B·D·D32·Dbit·Dbit64.
입력: main/, dbit64/, sweep/ 의 raw_runs.csv (이 폴더). 출력 대조는 sink(출력 요약) 집합이 같은지로 본다.
"""
import collections
import csv
import os
import statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.dirname(HERE)
P1209 = os.path.join(R, "ff1c_pi_intfix_20261209")
CH_1209 = {"D", "D32", "Dbit", "Dbit64"}
CH_OLD = {"B", "D", "D32", "Dbit", "Dbit64"}


def rows(p):
    return list(csv.DictReader(open(p)))


def mean_by(rs, keys):
    g = collections.defaultdict(list)
    s = collections.defaultdict(set)
    for r in rs:
        k = tuple(r[x] for x in keys)
        g[k].append(float(r["mean_us"]))
        s[k].add(r["sink"])
    return {k: st.mean(v) for k, v in g.items()}, s


def table(old_rs, mid_rs, new_rs, keys, title, L):
    om, osk = mean_by(old_rs, keys)
    mm, msk = mean_by(mid_rs, keys)
    nm, nsk = mean_by(new_rs, keys)
    L += ["## " + title, "",
          "| " + " | ".join(keys) + " | 옛 (µs) | 12-09 (µs) | 새 12-12 (µs) | 새/12-09 | 새/옛 | sink 같음 (12-09·옛) |",
          "|" + "---|" * (len(keys) + 6)]
    same, diff, sink_bad = [], [], 0
    for k in sorted(nm):
        o, m, n = om.get(k), mm.get(k), nm[k]
        s1 = (nsk[k] == msk[k]) if k in msk else None
        s2 = (nsk[k] == osk[k]) if k in osk else None
        if s1 is False or s2 is False:
            sink_bad += 1
        fs = lambda b: "—" if b is None else ("예" if b else "아니오")
        L.append("| " + " | ".join(k) + " | %s | %s | %.4f | %s | %s | %s·%s |" % (
            "%.4f" % o if o else "—", "%.4f" % m if m else "—", n,
            "%.3f" % (n / m) if m else "—", "%.3f" % (n / o) if o else "—", fs(s1), fs(s2)))
        if m:
            (diff if k[keys.index("mode")] in CH_1209 else same).append(n / m)
    L.append("")
    if same:
        L.append("- 12-09 대비 바뀌지 않은 구성 %d 개: 새/12-09 %.3f–%.3f." % (len(same), min(same), max(same)))
    if diff:
        L.append("- 12-09 대비 바뀐 구성(D·D32·Dbit·Dbit64) %d 개: 새/12-09 %.3f–%.3f." % (len(diff), min(diff), max(diff)))
    L += ["- sink 가 12-09 판이나 옛 캠페인과 다른 항목: %d 개." % sink_bad, ""]


def sweep_counts(rs, L, label):
    m = collections.defaultdict(dict)
    for r in rs:
        if r["part"] != "sweep" or r["tw"] != "8" or r["keybits"] != "128":
            continue
        m[(int(r["radix"]), int(r["n"]))].setdefault(r["mode"], []).append(float(r["mean_us"]))
    m = {k: {md: st.mean(v) for md, v in d.items()} for k, d in m.items()}
    d_pts = [k for k in m if "D" in m[k]]
    yd = sorted(m[k]["Y"] / m[k]["D"] for k in d_pts)
    best = collections.Counter(min(m[k], key=m[k].get) for k in m)
    L.append("| %s | %d | %d | %d | %.3f–%.3f (중앙 %.3f) | %d / %d / %d / %d |" % (
        label, len(m), len(d_pts), sum(1 for x in yd if x < 1), yd[0], yd[-1], st.median(yd),
        best["D"], best["D32"], best["Dbit"], best["Y"]))
    return m


def main():
    L = ["# Pi 3B 재측정 12-12 판과 12-09 판·옛 Pi 캠페인 비교", "",
         "새: 이 폴더 (Pi 의 build/intfix2_20261210, 2026-12-12). 12-09: `../ff1c_pi_intfix_20261209` (대체됨). "
         "옛: `../ff1c_pi` (11-19), `../ff1c_pi_dbit64` (12-07), `../ff1c_pi_sweep` (11-23). "
         "모두 Pi 3B, 보드 뺌·재부팅, governor performance, taskset -c 3, × 100,000.", ""]
    table(rows(os.path.join(R, "ff1c_pi", "raw_runs.csv")), rows(os.path.join(P1209, "main", "raw_runs.csv")),
          rows(os.path.join(HERE, "main", "raw_runs.csv")), ["opt", "mode", "tw"], "1. 주 캠페인 (기수 2, n = 27)", L)
    table(rows(os.path.join(R, "ff1c_pi_dbit64", "raw_runs.csv")), rows(os.path.join(P1209, "dbit64", "raw_runs.csv")),
          rows(os.path.join(HERE, "dbit64", "raw_runs.csv")), ["part", "mode", "tw", "n"], "2. Dbit64 캠페인 (기수 2, n = 20…64)", L)
    old = rows(os.path.join(R, "ff1c_pi_sweep", "raw_runs.csv"))
    mid = rows(os.path.join(P1209, "sweep", "raw_runs.csv"))
    new = rows(os.path.join(HERE, "sweep", "raw_runs.csv"))
    table(old, mid, new, ["part", "opt", "mode", "tw", "radix", "n", "keybits"], "3. 스윕 캠페인 (66 점)", L)
    L += ["## 4. 스윕 셈 (트윅 8 B, AES-128, -O2)", "",
          "| 판 | 점 | D 가 다루는 점 | 그중 Y < D | Y/D 범위 | 가장 빠른 구성 D / D32 / Dbit / Y |", "|---|---|---|---|---|---|"]
    sweep_counts(old, L, "옛 (11-23)")
    sweep_counts(mid, L, "12-09")
    mn = sweep_counts(new, L, "새 (12-12)")
    ybest = sorted(k for k in mn if min(mn[k], key=mn[k].get) == "Y")
    L += ["", "- 새 판에서 Y 가 가장 빠른 점: " + ", ".join("(%d, %d)" % k for k in ybest) +
          " — 모두 D 가 다루지 못하는 점이면 " + ("예" if all("D" not in mn[k] for k in ybest) else "아니오") + ".", ""]
    open(os.path.join(HERE, "compare_old.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
