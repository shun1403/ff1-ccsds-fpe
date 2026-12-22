#!/usr/bin/env python3
"""경로 선택 지침 표를 반쪽 정수화 뒤 재측정(12-10 소스)으로 다시 센다 (2026-12-13). 새 측정 없음.

../path_guide/compute_path_guide_dbit64.py (12-07) 를 옮기고 입력만 바꿨다:
  x86 results/ff1c_x86_intfix2_20261210/{sweep,dbit64}, Pi results/ff1c_pi_intfix2_20261212/{sweep,dbit64},
  보드 results_samv71/fw_bench/intfix_20261210/{wide_O2,run_O2}.

  python3 compute_path_guide.py        → summary.md

이 파일은 두 경우를 나란히 계산한다.
  (가) 첫 행을 '기수 2, 20 ≤ n ≤ 64' 로 넓힘 — 57비트 확장(Dbit64)을 쓸 때.
       첫 행의 점(기수 2, n = 20·27·32·48·64)은 Dbit64 캠페인(같은 날, 모든 구성을 함께 잼)으로 센다.
       나머지 행은 스윕에서 기수 2, n = 48·64 를 뺀 점으로 센다.
  (나) 첫 행을 그대로 둠(20 ≤ n ≤ 32) — Dbit64 를 쓰지 않을 때. 보드 열은 WIDE 캠페인으로 채운다.
"""
import collections
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
NS3 = os.path.normpath(os.path.join(HERE, "..", ".."))
OUT = "summary.md"
FW = ("Dbit", "Dbit64", "D32", "D")
NAME = {"Dbit": "비트 묶음", "Dbit64": "비트 묶음", "D32": "uint32", "D": "uint64", "Y": "Yang et al.", "A": "NIST(GMP)",
        "C": "NIST+P(GMP)"}


def load_sweep(path):
    t = collections.defaultdict(dict)
    for r in csv.DictReader(open(os.path.join(NS3, path))):
        if r["part"] != "sweep" or r["tw"] != "8" or r["keybits"] != "128":
            continue
        t[(int(r["radix"]), int(r["n"]))][r["mode"]] = float(r["mean_us"])
    return t


def load_d64(path):
    t = collections.defaultdict(dict)
    for r in csv.DictReader(open(os.path.join(NS3, path))):
        if r["tw"] != "8":
            continue
        t[(int(r["radix"]), int(r["n"]))][r["mode"]] = float(r["mean_us"])
    return t


def band(rx, n, nmax):
    M = rx ** ((n + 1) // 2)
    if rx == 2 and 20 <= n <= nmax:
        return 0
    if M <= 2 ** 24:
        return 1
    if M <= 2 ** 56:
        return 2
    return 3


def best_name(m):
    c = min((v, k) for k, v in m.items())[1]
    return NAME[c], c


def count(points):
    """points: {(rx, n): {mode: us}} → (Counter(가장 빠른 경로 이름), 고정폭 최선 수, Yang/고정폭 비 목록, 예외)"""
    best, fwbest, ratios, exc = collections.Counter(), 0, [], []
    for k in sorted(points):
        m = points[k]
        nm, c = best_name(m)
        best[nm] += 1
        fw = [m[x] for x in FW if x in m]
        if fw:
            ratios.append(m["Y"] / min(fw))
        if c in FW:
            fwbest += 1
        elif fw:
            exc.append("r%d n%d (%s)" % (k[0], k[1], nm))
    return best, fwbest, ratios, exc


def table(plat, sweep, d64, nmax):
    bands = ["기수 2, 20 ≤ n ≤ %d" % nmax, "그 밖, 법 ≤ 2^24", "2^24 < 법 ≤ 2^56", "법 > 2^56"]
    L = ["| 구간 | 점 | 가장 빠른 구성의 개수 | 고정폭이 가장 빠른 점 | Yang/고정폭 최선 | 예외 | 출처 |", "|---|---|---|---|---|---|---|"]
    cells = []
    for b in range(4):
        if b == 0 and nmax == 64:
            pts = {k: v for k, v in d64.items() if k in sweep}   # 스윕 격자의 점만(20·27·32·48·64)
            src = "Dbit64 캠페인"
        else:
            pts = {k: v for k, v in sweep.items() if band(*k, nmax) == b}
            src = "스윕"
        bc, fwb, rat, exc = count(pts)
        top, topn = bc.most_common(1)[0]
        cells.append("%s (%d/%d)" % (top, topn, len(pts)))
        L.append("| %s | %d | %s | %d / %d | %s | %s | %s |" % (
            bands[b], len(pts), ", ".join("%s %d" % kv for kv in bc.most_common()), fwb, len(pts),
            ("%.2f–%.2f" % (min(rat), max(rat))) if rat else "—", "; ".join(exc) if exc else "—", src))
    return L, cells, bands


def board():
    w = {}
    for r in csv.DictReader(open(os.path.join(NS3, "results_samv71/fw_bench/intfix_20261210/wide_O2/summary.csv"))):
        if r["opt"] == "-O2" and r["cache"] == "warm" and r["tw"] == "8":
            w[(r["cfg"], r["aes"])] = float(r["mean_us"])
    o = {}
    for r in csv.DictReader(open(os.path.join(NS3, "results_samv71/fw_bench/intfix_20261210/run_O2/summary.csv"))):
        if r["opt"] == "-O2" and r["cache"] == "warm" and r["tw"] == "8":
            o[(r["cfg"], r["aes"])] = float(r["mean_us"])
    pts = {}
    for aes in ("hw", "sw"):
        pts[(27, aes)] = {m: o[(m, aes)] for m in ("A", "C", "D", "D32", "Dbit", "Y")}
        pts[(27, aes)]["Dbit64"] = w[("Dbit64_n27", aes)]
        for n in (41, 57):
            pts[(n, aes)] = {m: w[(f"{m}_n{n}", aes)] for m in ("A", "D", "D32", "Y", "Dbit64") if (f"{m}_n{n}", aes) in w}
    return pts


def main():
    L = ["# 경로 선택 지침 — Dbit64 를 쓸 때와 쓰지 않을 때 (기존·새 측정에서 계산)", "",
         "스크립트: `compute_path_guide.py` (반쪽 정수화 뒤 재측정 입력, 2026-12-13). 옛 판: `../path_guide/summary_dbit64.md` (12-07).",
         "법 M = radix^⌈n/2⌉. 가장 빠른 구성은 잰 구성 가운데 평균 시간이 가장 짧은 것(비트 묶음 = Dbit 또는 Dbit64).",
         "트윅 8 B, AES-128, -O2. x86 스윕 30 회·Dbit64 30 회, Pi 스윕 5 회·Dbit64 10 회. 보드는 30 회, warm.", ""]
    res = {}
    for plat, sp, dp in (("x86", "results/ff1c_x86_intfix2_20261210/sweep/summary.csv", "results/ff1c_x86_intfix2_20261210/dbit64/summary.csv"),
                         ("Pi 3B", "results/ff1c_pi_intfix2_20261212/sweep/summary.csv", "results/ff1c_pi_intfix2_20261212/dbit64/summary.csv")):
        sweep, d64 = load_sweep(sp), load_d64(dp)
        for nmax in (64, 32):
            t, cells, bands = table(plat, sweep, d64, nmax)
            res[(plat, nmax)] = (t, cells, bands)
        # 스윕과 Dbit64 캠페인이 겹치는 점(n = 20·27·32)에서 가장 빠른 구성이 같은지
        agree = [n for n in (20, 27, 32) if best_name(sweep[(2, n)])[0] == best_name(d64[(2, n)])[0]]
        res[(plat, "agree")] = agree
        # 넓힌 첫 행에서 비트 묶음이 아닌 경로 중 가장 빠른 것 (n = 48·64)
        res[(plat, "digits")] = {n: best_name({k: v for k, v in d64[(2, n)].items() if k not in ("Dbit", "Dbit64")})[0]
                                 for n in (41, 48, 57, 64)}
    bp = board()

    for nmax, title in ((64, "(가) 첫 행을 기수 2, 20 ≤ n ≤ 64 로 넓힐 때 (Dbit64 를 쓸 때)"),
                        (32, "(나) 첫 행을 그대로 둘 때 (Dbit64 를 쓰지 않을 때)")):
        L += ["## " + title, ""]
        # 보드 열
        if nmax == 64:
            b0 = sum(1 for (n, aes), m in bp.items() if aes == "hw" and best_name(m)[1] in ("Dbit", "Dbit64"))
            bcells = ["비트 묶음 (%d/3: n = 27·41·57)" % b0, "측정 없음", "측정 없음", "측정 없음"]
        else:
            m41 = {k: v for k, v in bp[(41, "hw")].items() if k != "Dbit64"}
            m57 = {k: v for k, v in bp[(57, "hw")].items() if k != "Dbit64"}
            bcells = ["비트 묶음 (n = 27)", "%s (n = 41)" % best_name(m41)[0], "%s (n = 57)" % best_name(m57)[0], "측정 없음"]
        bands = res[("x86", nmax)][2]
        L += ["### 요약 표", "", "| 도메인 | x86 | Pi 3B (Cortex-A53) | 보드 (Cortex-M7) |", "|---|---|---|---|"]
        for i in range(4):
            L.append("| %s | %s | %s | %s |" % (bands[i], res[("x86", nmax)][1][i], res[("Pi 3B", nmax)][1][i], bcells[i]))
        L.append("")
        for plat in ("x86", "Pi 3B"):
            L += ["### %s 자세히" % plat, ""] + res[(plat, nmax)][0] + [""]

    L += ["## 확인", ""]
    for plat in ("x86", "Pi 3B"):
        L.append("- %s: 스윕과 Dbit64 캠페인이 겹치는 기수 2, n = 20·27·32 에서 가장 빠른 구성이 같은 점: %s (3 점 중 %d)." % (
            plat, ", ".join(map(str, res[(plat, "agree")])), len(res[(plat, "agree")])))
        L.append("- %s: 기수 2 에서 비트 묶음을 빼면 가장 빠른 경로: %s." % (
            plat, ", ".join("n = %d %s" % kv for kv in res[(plat, "digits")].items())))
    L += ["", "## 보드 (warm, 트윅 8 B, µs; n = 27 의 A·C·D·D32·Dbit·Y 는 intfix RUN, 나머지는 intfix WIDE — 같은 펌웨어 intfix_O2.elf)", "",
          "| n | AES | Dbit64 | Dbit | D32 | Y | D | A | 가장 빠른 것 | 비트 묶음을 빼면 |", "|---|---|---|---|---|---|---|---|---|---|"]
    for (n, aes), m in sorted(bp.items()):
        g = lambda k: ("%.1f" % m[k]) if k in m else "—"
        rest = {k: v for k, v in m.items() if k not in ("Dbit", "Dbit64")}
        L.append("| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            n, aes, g("Dbit64"), g("Dbit"), g("D32"), g("Y"), g("D"), g("A"), best_name(m)[0], best_name(rest)[0]))
    L += ["", "RUN 과 WIDE 는 같은 펌웨어(ELF sha256 8fd37c0e6f6189c9)로 쟀다(`results_samv71/fw_bench/intfix_20261210/summary.md`)."]
    open(os.path.join(HERE, "summary.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
