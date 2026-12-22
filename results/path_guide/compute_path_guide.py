#!/usr/bin/env python3
"""경로 선택 지침 표(논문 V-D, 2026-12-06)의 숫자를 스윕과 보드 결과에서 계산한다. 새 측정 없음.

  python3 compute_path_guide.py        → summary.md

입력:
  results/ff1c_x86_sweep/summary.csv  (x86, -O2, 트윅 8 B, AES-128, 30 회)
  results/ff1c_pi_sweep/summary.csv   (Pi 3B, 같은 조건, 5 회)
  results_samv71/fw_bench/campaign_20261110/summary.csv (보드, -O2, warm, 트윅 8 B, 기수 2 n 27 만)
구간: 법 M = radix^ceil(n/2). 기수 2·20≤n≤32 (비트 묶음 경로 범위) / 그 밖 M ≤ 2^24 / 2^24 < M ≤ 2^56 / M > 2^56.
"""
import csv
import collections
import os

HERE = os.path.dirname(os.path.abspath(__file__))
NS3 = os.path.normpath(os.path.join(HERE, "..", ".."))
FW = ("Dbit", "D32", "D")
CFG = ("A", "C", "D", "D32", "Dbit", "Y")
NAME = {"Dbit": "비트 묶음", "D32": "uint32", "D": "uint64", "Y": "Yang et al.", "A": "NIST(GMP)", "C": "NIST+P(GMP)"}


def load(path):
    t = collections.defaultdict(dict)
    for r in csv.DictReader(open(path)):
        if r["part"] != "sweep" or r["tw"] != "8" or r["keybits"] != "128":
            continue
        t[(int(r["radix"]), int(r["n"]))][r["mode"]] = float(r["mean_us"])
    return t


def band(rx, n):
    M = rx ** ((n + 1) // 2)
    if rx == 2 and 20 <= n <= 32:
        return 0
    if M <= 2 ** 24:
        return 1
    if M <= 2 ** 56:
        return 2
    return 3


BANDS = ["기수 2, 20 ≤ n ≤ 32", "그 밖, 법 ≤ 2^24", "2^24 < 법 ≤ 2^56", "법 > 2^56"]


def main():
    L = ["# 경로 선택 지침 — 스윕·보드 결과 정리 (기존 측정에서 계산)", "",
         "스크립트: `compute_path_guide.py`. 법 M = radix^⌈n/2⌉. 가장 빠른 구성은 A·C·D·D32·Dbit·Y 가운데 평균 시간이 가장 짧은 것.",
         "속도비 = Yang et al. 시간 / 그 구간에서 고른 고정폭 경로의 시간 (1 보다 크면 고정폭이 빠름).", ""]
    for plat, path in (("x86", "results/ff1c_x86_sweep/summary.csv"), ("Pi 3B", "results/ff1c_pi_sweep/summary.csv")):
        t = load(os.path.join(NS3, path))
        L += ["## %s (`%s`, 점 %d 개)" % (plat, path, len(t)), "",
              "| 구간 | 점 | 가장 빠른 구성의 개수 | 고정폭이 가장 빠른 점 | Yang/고정폭 최선 (고정폭이 다룰 수 있는 점) | 예외 |",
              "|---|---|---|---|---|---|"]
        for b in range(4):
            pts = sorted(k for k in t if band(*k) == b)
            best = collections.Counter()
            fwbest, ratios, exc = 0, [], []
            for k in pts:
                m = t[k]
                bc = min((m[c], c) for c in CFG if c in m)[1]
                best[bc] += 1
                fw = [m[c] for c in FW if c in m]
                if fw:
                    ratios.append(m["Y"] / min(fw))
                if bc in FW:
                    fwbest += 1
                elif fw:
                    exc.append("r%d n%d (%s)" % (k[0], k[1], NAME[bc]))
            L.append("| %s | %d | %s | %d / %d | %s | %s |" % (
                BANDS[b], len(pts), ", ".join("%s %d" % (NAME[c], v) for c, v in best.most_common()),
                fwbest, len(pts), ("%.2f–%.2f" % (min(ratios), max(ratios))) if ratios else "—",
                "; ".join(exc) if exc else "—"))
        L.append("")
    b = {}
    for r in csv.DictReader(open(os.path.join(NS3, "results_samv71/fw_bench/campaign_20261110/summary.csv"))):
        if r["opt"] == "-O2" and r["cache"] == "warm" and r["tw"] == "8":
            b[(r["cfg"], r["aes"])] = float(r["mean_us"])
    L += ["## 보드 (SAM V71, 기수 2, n = 27 만; `results_samv71/fw_bench/campaign_20261110/summary.csv`, -O2, warm)", "",
          "| AES | Dbit | D32 | D | Y | Y/Dbit | Y/D32 | D/Y |", "|---|---|---|---|---|---|---|---|"]
    for aes in ("hw", "sw"):
        L.append("| %s | %.1f | %.1f | %.1f | %.1f | %.2f | %.2f | %.2f |" % (
            aes, b[("Dbit", aes)], b[("D32", aes)], b[("D", aes)], b[("Y", aes)],
            b[("Y", aes)] / b[("Dbit", aes)], b[("Y", aes)] / b[("D32", aes)], b[("D", aes)] / b[("Y", aes)]))
    open(os.path.join(HERE, "summary.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
