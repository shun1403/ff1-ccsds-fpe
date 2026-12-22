#!/usr/bin/env python3
"""보드 radix·n 스윕(GRID) 결과를 x86·Pi 스윕과 견준다 (2026-12-15). 새 측정 없음, 이 폴더의 summary.csv 를 읽는다.

  python3 -I derive_grid.py [summary.csv]   → grid.md, grid_points.csv

입력:
  이 폴더 summary.csv (aggregate_fw_bench.py, cfg = <구성>_r<기수>n<n>, warm, 트윅 8)       새로 잼
  results/ff1c_x86_intfix2_20261210/{sweep,dbit64}/summary.csv, results/ff1c_pi_intfix2_20261212/{sweep,dbit64}/summary.csv
  results_samv71/fw_bench/intfix_20261210/{run_O2,wide_O2}/summary.csv (기수 2 n = 27·41·57 의 다른 빌드 값, 배치 효과 비교)
구간과 '가장 빠른 구성'의 정의는 results/path_guide_intfix_20261213/compute_path_guide.py 와 같다(첫 행 = 기수 2, 20 ≤ n ≤ 64).
보드는 A 를 재지 않고, C 는 법 > 2^56 의 10 점에서만 잰다(`bench/samv71/fw_bench/main.c` 의 GRID 명령). 비교를 맞추려고 x86·Pi 도 같은 구성만 후보로 센다(A·C 는 x86·Pi 에서도 가장 빠른 적이 없다).
"""
import collections
import csv
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NS3 = os.environ.get("NS3") or os.path.normpath(os.path.join(HERE, "..", "..", ".."))
FW = ("Dbit", "Dbit64", "D32", "D")
NAME = {"Dbit": "비트 묶음", "Dbit64": "비트 묶음", "D32": "uint32", "D": "uint64", "Y": "Yang et al.", "C": "NIST+P(GMP)", "A": "NIST(GMP)"}
BANDS = ["기수 2, 20 ≤ n ≤ 64", "그 밖, 법 ≤ 2^24", "2^24 < 법 ≤ 2^56", "법 > 2^56"]
EXTRA = {(2, 41), (2, 57)}


def band(rx, n):
    M = rx ** ((n + 1) // 2)
    if rx == 2 and 20 <= n <= 64:
        return 0
    if M <= 2 ** 24:
        return 1
    if M <= 2 ** 56:
        return 2
    return 3


def load_board(path):
    t = {"hw": collections.defaultdict(dict), "sw": collections.defaultdict(dict)}
    sd = {}
    for r in csv.DictReader(open(path)):
        m = re.fullmatch(r"(\w+?)_r(\d+)n(\d+)", r["cfg"])
        if not m or r["cache"] != "warm" or r["tw"] != "8":
            continue
        k = (int(m.group(2)), int(m.group(3)))
        t[r["aes"]][k][m.group(1)] = float(r["mean_us"])
        sd[(r["aes"], k, m.group(1))] = (float(r["sd_between_runs_us"]), int(r["runs"]))
    return t, sd


def load_host(sp, dp):
    t = collections.defaultdict(dict)
    for r in csv.DictReader(open(os.path.join(NS3, sp))):
        if r["part"] == "sweep" and r["tw"] == "8" and r["keybits"] == "128":
            t[(int(r["radix"]), int(r["n"]))][r["mode"]] = float(r["mean_us"])
    for r in csv.DictReader(open(os.path.join(NS3, dp))):   # 기수 2 n ≤ 64 의 Dbit64 (같은 플랫폼의 Dbit64 캠페인)
        k = (int(r["radix"]), int(r["n"]))
        if r["tw"] == "8" and r["mode"] == "Dbit64" and k in t:
            t[k]["Dbit64"] = float(r["mean_us"])
    return t


def best(m, cand=None):
    items = [(v, k) for k, v in m.items() if cand is None or k in cand]
    return min(items)[1]


def fwmin(m):
    v = [m[x] for x in FW if x in m]
    return min(v) if v else None


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "summary.csv")
    B, SD = load_board(src)
    H = {"x86": load_host("results/ff1c_x86_intfix2_20261210/sweep/summary.csv", "results/ff1c_x86_intfix2_20261210/dbit64/summary.csv"),
         "Pi": load_host("results/ff1c_pi_intfix2_20261212/sweep/summary.csv", "results/ff1c_pi_intfix2_20261212/dbit64/summary.csv")}
    grid = sorted(k for k in B["hw"] if k not in EXTRA)
    L = ["# 보드 radix·n 스윕 (GRID) — x86·Pi 와 견줌", "",
         "스크립트: `derive_grid.py`. 입력: `%s`. -O2, AES-128, 트윅 8 B, warm. 시간은 실행 평균의 평균(µs)." % os.path.relpath(src, HERE),
         "후보 구성: Y, D, D32, Dbit, Dbit64 (와 법 > 2^56 의 C). x86·Pi 도 같은 후보로 센다.", "",
         "점: %d (격자) + 기준점 %d (기수 2 n = 41·57, 지침 셈에서 뺌)." % (len(grid), len([k for k in B["hw"] if k in EXTRA])), ""]
    cand = set(FW) | {"Y", "C"}
    # 1. 구간별 가장 빠른 구성
    L += ["## 1. 경로 선택 지침 (구간별 가장 빠른 구성의 개수)", "",
          "| 구간 | 점 | x86 | Pi 3B | 보드 hw | 보드 sw |", "|---|---|---|---|---|---|"]
    rows = []
    for b in range(4):
        pts = [k for k in grid if band(*k) == b]
        cells = []
        for plat, tab in (("x86", H["x86"]), ("Pi", H["Pi"]), ("hw", B["hw"]), ("sw", B["sw"])):
            c = collections.Counter(NAME[best(tab[k], cand)] for k in pts)
            cells.append(", ".join("%s %d" % kv for kv in c.most_common()))
        L.append("| %s | %d | %s |" % (BANDS[b], len(pts), " | ".join(cells)))
    L.append("")
    # 2. 플랫폼 간 일치
    L += ["## 2. 가장 빠른 구성이 x86·Pi 와 같은 점 (경로 이름 기준: 비트 묶음은 Dbit·Dbit64 를 하나로)", ""]
    for aes in ("hw", "sw"):
        for plat in ("x86", "Pi"):
            diff = [k for k in grid if NAME[best(B[aes][k], cand)] != NAME[best(H[plat][k], cand)]]
            L.append("- 보드 %s 대 %s: %d/%d 같음%s" % (aes, plat, len(grid) - len(diff), len(grid),
                     ("; 다른 점: " + ", ".join("r%d n%d (보드 %s, %s %s)" % (k[0], k[1], NAME[best(B[aes][k], cand)], plat, NAME[best(H[plat][k], cand)]) for k in diff)) if diff else ""))
    L.append("")
    # 3. Yang / uint64, Yang / 고정폭 최선
    L += ["## 3. Yang 대 고정폭 경로", ""]
    for plat, tab in (("x86", H["x86"]), ("Pi 3B", H["Pi"]), ("보드 hw", B["hw"]), ("보드 sw", B["sw"])):
        yd = [tab[k]["Y"] / tab[k]["D"] for k in grid if "D" in tab[k]]
        yf = [tab[k]["Y"] / fwmin(tab[k]) for k in grid if fwmin(tab[k])]
        L.append("- %s: Y/D %d 점, 범위 %.2f–%.2f, Y < D 인 점 %d; Y/고정폭 최선 %.2f–%.2f" % (
            plat, len(yd), min(yd), max(yd), sum(1 for v in yd if v < 1), min(yf), max(yf)))
    L.append("")
    # 4. 법 > 2^56 의 C 대 Y
    pts3 = [k for k in grid if band(*k) == 3]
    L += ["## 4. 법 > 2^56 (10 점): C/Y", ""]
    for aes in ("hw", "sw"):
        cy = [B[aes][k]["C"] / B[aes][k]["Y"] for k in pts3 if "C" in B[aes][k]]
        L.append("- 보드 %s: C/Y %.2f–%.2f (%d 점)" % (aes, min(cy), max(cy), len(cy)))
    L.append("")
    # 5. 점별 표
    L += ["## 5. 점별 (µs)", "", "| 기수 | n | 구간 | AES | Y | D | D32 | Dbit | Dbit64 | C | 가장 빠름 | Y/D | x86 Y/D | Pi Y/D |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    out = []
    for k in sorted(B["hw"]):
        for aes in ("hw", "sw"):
            m = B[aes][k]
            g = lambda c: ("%.2f" % m[c]) if c in m else "—"
            yd = ("%.3f" % (m["Y"] / m["D"])) if "D" in m else "—"
            hx = H["x86"].get(k, {}); hp = H["Pi"].get(k, {})
            L.append("| %d | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                k[0], k[1], "기준점" if k in EXTRA else band(*k), aes, g("Y"), g("D"), g("D32"), g("Dbit"), g("Dbit64"), g("C"),
                NAME[best(m, cand)], yd, ("%.3f" % (hx["Y"] / hx["D"])) if "D" in hx else "—", ("%.3f" % (hp["Y"] / hp["D"])) if "D" in hp else "—"))
            out.append(dict(radix=k[0], n=k[1], extra=int(k in EXTRA), band=band(*k), aes=aes, **{c: m.get(c, "") for c in ("Y", "D", "D32", "Dbit", "Dbit64", "C")},
                            best=best(m, cand), y_over_d=(m["Y"] / m["D"]) if "D" in m else ""))
    L.append("")
    # 6. 다른 빌드(intfix)와의 차이 — 배치 효과
    o, w = {}, {}
    for r in csv.DictReader(open(os.path.join(NS3, "results_samv71/fw_bench/intfix_20261210/run_O2/summary.csv"))):
        if r["cache"] == "warm" and r["tw"] == "8":
            o[(r["cfg"], r["aes"])] = float(r["mean_us"])
    for r in csv.DictReader(open(os.path.join(NS3, "results_samv71/fw_bench/intfix_20261210/wide_O2/summary.csv"))):
        if r["cache"] == "warm" and r["tw"] == "8":
            w[(r["cfg"], r["aes"])] = float(r["mean_us"])
    L += ["## 6. 같은 점의 다른 빌드(intfix_O2, 12-10) 값과 견줌 — 배치 효과", "", "| 점 | AES | 구성 | GRID | intfix | 차이 |", "|---|---|---|---|---|---|"]
    for n in (27, 41, 57):
        for aes in ("hw", "sw"):
            for c in ("Y", "D", "D32", "Dbit", "Dbit64"):
                g = B[aes].get((2, n), {}).get(c)
                ref = o.get((c, aes)) if n == 27 and c != "Dbit64" else w.get(("%s_n%d" % (c, n), aes))
                if g and ref:
                    L.append("| r2 n%d | %s | %s | %.2f | %.2f | %+.1f %% |" % (n, aes, c, g, ref, 100 * (g / ref - 1)))
    L.append("")
    # 7. 실행 간 SD
    rel = [SD[key][0] / B[key[0]][key[1]][key[2]] * 100 for key in SD]
    L += ["## 7. 실행 간 표준편차", "", "- 최대 %.3f %% (모든 점·구성), 실행 수 %s" % (max(rel), sorted(set(v[1] for v in SD.values())))]
    open(os.path.join(HERE, "grid.md"), "w").write("\n".join(L) + "\n")
    with open(os.path.join(HERE, "grid_points.csv"), "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        wr.writeheader(); wr.writerows(out)
    print("\n".join(L[:40]))


if __name__ == "__main__":
    main()
