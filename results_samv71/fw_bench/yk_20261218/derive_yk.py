#!/usr/bin/env python3
"""Yang 재구현의 청크 상수 계산 몫 (2026-12-18). 새 측정을 집계한다.

  python3 derive_yk.py        → yk.md, yk_points.csv

배경: Y 재구현(bench/ff1c/ff1_mp.inc ff1_Y_encrypt_*)은 청크 크기 c 를 암호화마다 4번 다시 구하고(ff1c_chunk_c, 기수 2 에서 64비트
곱·비교 31회씩) STR 에서 radix^take 를 자릿수만큼 곱해 만든다. Yang et al. 은 c 를 기수별 상수로 둔다. Yk 는 c 와 radix^k 를
세션 초기화 때 한 번 계산하는 판이며 나머지는 Y 와 같다(-DFF1C_YK 빌드에만 있음, 출력은 Y 와 같음).

입력:
  이 폴더 summary.csv          보드 YK 명령(Y·Yk·D, 68점, AES 주변장치·소프트웨어 AES, 트윅 8, warm), aggregate_fw_bench.py 집계
  ../grid_20261215/grid_points.csv   같은 점의 GRID 빌드 값(가장 빠른 구성, 배치 비교)
  results/ff1c_x86_yk_20261218/raw_runs.csv (x86 Y·Yk·D, 68점 × 5회), main27_30rep.csv (기수 2 n = 27, 30회)
"""
import collections
import csv
import math
import os
import statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
NS3 = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
X86 = os.path.join(NS3, "results", "ff1c_x86_yk_20261218")
BANDS = ["기수 2, 20 ≤ n ≤ 64", "그 밖, 법 ≤ 2^24", "2^24 < 법 ≤ 2^56", "법 > 2^56"]


def band(rx, n):
    M = rx ** ((n + 1) // 2)
    if rx == 2 and 20 <= n <= 64:
        return 0
    if M <= 2 ** 24:
        return 1
    if M <= 2 ** 56:
        return 2
    return 3


def pt_of(cfg):
    base, p = cfg.split("_", 1)
    rx, n = p[1:].split("n")
    return base, (int(rx), int(n))


def load_board():
    b = collections.defaultdict(dict)        # (aes, pt) -> {cfg: mean_us}
    meta = {}
    for r in csv.DictReader(open(os.path.join(HERE, "summary.csv"))):
        if r["opt"] != "-O2" or r["cache"] != "warm" or r["tw"] != "8":
            continue
        base, pt = pt_of(r["cfg"])
        b[(r["aes"], pt)][base] = float(r["mean_us"])
        meta[(r["aes"], pt, base)] = (int(r["runs"]), float(r["sd_between_runs_us"]), int(r["allocs"]), int(r["chk_bad"]))
    return b, meta


def load_grid():
    g = {}
    for r in csv.DictReader(open(os.path.join(NS3, "results_samv71", "fw_bench", "grid_20261215", "grid_points.csv"))):
        g[(r["aes"], (int(r["radix"]), int(r["n"])))] = r
    return g


def load_x86():
    m = collections.defaultdict(list)
    for r in csv.DictReader(open(os.path.join(X86, "raw_runs.csv"))):
        assert r["allocs"] == "0"
        m[(r["mode"], (int(r["radix"]), int(r["n"])))].append(float(r["mean_us"]))
    x = collections.defaultdict(dict)
    for (mode, pt), v in m.items():
        x[pt][mode] = st.mean(v)
    main = collections.defaultdict(list)
    for r in csv.DictReader(open(os.path.join(X86, "main27_30rep.csv"))):
        assert r["allocs"] == "0"
        main[r["mode"]].append(float(r["mean_us"]))
    return x, main


def pct(a, b):
    return 100.0 * (a / b - 1.0)


def main():
    b, meta = load_board()
    g = load_grid()
    x, xmain = load_x86()
    pts = sorted({pt for (_, pt) in b})
    L = ["# Yang 재구현의 청크 상수 계산 몫 — Y 와 Yk 를 같은 빌드에서 (2026-12-18)", "",
         "Yk = Y 에서 청크 크기 c 와 radix^k 를 세션 초기화 때 한 번 계산한 판(출력은 Y 와 같음).",
         "보드: SAM V71 (Cortex-M7 r1p1), YK 명령 3회, -O2, 트윅 8 B, 캐시 warm, 펌웨어 `fw_bench_yk_O2.elf` (XDEF=-DFF1C_YK). "
         "x86: `bench/ff1c/build/yk_20261218/x86-O2/host_bench`, 5회(68점) + 기수 2 n = 27 30회.", ""]
    bad = [(k, v) for k, v in meta.items() if v[2] or v[3]]
    runs = sorted({v[0] for v in meta.values()})
    L += ["## 1. 점검", "", f"- 보드 구성 {len(meta)}개, 실행 수 {runs}, allocs≠0 또는 chk 불일치: {len(bad)}개.", ""]

    rows = []
    L += ["## 2. 보드: 점별 Y·Yk·D (µs)", "",
          "| 점 | 구간 | hw Y | hw Yk | Yk/Y | hw D | Y/D | Yk/D | sw Y | sw Yk | Yk/Y | sw D | Y/D | Yk/D |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for pt in pts:
        cells = [f"r{pt[0]} n{pt[1]}", str(band(*pt))]
        row = dict(radix=pt[0], n=pt[1], band=band(*pt))
        for aes in ("hw", "sw"):
            t = b[(aes, pt)]
            y, yk, d = t["Y"], t["Yk"], t.get("D")
            row.update({f"{aes}_Y": y, f"{aes}_Yk": yk, f"{aes}_D": d if d else ""})
            cells += [f"{y:.2f}", f"{yk:.2f}", f"{pct(yk, y):+.1f} %",
                      f"{d:.2f}" if d else "—", f"{y / d:.3f}" if d else "—", f"{yk / d:.3f}" if d else "—"]
        rows.append(row)
        L.append("| " + " | ".join(cells) + " |")
    with open(os.path.join(HERE, "yk_points.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    L += ["", "## 3. 요약", ""]
    for aes in ("hw", "sw"):
        dy = [yk - y for y, yk in ((b[(aes, p)]["Y"], b[(aes, p)]["Yk"]) for p in pts)]
        r2 = [p for p in pts if p[0] == 2]
        dyr2 = [b[(aes, p)]["Yk"] - b[(aes, p)]["Y"] for p in r2]
        yd = [(b[(aes, p)]["Y"] / b[(aes, p)]["D"], p) for p in pts if "D" in b[(aes, p)]]
        ykd = [(b[(aes, p)]["Yk"] / b[(aes, p)]["D"], p) for p in pts if "D" in b[(aes, p)]]
        flips = sorted(p for v, p in ykd if v < 1)
        L.append(f"- **보드 {aes}:** Yk − Y 중앙값 {st.median(dy):+.2f} µs (범위 {min(dy):+.2f} ~ {max(dy):+.2f}); 기수 2 의 점들에서 "
                 f"{min(dyr2):+.2f} ~ {max(dyr2):+.2f} µs. r2 n27: Y {b[(aes, (2, 27))]['Y']:.2f}, Yk {b[(aes, (2, 27))]['Yk']:.2f}, "
                 f"D {b[(aes, (2, 27))]['D']:.2f} µs → Y/D {b[(aes, (2, 27))]['Y'] / b[(aes, (2, 27))]['D']:.3f}, "
                 f"Yk/D {b[(aes, (2, 27))]['Yk'] / b[(aes, (2, 27))]['D']:.3f}.")
        L.append(f"  - D 가 다루는 {len(ykd)}점: Y/D {min(yd)[0]:.3f}~{max(yd)[0]:.3f} (D<Y {sum(v > 1 for v, _ in yd)}점), "
                 f"Yk/D {min(ykd)[0]:.3f}~{max(ykd)[0]:.3f} (D<Yk {sum(v > 1 for v, _ in ykd)}점). "
                 "Yk 가 D 보다 빠른 점: " + (", ".join("r%d n%d (%.3f)" % (p[0], p[1], b[(aes, p)]["Yk"] / b[(aes, p)]["D"]) for p in flips) or "없음") + ".")
        nar = sorted(ykd)[:4]
        L.append("  - Yk/D 가 가장 작은 네 점: " + ", ".join(f"r{p[0]} n{p[1]} {v:.3f}" for v, p in nar) + ".")
        # 가장 빠른 구성이 바뀌는가: D 가 GRID 빌드에서 가장 빨랐던 점(구간 2·기수 2 긴 n)에서 Yk < D 이면 바뀐다
        ch = [p for p in flips if g[(aes, p)]["best"] == "D"]
        L.append(f"  - GRID 빌드에서 D 가 가장 빨랐던 점 가운데 이 빌드에서 Yk < D 인 점: {len(ch)}개"
                 + (" (" + ", ".join("r%d n%d" % p for p in ch) + ")" if ch else "") + ".")
    L += ["", "## 4. 빌드 간 배치 (같은 점, GRID 빌드 대비 이 빌드)", "",
          "| AES | 구성 | 중앙값 | 최소 | 최대 | 가장 큰 점 |", "|---|---|---|---|---|---|"]
    for aes in ("hw", "sw"):
        for cfg in ("Y", "D"):
            v = [(pct(b[(aes, p)][cfg], float(g[(aes, p)][cfg])), p) for p in pts if cfg in b[(aes, p)] and g[(aes, p)][cfg]]
            big = max(v, key=lambda z: abs(z[0]))
            L.append(f"| {aes} | {cfg} | {st.median(z for z, _ in v):+.1f} % | {min(v)[0]:+.1f} % | {max(v)[0]:+.1f} % | r{big[1][0]} n{big[1][1]} {big[0]:+.1f} % |")
    L += ["", "D(고정폭, GMP 없음)는 두 빌드에서 거의 같고, Y(GMP)는 빌드에 따라 움직인다. 그래서 Y 와 Yk 의 차이도 같은 빌드 안에서만 본다.",
          "같은 빌드 안에서도 Y 와 Yk 는 함수가 달라 코드 배치가 다르므로, 점마다의 Yk/Y 에는 청크 계산 몫 말고 배치 효과도 들어 있다.", ""]

    L += ["## 5. x86 (5회 평균, 68점; 기수 2 n = 27 은 30회)", ""]
    xp = sorted(x)
    dyx = [pct(x[p]["Yk"], x[p]["Y"]) for p in xp]
    ykdx = [(x[p]["Yk"] / x[p]["D"], p) for p in xp if "D" in x[p]]
    ydx = [(x[p]["Y"] / x[p]["D"], p) for p in xp if "D" in x[p]]
    y30, yk30, d30 = (st.mean(xmain[k]) for k in ("Y", "Yk", "D"))
    pr = [b2 / a2 - 1 for a2, b2 in zip(xmain["Y"], xmain["Yk"])]
    L += [f"- 기수 2 n = 27 (30회): Y {y30:.3f}, Yk {yk30:.3f}, D {d30:.3f} µs → Yk/Y {pct(yk30, y30):+.2f} % "
          f"(회차별 짝 비교 평균 {100 * st.mean(pr):+.2f} %, 표준오차 {100 * st.stdev(pr) / math.sqrt(len(pr)):.2f} %), "
          f"Y/D {y30 / d30:.3f}, Yk/D {yk30 / d30:.3f}.",
          f"- 68점의 Yk/Y: 중앙값 {st.median(dyx):+.2f} % (범위 {min(dyx):+.1f} ~ {max(dyx):+.1f} %; x86 은 실행 간 흔들림이 ±3 % 라 점마다의 값은 잡음이 크다).",
          f"- D 가 다루는 {len(ykdx)}점: Y/D {min(ydx)[0]:.3f}~{max(ydx)[0]:.3f}, Yk/D {min(ykdx)[0]:.3f}~{max(ykdx)[0]:.3f}, "
          f"D<Yk {sum(v > 1 for v, _ in ykdx)}점. 가장 작은 Yk/D: " + ", ".join(f"r{p[0]} n{p[1]} {v:.3f}" for v, p in sorted(ykdx)[:3]) + ".", ""]
    open(os.path.join(HERE, "yk.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
