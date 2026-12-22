#!/usr/bin/env python3
"""aggregate_sweep.py — run_sweep_campaign.sh 의 raw_runs.csv 를 요약한다(x86·Pi 공용, 2026-11-20).

    python3 aggregate_sweep.py <결과 폴더>      (raw_runs.csv 를 읽고 summary.csv, summary.md 를 쓴다)

점 하나 = plat·part·opt·mode·tw·radix·n·keybits. 요약 값은 aggregate_host.py 와 같다:
  rep 평균의 평균·SD(rep 간), 중앙값·p99·p99.9 의 중앙값, 최댓값의 최댓값, 할당 합.
summary.md:
  1) radix·n 스윕 — radix 마다 n × 구성 표(평균 µs), A/D·Y/D 비, 구성이 못 다루는 점은 "—"(host_bench 종료 코드 3, 행 없음)
  2) AES-256 — opt·tw 마다 구성 × 키 길이(128·256) 표와 256/128 비
  3) 2×2 요인(사전 계산 {없음 A·B, 있음 C·D} × 산술 {Big A·C, uint64 B·D}) 의 로그 분해를 키 길이별로:
       A→C→D 경로(논문 표기): 사전 계산 몫 = ln(A/C)/ln(A/D)
       A→B→D 경로:            사전 계산 몫 = ln(B/D)/ln(A/D)
       대칭 평균 = 두 경로의 평균
"""
import csv
import math
import statistics as stt
import sys
from collections import defaultdict
from pathlib import Path

ORDER = ["A", "B", "C", "D", "D32", "Dbit", "Y", "ctr", "gcm"]
SWEEP_MODES = ["A", "C", "D", "D32", "Dbit", "Y"]


def oi(m):
    return ORDER.index(m) if m in ORDER else 99


def main():
    d = Path(sys.argv[1])
    rows = list(csv.DictReader(open(d / "raw_runs.csv")))
    g = defaultdict(list)
    for r in rows:
        g[(r["plat"], r["part"], r["opt"], r["mode"], int(r["tw"]), int(r["radix"]), int(r["n"]), int(r["keybits"]))].append(r)
    out = []
    for k in sorted(g, key=lambda k: (k[0], k[1], k[2], k[7], k[4], k[5], k[6], oi(k[3]))):
        rs = g[k]
        m = [float(r["mean_us"]) for r in rs]
        out.append(dict(plat=k[0], part=k[1], opt=k[2], mode=k[3], tw=k[4], radix=k[5], n=k[6], keybits=k[7],
                        reps=len(rs), N=rs[0]["N"], mean_us=stt.mean(m), sd_between_reps_us=stt.stdev(m) if len(m) > 1 else 0.0,
                        median_us=stt.median(float(r["median_us"]) for r in rs), p99_us=stt.median(float(r["p99_us"]) for r in rs),
                        p999_us=stt.median(float(r["p999_us"]) for r in rs), max_us=max(float(r["max_us"]) for r in rs),
                        allocs=sum(int(r["allocs"]) for r in rs)))
    with open(d / "summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        for o in out:
            w.writerow({k: (f"{v:.4f}" if isinstance(v, float) else v) for k, v in o.items()})

    S = {(o["part"], o["opt"], o["mode"], o["tw"], o["radix"], o["n"], o["keybits"]): o for o in out}
    plat = out[0]["plat"]
    reps = sorted({o["reps"] for o in out})
    md = [f"# C 이식판 radix·n 스윕 + AES-256 캠페인 요약 ({plat})", "",
          f"- 원자료 {len(rows)}줄 (raw_runs.csv), 점마다 rep {'/'.join(map(str, reps))}회, rep 당 N = {out[0]['N']}, "
          "워밍업 10,000, 호출별 clock_gettime(CLOCK_MONOTONIC)",
          f"- 할당 합(모든 점, GMP 구성 패킷 경로 포함): {sum(o['allocs'] for o in out)}",
          "- 값은 rep 평균의 평균(µs). 괄호 없는 표는 SD 를 summary.csv 에 둔다.", ""]

    # 1) 스윕
    sw = [o for o in out if o["part"] == "sweep"]
    if sw:
        opt, tw, kb = sw[0]["opt"], sw[0]["tw"], sw[0]["keybits"]
        md += [f"## 1. radix·n 스윕 ({opt}, 트윅 {tw} B, AES-{kb})", "",
               "구성이 다룰 수 없는 점은 \"—\" (D: max(Mu,Mv) ≤ 2^56, D32: ≤ 2^24, Dbit: radix 2 이고 20 ≤ n ≤ 32). "
               "rep 간 SD 의 최댓값은 표 아래에 적는다.", ""]
        for radix in sorted({o["radix"] for o in sw}):
            ns = sorted({o["n"] for o in sw if o["radix"] == radix})
            md += [f"### radix {radix}", "",
                   "| n | " + " | ".join(SWEEP_MODES) + " | A/D | Y/D | 가장 빠른 FF1 구성 |",
                   "|---" * (len(SWEEP_MODES) + 4) + "|"]
            sdmax = 0.0
            for n in ns:
                cells, vals = [], {}
                for m in SWEEP_MODES:
                    o = S.get(("sweep", opt, m, tw, radix, n, kb))
                    if o:
                        vals[m] = o["mean_us"]
                        sdmax = max(sdmax, o["sd_between_reps_us"] / o["mean_us"])
                        cells.append(f"{o['mean_us']:.3f}")
                    else:
                        cells.append("—")
                ad = f"{vals['A'] / vals['D']:.2f}" if "A" in vals and "D" in vals else "—"
                yd = f"{vals['Y'] / vals['D']:.2f}" if "Y" in vals and "D" in vals else "—"
                best = min(vals, key=vals.get) if vals else "—"
                md.append(f"| {n} | " + " | ".join(cells) + f" | {ad} | {yd} | {best} |")
            md += ["", f"rep 간 SD / 평균의 최댓값(이 radix): {sdmax * 100:.2f} %", ""]
        # 교차: 각 radix 에서 D 가 다루는 마지막 n 과 그 점의 Y/D
        md += ["### 요약: D 가 다루는 가장 긴 n 에서 D 와 Y", "", "| radix | D 가 다루는 최대 n | D µs | Y µs | Y/D | 다음 n (D 없음) 에서 Y µs |", "|---|---|---|---|---|---|"]
        for radix in sorted({o["radix"] for o in sw}):
            ns = sorted({o["n"] for o in sw if o["radix"] == radix})
            dn = [n for n in ns if ("sweep", opt, "D", tw, radix, n, kb) in S]
            if not dn:
                continue
            nmax = max(dn)
            Do, Yo = S[("sweep", opt, "D", tw, radix, nmax, kb)], S.get(("sweep", opt, "Y", tw, radix, nmax, kb))
            nxt = [n for n in ns if n > nmax]
            Yn = S.get(("sweep", opt, "Y", tw, radix, nxt[0], kb)) if nxt else None
            md.append(f"| {radix} | {nmax} | {Do['mean_us']:.3f} | {Yo['mean_us']:.3f} | {Yo['mean_us'] / Do['mean_us']:.2f} | "
                      + (f"n={nxt[0]}: {Yn['mean_us']:.3f}" if Yn else "—") + " |")
        md.append("")

    # 2) AES-256
    ae = [o for o in out if o["part"] == "aes256"]
    if ae:
        md += ["## 2. AES-128 대 AES-256 (radix 2, n 27, 페이로드 128 B)", ""]
        for opt in sorted({o["opt"] for o in ae}):
            for tw in sorted({o["tw"] for o in ae}):
                ms = sorted({o["mode"] for o in ae if o["opt"] == opt and o["tw"] == tw}, key=oi)
                if not ms:
                    continue
                md += [f"### {opt}, 트윅 {tw} B", "", "| 구성 | AES-128 µs (± rep 간 SD) | AES-256 µs (± rep 간 SD) | 256/128 |", "|---|---|---|---|"]
                for m in ms:
                    a = S.get(("aes256", opt, m, tw, 2, 27, 128))
                    b = S.get(("aes256", opt, m, tw, 2, 27, 256))
                    if not (a and b):
                        continue
                    md.append(f"| {m} | {a['mean_us']:.4f} ± {a['sd_between_reps_us']:.4f} | {b['mean_us']:.4f} ± {b['sd_between_reps_us']:.4f} | "
                              f"{b['mean_us'] / a['mean_us']:.3f} |")
                md.append("")

        # 3) 요인 분해
        md += ["## 3. 2×2 요인 로그 분해 (사전 계산 × 산술), 키 길이별", "",
               "| opt | 트윅 | 키 | A | B | C | D | A/D | 사전 계산 몫 A→C→D | 사전 계산 몫 A→B→D | 대칭 평균 |", "|---|---|---|---|---|---|---|---|---|---|---|"]
        for opt in sorted({o["opt"] for o in ae}):
            for tw in sorted({o["tw"] for o in ae}):
                for kb in (128, 256):
                    v = {m: S.get(("aes256", opt, m, tw, 2, 27, kb)) for m in "ABCD"}
                    if not all(v.values()):
                        continue
                    A, B, C, D = (v[m]["mean_us"] for m in "ABCD")
                    t = math.log(A / D)
                    p1, p2 = math.log(A / C) / t, math.log(B / D) / t
                    md.append(f"| {opt} | {tw} | {kb} | {A:.3f} | {B:.3f} | {C:.3f} | {D:.3f} | {A / D:.2f} | "
                              f"{p1 * 100:.1f} % | {p2 * 100:.1f} % | {(p1 + p2) / 2 * 100:.1f} % |")
        md.append("")
    (d / "summary.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
