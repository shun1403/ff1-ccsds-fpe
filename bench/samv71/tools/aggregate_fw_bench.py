#!/usr/bin/env python3
"""aggregate_fw_bench.py — fw_bench 시리얼 로그(RES 줄)를 실행별 CSV 와 구성별 요약으로 묶는다.

    python3 aggregate_fw_bench.py <출력 폴더> <로그.serial> [<로그.serial> ...]

- µs 변환: 그 부팅의 ENV cps(32.768 kHz 크리스털 기준 1 초 사이클)로 나눈다.
- 확인: GATE 가 모두 PASS, RES 의 chk 가 ok(FF1) / later(CTR·GCM), END mismatch=0, allocs=0. 어긋나면 summary.md 맨 위에 적는다.
- 요약(구성 = opt·cfg·aes·tw·cache): 실행 평균의 평균·SD(실행 간), p50·p99·p99.9 의 중앙값, 최댓값의 최댓값, 스택(바이트).
"""
import csv
import re
import statistics as stt
import sys
from collections import defaultdict
from pathlib import Path

KV = re.compile(r"(\w+)=([^\s]+)")


def parse(paths):
    rows, gates, ends, envs, problems = [], [], [], [], []
    for path in paths:
        cps = None
        for line in Path(path).read_text(errors="replace").replace("\r", "").splitlines():
            if line.startswith("ENV") and "cps=" in line:
                cps = int(dict(KV.findall(line))["cps"])
                envs.append((path, line))
            elif line.startswith("ENV"):
                envs.append((path, line))
            elif line.startswith("GATE"):
                gates.append((path, line))
                if not line.endswith("PASS"):
                    problems.append(f"{Path(path).name}: {line}")
            elif line.startswith("END"):
                d = dict(KV.findall(line))
                ends.append((path, d))
                if d.get("mismatch", "0") != "0" or "gate" in d:
                    problems.append(f"{Path(path).name}: {line}")
            elif line.startswith("RES"):
                d = dict(KV.findall(line))
                if cps is None:
                    problems.append(f"{Path(path).name}: RES before ENV cps")
                    continue
                n = int(d["n"])
                s, ss = int(d["sum"]), int(d["sumsq"])
                mean = s / n
                sd = max(ss / n - mean * mean, 0.0) ** 0.5
                us = 1e6 / cps
                r = dict(log=Path(path).name, opt=d["opt"], run=int(d["run"]), cfg=d["cfg"], aes=d["aes"], tw=int(d["tw"]),
                         cache=d["cache"], n=n, w=int(d["w"]), cps=cps, mean_cyc=mean, sd_cyc=sd,
                         min_cyc=int(d["min"]), p50_cyc=int(d["p50"]), p90_cyc=int(d["p90"]), p99_cyc=int(d["p99"]),
                         p999_cyc=int(d["p999"]), p9999_cyc=int(d["p9999"]), max_cyc=int(d["max"]),
                         mean_us=mean * us, sd_us=sd * us, p50_us=int(d["p50"]) * us, p99_us=int(d["p99"]) * us,
                         p999_us=int(d["p999"]) * us, max_us=int(d["max"]) * us,
                         ovf=int(d["ovf"]), lost=int(d["lost"]), allocs=int(d["allocs"]), stack=int(d["stack"]),
                         chk=d["chk"], top=d.get("top", ""))
                if r["chk"] == "BAD":
                    problems.append(f"{r['log']}: run {r['run']} {r['cfg']} {r['aes']} tw{r['tw']} {r['cache']} chk=BAD")
                if r["allocs"]:
                    problems.append(f"{r['log']}: run {r['run']} {r['cfg']} allocs={r['allocs']}")
                if r["lost"]:
                    problems.append(f"{r['log']}: run {r['run']} {r['cfg']} lost={r['lost']} (percentiles above window approximate)")
                rows.append(r)
    return rows, gates, ends, envs, problems


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    rows, gates, ends, envs, problems = parse(sys.argv[2:])
    if not rows:
        raise SystemExit("no RES rows")
    keys = list(rows[0].keys())
    with open(out / "raw_runs.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)

    groups = defaultdict(list)
    for r in rows:
        groups[(r["opt"], r["cfg"], r["aes"], r["tw"], r["cache"])].append(r)
    order = {c: i for i, c in enumerate(["A", "B", "C", "D", "D32", "Dbit", "Y", "ctr", "gcm"])}
    summ = []
    for k in sorted(groups, key=lambda k: (k[0], k[4], k[2], k[3], order.get(k[1], 99))):
        g = groups[k]
        means = [r["mean_us"] for r in g]
        summ.append(dict(opt=k[0], cfg=k[1], aes=k[2], tw=k[3], cache=k[4], runs=len(g), n_per_run=g[0]["n"],
                         mean_us=stt.mean(means), sd_between_runs_us=stt.stdev(means) if len(g) > 1 else 0.0,
                         mean_cyc=stt.mean(r["mean_cyc"] for r in g), sd_within_cyc=stt.mean(r["sd_cyc"] for r in g),
                         p50_us=stt.median(r["p50_us"] for r in g), p99_us=stt.median(r["p99_us"] for r in g),
                         p999_us=stt.median(r["p999_us"] for r in g), max_us=max(r["max_us"] for r in g),
                         max_cyc=max(r["max_cyc"] for r in g), stack_B=max(r["stack"] for r in g),
                         allocs=sum(r["allocs"] for r in g), chk_bad=sum(r["chk"] == "BAD" for r in g)))
    with open(out / "summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summ[0].keys()))
        w.writeheader()
        for s in summ:
            w.writerow({k: (f"{v:.4f}" if isinstance(v, float) else v) for k, v in s.items()})

    md = ["# fw_bench 요약 (SAMV71Q21B, Cortex-M7 r1p1, 300 MHz)", ""]
    md.append(f"- 로그: {', '.join(Path(p).name for p in sys.argv[2:])}")
    md.append(f"- RES 줄 {len(rows)}개, 실행 {len({(r['log'], r['run']) for r in rows})}회, GATE 줄 {len(gates)}개, END 줄 {len(ends)}개")
    cpss = sorted({r["cps"] for r in rows})
    md.append(f"- 클록 실측(32.768 kHz 기준 1 초 사이클): {cpss[0]:,} – {cpss[-1]:,}")
    md.append("- **확인:** " + ("문제 없음 (GATE 모두 PASS, chk 모두 ok, mismatch 0, allocs 0)" if not problems else f"문제 {len(problems)}건 — 아래"))
    for p in problems[:50]:
        md.append(f"  - {p}")
    md.append("")
    for opt in sorted({s["opt"] for s in summ}):
        for cache in ("warm", "cold"):
            sub = [s for s in summ if s["opt"] == opt and s["cache"] == cache]
            if not sub:
                continue
            md.append(f"## {opt}, 캐시 {cache}")
            md.append("")
            md.append("| 구성 | AES | 트윅 | 실행 | 평균 µs (±실행 간 SD) | 평균 사이클 | p50 µs | p99 µs | p99.9 µs | 최댓값 µs | 스택 B |")
            md.append("|---|---|---|---|---|---|---|---|---|---|---|")
            for s in sub:
                md.append(f"| {s['cfg']} | {s['aes']} | {s['tw']} | {s['runs']} | {s['mean_us']:.3f} ± {s['sd_between_runs_us']:.3f} | "
                          f"{s['mean_cyc']:,.0f} | {s['p50_us']:.3f} | {s['p99_us']:.3f} | {s['p999_us']:.3f} | {s['max_us']:.3f} | {s['stack_B']} |")
            md.append("")
    (out / "summary.md").write_text("\n".join(md) + "\n")
    print("\n".join(md[:8]))
    print(f"wrote {out}/raw_runs.csv, summary.csv, summary.md")


if __name__ == "__main__":
    main()
