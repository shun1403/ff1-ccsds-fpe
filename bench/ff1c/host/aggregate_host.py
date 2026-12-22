#!/usr/bin/env python3
"""aggregate_host.py — run_host_campaign.sh 의 raw_runs.csv 를 구성별 요약으로 묶는다(x86·Pi 공용).

    python3 aggregate_host.py <결과 폴더>      (raw_runs.csv 를 읽고 summary.csv, summary.md 를 쓴다)

요약(구성 = plat·opt·mode·tw): rep 평균의 평균·SD(rep 간), 중앙값·p99·p99.9 의 중앙값, 최댓값의 최댓값, 할당 합.
"""
import csv
import statistics as stt
import sys
from collections import defaultdict
from pathlib import Path

ORDER = ["A", "B", "C", "D", "D32", "Dbit", "Y", "ctr", "gcm", "conv"]


def main():
    d = Path(sys.argv[1])
    rows = list(csv.DictReader(open(d / "raw_runs.csv")))
    g = defaultdict(list)
    for r in rows:
        g[(r["plat"], r["opt"], r["mode"], int(r["tw"]))].append(r)
    out = []
    for k in sorted(g, key=lambda k: (k[0], k[1], k[3], ORDER.index(k[2]) if k[2] in ORDER else 99)):
        rs = g[k]
        m = [float(r["mean_us"]) for r in rs]
        out.append(dict(plat=k[0], opt=k[1], mode=k[2], tw=k[3], reps=len(rs), N=rs[0]["N"],
                        mean_us=stt.mean(m), sd_between_reps_us=stt.stdev(m) if len(m) > 1 else 0.0,
                        median_us=stt.median(float(r["median_us"]) for r in rs), p99_us=stt.median(float(r["p99_us"]) for r in rs),
                        p999_us=stt.median(float(r["p999_us"]) for r in rs), max_us=max(float(r["max_us"]) for r in rs),
                        allocs=sum(int(r["allocs"]) for r in rs)))
    with open(d / "summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        for o in out:
            w.writerow({k: (f"{v:.4f}" if isinstance(v, float) else v) for k, v in o.items()})
    md = [f"# C 이식판 호스트 캠페인 요약 ({out[0]['plat']})", "",
          f"- 원자료 {len(rows)}줄 (raw_runs.csv), rep 당 N = {out[0]['N']}, 워밍업 10,000, 호출별 clock_gettime(CLOCK_MONOTONIC)",
          f"- 할당 합(GMP 구성 패킷 경로 포함): {sum(o['allocs'] for o in out)}", ""]
    for opt in sorted({o["opt"] for o in out}):
        md += [f"## {opt}", "", "| 구성 | 트윅 | rep | 평균 µs (± rep 간 SD) | 중앙값 µs | p99 µs | p99.9 µs | 최댓값 µs |", "|---|---|---|---|---|---|---|---|"]
        for o in out:
            if o["opt"] == opt:
                md.append(f"| {o['mode']} | {o['tw']} | {o['reps']} | {o['mean_us']:.4f} ± {o['sd_between_reps_us']:.4f} | "
                          f"{o['median_us']:.4f} | {o['p99_us']:.4f} | {o['p999_us']:.4f} | {o['max_us']:.2f} |")
        md.append("")
    (d / "summary.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
