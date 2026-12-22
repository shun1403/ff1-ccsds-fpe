#!/usr/bin/env python3
"""aggregate.py — 이 폴더의 raw_runs.csv (bench/ff1c/host/pi_intfix2_campaign.sh 의 Dbit64 단계, 2026-12-12) → summary.csv, summary.md.
(results/ff1c_x86_dbit64/aggregate.py 를 옮겨 Pi 조건과 x86 출력 대조를 더했다.)

기수 2, n = 20·27·32·41·48·57·64 에서 [A C D D32 Dbit Dbit64 Y] (트윅 8) 와 Dbit64 트윅 4 (n = 41·57).
값은 rep 별 호출 평균(mean_us)의 평균 ± 표본 SD (10 rep).
출력 대조: 같은 n 의 자릿수 구성(A C D D32 Y)은 sink 가 같아야 하고, n ≤ 32 의 Dbit 와 Dbit64 도 sink 가 같아야 한다.
"""
import collections
import csv
import os
import statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
rows = list(csv.DictReader(open(os.path.join(HERE, "raw_runs.csv"))))
MODES = ["A", "C", "D", "D32", "Dbit", "Dbit64", "Y"]
NS = sorted({int(r["n"]) for r in rows})

vals = collections.defaultdict(list)
sinks = collections.defaultdict(set)
allocs = collections.Counter()
for r in rows:
    key = (r["mode"], int(r["tw"]), int(r["n"]))
    vals[key].append(float(r["mean_us"]))
    sinks[key].add(r["sink"])
    allocs[key] += int(r["allocs"])

problems = []
for k, s in sinks.items():
    if len(s) != 1:
        problems.append(f"{k}: rep 마다 sink 가 다름 {s}")
for k, a in allocs.items():
    if a:
        problems.append(f"{k}: allocs {a}")
X86 = os.path.join(HERE, "..", "..", "ff1c_x86_intfix2_20261210", "dbit64", "raw_runs.csv")  # 12-12: 12-10 x86 (같은 코드) 과 대조
xs = collections.defaultdict(set)
for r in csv.DictReader(open(X86)):
    xs[(r["mode"], int(r["tw"]), int(r["n"]))].add(r["sink"])
xmatch = sum(1 for k in sinks if xs.get(k) == sinks[k])
for k in sinks:
    if xs.get(k) != sinks[k]:
        problems.append(f"{k}: x86 sink 와 다름 (Pi {sinks[k]}, x86 {xs.get(k)})")
for n in NS:
    dig = {next(iter(sinks[(m, 8, n)])) for m in ["A", "C", "D", "D32", "Y"] if (m, 8, n) in sinks}
    if len(dig) != 1:
        problems.append(f"n={n}: 자릿수 구성 sink 가 서로 다름 {dig}")
    if (n <= 32) and (("Dbit", 8, n) in sinks) and sinks[("Dbit", 8, n)] != sinks[("Dbit64", 8, n)]:
        problems.append(f"n={n}: Dbit 와 Dbit64 sink 가 다름")


def stat(key):
    v = vals[key]
    return st.mean(v), (st.stdev(v) if len(v) > 1 else 0.0), len(v)


with open(os.path.join(HERE, "summary.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["mode", "tw", "radix", "n", "M_log2", "reps", "mean_us", "sd_us"])
    for (m, tw, n) in sorted(vals, key=lambda k: (k[2], k[1], MODES.index(k[0]))):
        mu, sd, c = stat((m, tw, n))
        w.writerow([m, tw, 2, n, n - n // 2, c, f"{mu:.4f}", f"{sd:.4f}"])

L = []
L.append("# Pi 3B Dbit64 (기수 2, n ≤ 64) 측정 — 요약\n")
L.append("- 스크립트: `bench/ff1c/host/pi_intfix2_campaign.sh` (부팅 소음 대기 → 틀 A/B → `run_dbit64_campaign.sh`), `aggregate.py` (이 파일을 만든다). 틀: Pi `build/intfix2_20261210/pi-O2/host_bench` (`binaries.sha256`). 보드(SAMV71)는 뺀 뒤 Pi 를 재부팅하고 쟀다.")
L.append("- 조건: Pi 3B (Cortex-A53 1.2 GHz, governor performance), gcc 14.2 -O2, AES-128, 트윅 8 B(따로 적은 행은 4 B), 호출별 clock_gettime, 독립 프로세스 × 100,000 호출(워밍업 10,000), CPU 3 고정(taskset), rep 마다 모든 조합. get_throttled 전후 0x0 (`host_env.txt`).")
L.append(f"- 값: rep 별 호출 평균의 평균 ± SD (rep {min(stat(k)[2] for k in vals)}–{max(stat(k)[2] for k in vals)} 회).")
L.append("- 측정 틀 A/B: 12-09 틀(intfix_20261209/pi-O2)과 새 틀(intfix2_20261210/pi-O2)을 번갈아 2 바퀴 — 바뀌지 않은 구성 ±3 % 안, 모든 구성 sink 같음 (`ab_check.md`).\n")
L.append("## 0. 점검\n")
L.append("- 출력 대조(sink): " + ("모두 통과 — 같은 n 의 자릿수 구성끼리 같고, n ≤ 32 에서 Dbit == Dbit64, rep 사이에도 같다. GMP 구성의 할당 0." if not problems else "**문제 있음**"))
L.append(f"- x86 캠페인(`../ff1c_x86_intfix2_20261210/dbit64/raw_runs.csv`, 12-10, 같은 코드)과 같은 조합의 sink: {xmatch} / {len(sinks)} 같음.")
for p in problems:
    L.append(f"  - {p}")
L.append("")
L.append("## 1. 구성별 시간 (µs, 트윅 8 B)\n")
L.append("| n | 법 M | " + " | ".join(MODES) + " | 가장 빠른 구성 |")
L.append("|---|---|" + "---|" * len(MODES) + "---|")
for n in NS:
    cells, best = [], None
    for m in MODES:
        k = (m, 8, n)
        if k in vals:
            mu, sd, _ = stat(k)
            cells.append(f"{mu:.3f} ± {sd:.3f}")
            if best is None or mu < best[1]:
                best = (m, mu)
        else:
            cells.append("—")
    L.append(f"| {n} | 2^{n - n // 2} | " + " | ".join(cells) + f" | {best[0]} |")
L.append("\n— 는 그 구성이 이 n 을 다루지 못함(D32: M > 2^24, Dbit: n > 32).\n")
L.append("## 2. 비율\n")
L.append("| n | Dbit64 / Dbit | Y / Dbit64 | D / Dbit64 | D32 / Dbit64 | A / Dbit64 |")
L.append("|---|---|---|---|---|---|")
for n in NS:
    b = stat(("Dbit64", 8, n))[0]
    def r(m):
        k = (m, 8, n)
        return f"{stat(k)[0] / b:.2f}" if k in vals else "—"
    L.append(f"| {n} | {r('Dbit')} | {r('Y')} | {r('D')} | {r('D32')} | {r('A')} |")
L.append("")
L.append("## 3. 에포크 트윅 길이 (Dbit64, 트윅 4 B 대 8 B)\n")
L.append("| n | 트윅 4 B | 트윅 8 B | 4 / 8 |")
L.append("|---|---|---|---|")
for n in NS:
    if ("Dbit64", 4, n) in vals:
        a, b = stat(("Dbit64", 4, n)), stat(("Dbit64", 8, n))
        L.append(f"| {n} | {a[0]:.3f} ± {a[1]:.3f} | {b[0]:.3f} ± {b[1]:.3f} | {a[0] / b[0]:.3f} |")
L.append("")
open(os.path.join(HERE, "summary.md"), "w").write("\n".join(L) + "\n")
print("\n".join(L))
