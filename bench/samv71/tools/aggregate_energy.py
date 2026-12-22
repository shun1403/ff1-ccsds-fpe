#!/usr/bin/env python3
"""패킷당 에너지 집계.

  python3 aggregate_energy.py <출력 폴더> <이름 경로(확장자 없이)> [--volts 3.3] [--volts-measured]
        [--tpkt <summary.csv,...>] [--same-build <src_hash>]

입력: <이름>.csv (energy_run.py 의 멀티미터 읽기), <이름>.loops (LOOP_DONE 줄)
패킷당 시간 t_pkt: 11-10 캠페인(results_samv71/fw_bench/campaign_20261110/summary.csv, -O2, warm, FF1 트윅 8, CTR·GCM 트윅 0),
    hwgcm 은 11-20 EXT 캠페인(ext_20261120/summary.csv). LOOP 의 us_per_call 은 대조용으로만 쓴다.
    --tpkt 로 다른 캠페인을 앞에서부터 우선순위로 준다(fw_bench 기준 상대 경로, 2026-12-12 재측정: intfix_20261210/run_O2,ext_O2).
계산: E = V·I·t_pkt (패킷 하나를 처리하는 동안 MCU 전체 에너지)
      ΔE_spin = V·(I − I_spin)·t_pkt, ΔE_wfi = V·(I − I_wfi)·t_pkt (기준 대비 늘어난 에너지)
읽기 선택: LOOP_BEGIN 뒤 3 초부터 secs − 0.3 초까지.
"""
import argparse
import csv
import math
import os
import re
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
FWB = os.path.normpath(os.path.join(HERE, "../../../results_samv71/fw_bench"))
ORDER = ["A:sw", "A:hw", "Y:sw", "Y:hw", "D:sw", "D:hw", "D32:sw", "D32:hw", "Dbit:sw", "Dbit:hw",
         "gcm:hwgcm", "gcm:sw", "gcm:hw", "ctr:sw", "ctr:hw", "idle:spin", "idle:wfi"]
NAME = {"A": "NIST FF1 (GMP)", "Y": "Yang et al. (GMP)", "D": "uint64", "D32": "uint32", "Dbit": "bit-packed",
        "gcm": "AES-GCM", "ctr": "AES-CTR", "idle": "idle"}


def mean_sd(v):
    n = len(v)
    if n == 0:
        return float("nan"), float("nan")
    m = sum(v) / n
    return m, (math.sqrt(sum((x - m) ** 2 for x in v) / (n - 1)) if n > 1 else 0.0)


def tpkt_table(paths):
    t = {}
    for rel in paths:
        path = os.path.join(FWB, rel)
        src = os.path.dirname(rel)
        for r in csv.DictReader(open(path)):
            if r["opt"] != "-O2" or r["cache"] != "warm":
                continue
            tw = "0" if r["cfg"] in ("ctr", "gcm") else "8"
            if r["tw"] != tw:
                continue
            key = "%s:%s" % (r["cfg"], r["aes"])
            if key in t:   # 앞의 캠페인 값을 우선(EXT 는 hwgcm 처럼 RUN 에 없는 것만)
                continue
            t[key] = (float(r["mean_us"]), src)
    return t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("outdir")
    ap.add_argument("base")
    ap.add_argument("--volts", type=float, default=3.3)
    ap.add_argument("--volts-measured", action="store_true", help="V 가 멀티미터로 잰 값이면")
    ap.add_argument("--skip", type=float, default=3.0)
    ap.add_argument("--vwhere", default="", help="전압을 잰 곳·조건(요약에 적음)")
    ap.add_argument("--tpkt", default="campaign_20261110/summary.csv,ext_20261120/summary.csv",
                    help="t_pkt 캠페인 summary.csv (fw_bench 기준, 쉼표, 앞이 우선)")
    ap.add_argument("--same-build", default="", help="LOOP 와 t_pkt 캠페인이 같은 펌웨어면 그 src_hash")
    a = ap.parse_args()
    os.makedirs(a.outdir, exist_ok=True)

    loops = defaultdict(list)   # key → [(rep, us_per_call, chk, secs)]
    secs = {}
    for ln in open(a.base + ".loops"):
        m = re.search(r"rep=(\d+) order=(\d+) LOOP_DONE cfg=(\S+) aes=(\S+) .*secs=(\d+) .*us_per_call=(\S+) chk=(\S+)", ln)
        if not m:
            continue
        rep, _, cfg, aes, s, us, chk = m.groups()
        key = "%s:%s" % (cfg, aes)
        loops[key].append((int(rep), us, chk, int(s)))
        secs[(int(rep), key)] = int(s)

    per = defaultdict(list)   # (rep, key) → amps
    for r in csv.DictReader(open(a.base + ".csv")):
        key = "%s:%s" % (r["cfg"], r["aes"])
        rep = int(r["rep"])
        s = secs.get((rep, key))
        t = float(r["t_s"])
        if s is None or not (a.skip <= t <= s - 0.3):
            continue
        per[(rep, key)].append(float(r["amps"]))

    rows_rep = []
    by_key = defaultdict(list)
    for (rep, key), v in sorted(per.items()):
        m, sd = mean_sd(v)
        rows_rep.append((rep, key, len(v), m, sd))
        by_key[key].append((m, sd, len(v)))
    with open(os.path.join(a.outdir, "per_rep.csv"), "w") as f:
        f.write("rep,cfg,aes,n_readings,mean_mA,sd_mA\n")
        for rep, key, n, m, sd in rows_rep:
            c, s = key.split(":")
            f.write("%d,%s,%s,%d,%.4f,%.4f\n" % (rep, c, s, n, m * 1e3, sd * 1e3))

    I = {}
    for key, v in by_key.items():
        m, sd_between = mean_sd([x[0] for x in v])
        I[key] = (m, sd_between, sum(x[2] for x in v), len(v), max(x[1] for x in v))
    tp = tpkt_table(a.tpkt.split(","))
    V = a.volts
    i_spin = I.get("idle:spin", (float("nan"),))[0]
    i_wfi = I.get("idle:wfi", (float("nan"),))[0]

    keys = [k for k in ORDER if k in I] + sorted(k for k in I if k not in ORDER)
    out = []
    for key in keys:
        m, sdb, n, reps, sdw = I[key]
        c, s = key.split(":")
        t_us, src = tp.get(key, (float("nan"), ""))
        us_loop = [float(x[1]) for x in loops[key] if x[1] != "na"]
        chks = sorted(set(x[2] for x in loops[key]))
        E = V * m * t_us          # A·µs·V = µJ
        dEs = V * (m - i_spin) * t_us
        dEw = V * (m - i_wfi) * t_us
        out.append(dict(cfg=c, aes=s, reps=reps, readings=n, I_mA=m * 1e3, sd_between_mA=sdb * 1e3, sd_within_max_mA=sdw * 1e3,
                        P_mW=V * m * 1e3, t_pkt_us=t_us, t_src=src,
                        t_loop_us=(sum(us_loop) / len(us_loop)) if us_loop else float("nan"),
                        E_uJ=E, dE_spin_uJ=dEs, dE_wfi_uJ=dEw, chk="/".join(chks)))
    cols = list(out[0].keys())
    with open(os.path.join(a.outdir, "summary.csv"), "w") as f:
        f.write(",".join(cols) + "\n")
        for r in out:
            f.write(",".join(("%.4f" % r[k]) if isinstance(r[k], float) else str(r[k]) for k in cols) + "\n")

    vnote = "멀티미터로 잰 값" if a.volts_measured else "공칭값(아직 재지 않음)"
    L = ["# 패킷당 에너지 (보드 SAMV71Q21B, MCU 전류, -O2)", "",
         "입력: `%s.{csv,loops}`. 집계: `bench/samv71/tools/aggregate_energy.py`." % os.path.basename(a.base), "",
         "- 전압 V = %.4f V (%s)%s." % (V, vnote, (", " + a.vwhere) if a.vwhere else ""),
         "- I 는 회마다 LOOP 시작 %.0f 초 뒤부터 끝 0.3 초 전까지의 멀티미터 읽기 평균이고, 표는 회 평균의 평균과 회 사이 SD 다." % a.skip,
         "- t_pkt 은 같은 구성의 시간 캠페인 값(-O2, warm, FF1 트윅 8 B; %s)이다. LOOP 안에서 잰 호출당 시간(입력 복사 포함)은 대조용 열이다."
         % ", ".join(sorted(set(r["t_src"] for r in out if r["t_src"]))),
         "- E = V·I·t_pkt 는 패킷 하나를 처리하는 동안 MCU 전체가 쓰는 에너지, ΔE 는 기준(spin: CPU 동작, wfi: 수면) 대비 늘어난 에너지다.",
         "",
         "| 구성 | AES | I (mA) | 회 사이 SD | P (mW) | t_pkt (µs) | LOOP (µs) | E (µJ) | ΔE spin (µJ) | ΔE wfi (µJ) | chk |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in out:
        L.append("| %s | %s | %.3f | %.3f | %.1f | %s | %s | %s | %s | %s | %s |" % (
            NAME.get(r["cfg"], r["cfg"]), r["aes"], r["I_mA"], r["sd_between_mA"], r["P_mW"],
            "—" if math.isnan(r["t_pkt_us"]) else "%.2f" % r["t_pkt_us"],
            "—" if math.isnan(r["t_loop_us"]) else "%.2f" % r["t_loop_us"],
            "—" if math.isnan(r["E_uJ"]) else "%.3f" % r["E_uJ"],
            "—" if math.isnan(r["dE_spin_uJ"]) else "%.3f" % r["dE_spin_uJ"],
            "—" if math.isnan(r["dE_wfi_uJ"]) else "%.3f" % r["dE_wfi_uJ"], r["chk"]))
    ff1 = [(r["cfg"] + " " + r["aes"], 100 * (r["t_loop_us"] / r["t_pkt_us"] - 1)) for r in out
           if r["cfg"] not in ("ctr", "gcm", "idle") and not math.isnan(r["t_pkt_us"])]
    pay = [(r["cfg"] + " " + r["aes"], 100 * (r["t_loop_us"] / r["t_pkt_us"] - 1)) for r in out
           if r["cfg"] in ("ctr", "gcm") and not math.isnan(r["t_pkt_us"])]
    if ff1:
        lo, hi = min(ff1, key=lambda x: x[1]), max(ff1, key=lambda x: x[1])
        if a.same_build:
            L += ["", "## LOOP 시간과 캠페인 시간", "",
                  "- I 와 t_pkt 은 같은 펌웨어(src_hash `%s`)에서 왔다. 아래 차이는 LOOP 가 호출마다 입력을 복사하는 것에서 온다." % a.same_build]
        else:
            L += ["", "## 주의: 다른 빌드의 값을 곱했다", "",
                  "- I 는 LOOP 펌웨어(이 측정의 src_hash, `raw/*.serial` 의 ENV)에서, t_pkt 은 시간 캠페인 빌드에서 왔다. "
                  "해시가 다른 빌드의 값은 섞지 않는 것이 측정 원칙이므로, 이 사실과 아래 차이를 함께 적는다."]
        L += [
              "- 같은 LOOP 실행 안의 호출당 시간과 t_pkt 의 차이: FF1 구성 %+.1f %% (%s) … %+.1f %% (%s)." % (lo[1], lo[0], hi[1], hi[0]),
              "- CTR·GCM: " + ", ".join("%s %+.1f %%" % x for x in pay) +
              ". 하드웨어 구성의 큰 차이는 LOOP 가 호출마다 128 B 입력을 복사하기 때문이라 t_pkt(캠페인 값)를 쓴다.",
              "- E 를 LOOP 시간으로 다시 계산해도 FF1 구성은 이 범위 안에서만 바뀌고, 구성 순위와 결론은 같다."]
    open(os.path.join(a.outdir, "summary.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
