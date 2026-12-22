#!/usr/bin/env python3
"""CMAC 캠페인(2026-12-05, src_hash 9bfc80f43c730e3a, EXT × 30, -O2)에서 측정 전 CMAC 추정(CTR 시간으로 어림한 값)을 확인한다.

  python3 derive_cmac.py        # 같은 폴더의 summary.csv → cmac.md

측정값: 이 캠페인의 summary.csv (같은 빌드의 Dbit·CTR·GCM 도 이 캠페인 값).
계산값: Dbit + CMAC 합, 120 B Space Packet 최대 패킷률에서의 한 코어 점유율 U = R/(8·120) × t.
대조: 11-10 캠페인(campaign_20261110)과 11-20 EXT(ext_20261120)의 같은 구성.
"""
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
FWB = os.path.dirname(HERE)
L_BYTES = 120
RATES = [("UHF 9.6 kbps", 9.6e3), ("S 1 Mbps", 1e6), ("10 Mbps", 10e6), ("100 Mbps", 100e6)]
EST_US, EST_U = 19.0, 2.0   # 측정 전 추정(CTR 5.95 µs + Dbit 13.1 µs, 1 Mbps 에서 약 2 %)


def load(path):
    t = {}
    for r in csv.DictReader(open(path)):
        if r["opt"] != "-O2":
            continue
        t[(r["cfg"], r["aes"], r["tw"], r["cache"])] = r
    return t


def f(x, d=2):
    return ("%%.%df" % d) % float(x)


def main():
    c = load(os.path.join(HERE, "summary.csv"))
    old = load(os.path.join(FWB, "campaign_20261110/summary.csv"))
    ext = load(os.path.join(FWB, "ext_20261120/summary.csv"))
    bad = [k for k, r in c.items() if r["chk_bad"] != "0" or r["allocs"] != "0"]
    L = ["# AES-CMAC 비용 (보드 SAMV71Q21B, -O2, src_hash 9bfc80f43c730e3a, EXT × 30)", "",
         "입력: `summary.csv` (`aggregate_fw_bench.py`, 로그 `../cmac_O2.serial`). 이 파일: `derive_cmac.py`.", "",
         "- 확인: chk·allocs 이상 %d 건 (summary.md: GATE 모두 PASS, mismatch 0)." % len(bad),
         "- CMAC 입력은 페이로드 전체(128 B = 완전 블록 8 개, 끝 블록에 K1) 또는 120 B(7.5 블록 → 10* 채움 + K2)이고, 태그 16 B 를 그대로 낸다.",
         "- 값의 종류: 시간은 측정값, 합과 점유율은 이 측정으로 계산한 값.", "",
         "## 1. CMAC 시간 (µs, 30 회 평균 ± 회 사이 SD)", "",
         "| 입력 | AES | 캐시 | 평균 | p99.9 | 최댓값 |", "|---|---|---|---|---|---|"]
    for cfg, lab in (("cmac120", "120 B"), ("cmac", "128 B")):
        for aes in ("hw", "sw", "hw256", "sw256"):
            for cache in ("warm", "cold"):
                r = c.get((cfg, aes, "0", cache))
                if r:
                    L.append("| %s | %s | %s | %s ± %s | %s | %s |" % (lab, aes, cache, f(r["mean_us"]), f(r["sd_between_runs_us"], 3),
                                                                  f(r["p999_us"]), f(r["max_us"])))
    L += ["", "## 2. 같은 빌드의 기준 구성과 이전 캠페인 (warm, µs)", "",
          "| 구성 | AES | 이 캠페인 | 이전 캠페인 | 차이 |", "|---|---|---|---|---|"]
    for cfg, aes, tw, src, name in (("Dbit", "hw", "8", old, "11-10"), ("Dbit", "sw", "8", old, "11-10"),
                                    ("ctr", "hw", "0", old, "11-10"), ("ctr", "sw", "0", old, "11-10"),
                                    ("gcm", "hwgcm", "0", ext, "11-20")):
        a, b = c[(cfg, aes, tw, "warm")], src[(cfg, aes, tw, "warm")]
        L.append("| %s | %s | %s | %s (%s) | %+.1f %% |" % (cfg, aes, f(a["mean_us"]), f(b["mean_us"]), name,
                                                        100 * (float(a["mean_us"]) / float(b["mean_us"]) - 1)))
    L += ["", "## 3. 비트 묶음 경로(Dbit, 트윅 8 B) + CMAC 120 B, 패킷당", "",
          "| AES | 캐시 | Dbit | CMAC | 합 | " + " | ".join("U @ " + n for n, _ in RATES) + " |",
          "|---|---|---|---|---|" + "---|" * len(RATES)]
    rows = []
    for aes in ("hw", "sw"):
        d, m = c[("Dbit", aes, "8", "warm")], c[("cmac120", aes, "0", "warm")]
        rows.append((aes, "warm", float(d["mean_us"]), float(m["mean_us"]), "CMAC 120 B"))
        d, m = c[("Dbit", aes, "8", "cold")], c[("cmac", aes, "0", "cold")]
        rows.append((aes, "cold", float(d["mean_us"]), float(m["mean_us"]), "CMAC 128 B (120 B cold 는 재지 않음)"))
    for aes, cache, d, m, note in rows:
        t = d + m
        us = []
        for _, R in RATES:
            u = R / (8 * L_BYTES) * t * 1e-6 * 100
            us.append(("%.2f %%" % u) + (" (한 코어로 불가)" if u > 100 else ""))
        L.append("| %s | %s | %s | %s | %s | %s |" % (aes, cache, f(d), f(m) + ("" if cache == "warm" else "*"), f(t), " | ".join(us)))
    L += ["", "\\* cold 의 CMAC 은 128 B 값(완전 블록 8 개)이다. 120 B 는 warm 에서만 쟀고 warm 에서 128 B 보다 약 0.5 µs 느리다.", ""]
    hw = rows[0]
    t = hw[2] + hw[3]
    u = 1e6 / (8 * L_BYTES) * t * 1e-6 * 100
    L += ["## 4. 측정 전 추정과 비교", "",
          "- 측정 전 추정: 'CMAC 은 128 B AES-CTR 과 같은 8 회 AES 호출 → CTR 실측 5.95 µs 로 추정, 비트 묶음 경로와 합쳐 약 %.0f µs, 1 Mbps 에서 한 코어의 약 %.0f %%'." % (EST_US, EST_U),
          "- 측정: CMAC 120 B %s µs (AES 주변장치, warm), 비트 묶음 경로와 합쳐 %.1f µs, 1 Mbps 에서 %.2f %%." % (f(hw[3]), t, u),
          "- CMAC 은 같은 블록 수의 CTR(%s µs)보다 빠르다. 원인은 확인하지 않았다(추정: CTR 은 블록마다 카운터를 만들고 출력을 페이로드와 XOR 해 내보내지만, CMAC 은 체인 값 하나만 들고 간다)." % f(c[("ctr", "hw", "0", "warm")]["mean_us"]),
          "- 소프트웨어 AES 로는 CMAC 120 B %s µs, 합 %.1f µs 로 1 Mbps 에서 %.1f %% 이다." % (
              f(rows[2][3]), rows[2][2] + rows[2][3], 1e6 / (8 * L_BYTES) * (rows[2][2] + rows[2][3]) * 1e-6 * 100)]
    open(os.path.join(HERE, "cmac.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
