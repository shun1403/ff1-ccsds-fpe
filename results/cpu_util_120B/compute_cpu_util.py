#!/usr/bin/env python3
"""compute_cpu_util.py (120 B 판) — 심사 R2-C5c: η 대신 플랫폼 지표. 측정은 새로 하지 않고 기존 요약값만 쓴다.

    python3 compute_cpu_util.py     → cpu_util.csv, summary.md (이 폴더)

2026-12-02: 패킷 크기를 NS-3 의 162 B 전송 단위에서 120 B Space Packet 으로 바꿨다.
  120 B = 162 B − 12 B (NS-3 순번·타임스탬프 헤더) − 8 B (UDP) − 20 B (IPv4) − 2 B (P2P).
  전송 프레임과 부호화 오버헤드를 넣지 않으므로 링크가 허용하는 패킷률이 가장 높고, 따라서 점유율의 상한이다.
  U = R / (8 L) × t  (R 링크 속도 bit/s, L = 120 B, t 패킷당 암호 시간).
  162 B 로 계산한 이전 판에서 바꾼 것: PKT_B, 구성 이름표, 코어당 최대 링크 속도 열,
  100 % 를 넘는 점유율도 숫자로 적음.

지표 (R2-C5c 문구 그대로):
  - 최대 패킷률에서의 CPU 점유율 U = R × t   (R = 링크가 허용하는 최대 패킷률, t = 패킷당 암호 시간)
  - 코어당 지속 가능한 최대 패킷률 = 1 / t   (평균 t 와, 보수적으로 p99.9 t)
  - 패킷당 에너지: 이 스크립트는 다루지 않음 (results_samv71/energy_20261202/)
링크: 120 B Space Packet. 1 Mbps (논문의 S 대역) → 1,041.7 pkt/s. 민감도로 10·100 Mbps, UHF 9.6 kbps 도 함께.
입력:
  x86  ../ff1c_x86/summary.csv            (C 이식판, 30 rep × 100,000)
  Pi   ../ff1c_pi/summary.csv             (Pi 3B Cortex-A53 1.2 GHz, 30 rep × 100,000)
  보드 ../../results_samv71/fw_bench/campaign_20261110/summary.csv  (SAMV71 Cortex-M7 300 MHz, 30 run × 10,000, 캐시 warm·cold)
  보드 ../../results_samv71/fw_bench/ext_20261120/summary.csv       (주변장치 GCM 'gcmhw' 만, 같은 빌드 안 비교용 캠페인)
주 구성: 패킷별 트윅 8 B (R2-C6c-1). ctr·gcm 은 트윅 없음.
cycle-walking 의 기대 호출 수 2048/2046 ≈ 1.001 은 곱하지 않는다(차이 0.1 % 미만).
"""
import csv
from pathlib import Path

HERE = Path(__file__).resolve().parent
NS3 = HERE.parent.parent
PKT_B = 120
LINKS = {"UHF 9.6 kbps": 9.6e3, "S 1 Mbps": 1e6, "10 Mbps": 10e6, "100 Mbps": 100e6}
MODES = ["A", "C", "D", "D32", "Dbit", "Y", "ctr", "gcm", "gcmhw"]
NAMES = {"A": "NIST FF1 (GMP)", "C": "NIST FF1 + P-block (GMP)", "D": "uint64 경로 (D)", "D32": "uint32 경로 (D32)",
         "Dbit": "비트 묶음 경로 (Dbit)", "Y": "Yang et al. (GMP)", "ctr": "AES-CTR 128 B", "gcm": "AES-GCM 128 B (GHASH 소프트웨어)",
         "gcmhw": "AES-GCM 128 B (주변장치 GCM)"}


def rows():
    out = []
    for plat, f in (("x86", HERE.parent / "ff1c_x86" / "summary.csv"), ("Pi 3B", HERE.parent / "ff1c_pi" / "summary.csv")):
        for r in csv.DictReader(open(f)):
            if r["mode"] not in MODES:
                continue
            tw = int(r["tw"])
            if (r["mode"] in ("ctr", "gcm") and tw != 0) or (r["mode"] not in ("ctr", "gcm") and tw != 8):
                continue
            out.append(dict(plat=plat, aes="sw", cache="", opt=r["opt"].lstrip("-"), mode=r["mode"], tw=tw,
                            mean=float(r["mean_us"]), p999=float(r["p999_us"]), mx=float(r["max_us"]), src=f.parent.name))
    for f in (NS3 / "results_samv71/fw_bench/campaign_20261110/summary.csv", NS3 / "results_samv71/fw_bench/ext_20261120/summary.csv"):
        ext = "ext" in f.parent.name
        for r in csv.DictReader(open(f)):
            m, tw = r["cfg"], int(r["tw"])
            if ext:                                  # EXT 캠페인에서는 주변장치 GCM 모드(aes = hwgcm)만 쓴다
                if not (m == "gcm" and r["aes"] == "hwgcm"):
                    continue
                m, r = "gcmhw", dict(r, aes="hw")
            if m not in MODES or r["aes"] not in ("hw", "sw"):
                continue
            if (m in ("ctr", "gcm", "gcmhw") and tw != 0) or (m not in ("ctr", "gcm", "gcmhw") and tw != 8):
                continue
            out.append(dict(plat="SAMV71", aes=r["aes"], cache=r["cache"], opt=r["opt"].lstrip("-"), mode=m, tw=tw,
                            mean=float(r["mean_us"]), p999=float(r["p999_us"]), mx=float(r["max_us"]), src=f.parent.name))
    return out


def main():
    rs = rows()
    rate = {k: v / (PKT_B * 8) for k, v in LINKS.items()}
    for r in rs:
        r["max_pps_mean"] = 1e6 / r["mean"]
        r["max_pps_p999"] = 1e6 / r["p999"]
        for k, R in rate.items():
            r[f"U_{k}"] = R * r["mean"] * 1e-4          # %
            r[f"U_{k}_p999"] = R * r["p999"] * 1e-4
    for r in rs:
        r["max_link_mbps_mean"] = r["max_pps_mean"] * PKT_B * 8 / 1e6
    keys = ["plat", "aes", "cache", "opt", "mode", "tw", "mean", "p999", "mx", "max_pps_mean", "max_pps_p999", "max_link_mbps_mean"] + \
           [f"U_{k}" for k in LINKS] + [f"U_{k}_p999" for k in LINKS] + ["src"]
    with open(HERE / "cpu_util.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for r in rs:
            w.writerow({k: (f"{r[k]:.4f}" if isinstance(r[k], float) else r[k]) for k in keys})

    def u(x):
        return f"{x:.1f} %" if x <= 100 else f"{x:,.0f} % (한 코어로 불가)"

    def pick(plat, aes, cache, opt):
        d = {r["mode"]: r for r in rs if r["plat"] == plat and r["aes"] == aes and r["cache"] == cache and r["opt"] == opt}
        return [d[m] for m in MODES if m in d]

    L = ["# CPU 점유율과 코어당 최대 패킷률, 120 B Space Packet (심사 R2-C5c) — 기존 측정값으로 계산", "",
         f"- Space Packet {PKT_B} B (162 B NS-3 단위에서 시뮬레이션 헤더 12 B, UDP 8 B, IPv4 20 B, P2P 2 B 를 뺌). "
         "프레임·부호화 오버헤드를 넣지 않아 패킷률이 가장 높으므로 점유율의 상한이다. 최대 패킷률 R/(8L): " + ", ".join(f"{k} → {v:,.1f} pkt/s" for k, v in rate.items()) + ".",
         "- U = R/(8L) × t: 최대 패킷률 × 패킷당 암호 시간 (한 코어 기준, %). 괄호는 p99.9 시간으로 계산한 값.",
         "- 코어당 최대 링크 속도 = 최대 패킷률/코어 × 8L (평균 시간 기준).",
         "- 최대 패킷률/코어 = 1 / 평균 시간 (괄호: 1 / p99.9 시간). FF1 은 패킷별 트윅 8 B, CTR·GCM 은 128 B 페이로드.",
         "- 입력: `results/ff1c_x86`, `results/ff1c_pi`, `results_samv71/fw_bench/campaign_20261110` (gcmhw 만 `ext_20261120`).",
         "- 패킷당 에너지는 `results_samv71/energy_20261202/` 에 따로 있다 (이 스크립트는 다루지 않음).", ""]
    for title, args in (("x86 (i7-12700F, WSL2), -O2", ("x86", "sw", "", "O2")),
                        ("Pi 3B (Cortex-A53 1.2 GHz), -O2", ("Pi 3B", "sw", "", "O2")),
                        ("SAMV71 (Cortex-M7 300 MHz), -O2, AES 주변장치, 캐시 warm", ("SAMV71", "hw", "warm", "O2")),
                        ("SAMV71, -O2, AES 주변장치, 캐시 cold", ("SAMV71", "hw", "cold", "O2")),
                        ("SAMV71, -O2, 소프트웨어 AES, 캐시 warm", ("SAMV71", "sw", "warm", "O2")),
                        ("SAMV71, -Os, AES 주변장치, 캐시 warm", ("SAMV71", "hw", "warm", "Os")),
                        ("Pi 3B, -Os", ("Pi 3B", "sw", "", "Os"))):
        sel = pick(*args)
        if not sel:
            continue
        L += [f"## {title}", "",
              "| 방식 | 평균 µs | p99.9 µs | 최대 패킷률/코어 (pkt/s) | 최대 링크 속도/코어 (Mbps) | U @ S 1 Mbps | U @ 10 Mbps | U @ 100 Mbps |",
              "|---|---|---|---|---|---|---|---|"]
        for r in sel:
            L.append(f"| {NAMES[r['mode']]} | {r['mean']:.2f} | {r['p999']:.2f} | {r['max_pps_mean']:,.0f} ({r['max_pps_p999']:,.0f}) | "
                     f"{r['max_pps_mean'] * PKT_B * 8 / 1e6:,.1f} | "
                     f"{r['U_S 1 Mbps']:.2f} % ({r['U_S 1 Mbps_p999']:.2f} %) | {u(r['U_10 Mbps'])} | {u(r['U_100 Mbps'])} |")
        L.append("")
    (HERE / "summary.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
