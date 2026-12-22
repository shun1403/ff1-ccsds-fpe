#!/usr/bin/env python3
"""compute_table_lookup.py — 심사 R2-C6c-2: 표 조회 대안의 표 크기와 초기화 시간 (2026-11-23). 새 측정 없음.

    python3 compute_table_lookup.py    → table_lookup.csv, summary.md

표 조회(논문 IV-E 배치 지침): 패스별 트윅(패스 안에서 고정)이면, 임무가 정한 식별자 튜플 N 개의 암호문을 세션 시작 때
미리 계산해 두고 패킷마다 FF1 대신 표를 찾는다.
  - 송신(탑재) 표: 평문 27비트 → 암호문 27비트, (평문, 암호문) uint32 두 개를 평문 순으로 정렬 → 8N B, 이진 탐색 ⌈log2 N⌉ 회 비교.
    (튜플을 0..N−1 색인으로 미리 매긴다면 암호문만 4N B.)
  - 수신(지상) 표: 암호문 순으로 정렬한 같은 내용 8N B. 지상은 제약이 작아 계산만 적는다.
  - 초기화 시간 = N × (패킷당 FF1 시간, 트윅 8 B) × 2048/2046 (cycle-walking 기대 호출 수). 정렬 시간은 넣지 않음(N log N 비교, 재지 않음).
  - 전체 도메인 표(2046·2^16 개 유효 평문, 4 B 씩 색인 = 512 MiB 근처)는 지상에서만 가능. 보드에서 2^27 전체를 실제로 돈 시간은
    results_samv71/fw_bench/sweeps_20261111.md 에 있다(측정값, 표 초기화와 같은 일).
  - 패킷별 트윅이면 표가 트윅 값마다 필요하다. 예: 트윅 = SPP Packet Sequence Count 14 비트 → 2^14 개 표 × 4N B.
보드 SRAM 은 384 KB (SAMV71Q21, bench/samv71/README.md).

(2026-12-18) 입력과 출력 폴더를 환경 변수로 받는다. 주지 않으면 예전(2026-11-23)과 같다.
  X86_SUMMARY=<x86 summary.csv>  PI_SUMMARY=<Pi summary.csv>  BOARD_SUMMARY=<보드 summary.csv>  OUT=<출력 폴더>
논문 값(반쪽 정수화 뒤 재측정)은 ../table_lookup_intfix_20261218/ 에 이 스크립트로 만들었다.
"""
import csv
import math
import os
from pathlib import Path

NS3 = Path(__file__).resolve().parent.parent.parent
HERE = Path(os.environ["OUT"]).resolve() if os.environ.get("OUT") else Path(__file__).resolve().parent
X86_SUMMARY = Path(os.environ.get("X86_SUMMARY", NS3 / "results/ff1c_x86/summary.csv")).resolve()
PI_SUMMARY = Path(os.environ.get("PI_SUMMARY", NS3 / "results/ff1c_pi/summary.csv")).resolve()
BOARD_SUMMARY = Path(os.environ.get("BOARD_SUMMARY", NS3 / "results_samv71/fw_bench/campaign_20261110/summary.csv")).resolve()
CW = 2048 / 2046
SRAM_B = 384 * 1024
NS = [23, 100, 1000, 10000]          # 23 = 합성 트래픽 600 s 의 평균 튜플 수 (논문 V-B3)


def times():
    """(플랫폼 라벨, 구성) → 평균 µs (트윅 8 B, -O2)."""
    t = {}
    for plat, f in (("x86", X86_SUMMARY), ("Pi 3B", PI_SUMMARY)):
        for r in csv.DictReader(open(f)):
            if r["opt"] == "O2" and r["tw"] == "8" and r["mode"] in ("A", "D", "Dbit", "Y"):
                t[(plat, r["mode"])] = float(r["mean_us"])
    for r in csv.DictReader(open(BOARD_SUMMARY)):
        if r["opt"] == "-O2" and r["tw"] == "8" and r["cache"] == "warm" and r["cfg"] in ("A", "D", "D32", "Dbit", "Y"):
            t[(f"SAMV71 AES {r['aes']}", r["cfg"])] = float(r["mean_us"])
    return t


def fmt_t(s):
    if s < 1e-3:
        return f"{s * 1e6:.0f} µs"
    if s < 1:
        return f"{s * 1e3:.1f} ms"
    if s < 120:
        return f"{s:.1f} s"
    if s < 7200:
        return f"{s / 60:.1f} 분"
    return f"{s / 3600:.1f} 시간"


def fmt_b(b):
    for u, k in (("GiB", 2 ** 30), ("MiB", 2 ** 20), ("KiB", 2 ** 10)):
        if b >= k:
            return f"{b / k:.1f} {u}"
    return f"{b} B"


def main():
    t = times()
    rows = []
    for (plat, m), us in sorted(t.items()):
        for N in NS:
            rows.append(dict(plat=plat, cfg=m, us_per_enc=us, N=N, table_B=8 * N, init_s=N * us * 1e-6 * CW, cmp=math.ceil(math.log2(N))))
    with open(HERE / "table_lookup.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        for r in rows:
            w.writerow({k: (f"{v:.6g}" if isinstance(v, float) else v) for k, v in r.items()})

    L = ["# 표 조회 대안: 표 크기와 초기화 시간 (심사 R2-C6c-2) — 기존 측정값으로 계산", "",
         "- 패스별 트윅(패스 안 고정)일 때만 쓸 수 있다. 같은 패스 안에서 같은 튜플은 같은 암호문이 되므로 A1 (암호문 같음) 연결을 막지 못한다.",
         "- 송신 표 = (평문, 암호문) uint32 쌍을 평문 순으로 정렬, 8N B, 조회는 이진 탐색 ⌈log2 N⌉ 회 비교 (조회 시간은 재지 않음).",
         "- 초기화 시간 = N × 패킷당 FF1 평균 시간 (트윅 8 B, -O2, 보드는 캐시 warm) × 2048/2046. 정렬 시간은 넣지 않음.",
         f"- 보드 SRAM {SRAM_B // 1024} KB 대비 표 크기를 함께 적는다.", "",
         "## 1. 표 크기", "",
         "| 튜플 수 N | 송신 표 8N | 보드 SRAM 대비 | 이진 탐색 비교 수 |", "|---|---|---|---|"]
    for N in NS:
        L.append(f"| {N:,} | {fmt_b(8 * N)} | {8 * N / SRAM_B * 100:.2f} % | {math.ceil(math.log2(N))} |")
    L += ["", "N = 23 은 논문 V-B3 합성 트래픽(5 APID, 600 s)의 평균 튜플 수다. 임무의 실제 N 은 (APID 수) × (쓰는 서비스 (ST,SST) 수) 로 정해진다.", "",
          "## 2. 패스마다 표를 새로 만드는 시간 (세션 초기화)", "",
          "| 플랫폼 | 구성 | 패킷당 µs | N = 23 | N = 100 | N = 1,000 | N = 10,000 |", "|---|---|---|---|---|---|---|"]
    names = {"A": "NIST FF1 (GMP)", "D": "Accelerated (uint64)", "D32": "Accelerated (uint32)", "Dbit": "Accelerated (radix-2 bit)", "Y": "Yang (GMP)"}
    for (plat, m), us in sorted(t.items(), key=lambda kv: (kv[0][0], ["A", "Y", "D", "D32", "Dbit"].index(kv[0][1]))):
        L.append(f"| {plat} | {names[m]} | {us:.2f} | " + " | ".join(fmt_t(N * us * 1e-6 * CW) for N in NS) + " |")
    L += ["", "## 3. 전체 도메인 표 (유효 평문 2046·2^16 = 134,086,656 개)", "",
          f"- 크기: 평문 색인으로 암호문만 두면 4 B × 2^27 = {fmt_b(4 * 2 ** 27)} (송신용), 역표도 같은 크기 (수신용). 보드 SRAM 의 약 {4 * 2 ** 27 / SRAM_B:,.0f} 배라 탑재 불가, 지상에서만 가능.",
          "- 초기화 시간 (보드에서 2^27 전체를 실제로 돈 시간, `results_samv71/fw_bench/sweeps_20261111.md`): Dbit 주변장치 AES 빈 트윅 1,603 s, 트윅 8 B 1,786 s, D 소프트웨어 AES 트윅 8 B 24,650 s.",
          "- 계산: " + ", ".join(f"{plat} {names[m]} {fmt_t(134086656 * us * 1e-6 * CW)}" for (plat, m), us in sorted(t.items()) if m in ("Dbit", "D") and plat in ("x86", "Pi 3B")) + ".", "",
          "## 4. 패킷별 트윅에서는 표를 쓸 수 없다", "",
          "트윅 값마다 표가 따로 필요하다. 트윅을 SPP Packet Sequence Count (14 비트) 로 잡아도 2^14 개 표가 든다.", "",
          "| 튜플 수 N | 표 전체 2^14 × 4N B | 보드 SRAM 대비 |", "|---|---|---|"]
    for N in NS:
        b = 2 ** 14 * 4 * N
        L.append(f"| {N:,} | {fmt_b(b)} | {b / SRAM_B:,.0f} 배 |")
    L += ["", "CUC 시각(6 B) 트윅이면 트윅 값이 2^48 개라 표는 불가능하다. 그래서 패킷별 트윅 모드에서는 패킷마다 FF1 을 계산해야 하고,",
          "가속의 의미는 이 모드에서 나온다 (심사 R2-C6c 의 지적과 같다).", ""]
    (HERE / "summary.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
