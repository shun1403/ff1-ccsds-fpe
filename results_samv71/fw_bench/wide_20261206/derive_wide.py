#!/usr/bin/env python3
"""WIDE 캠페인(2026-12-06, src_hash 9f6c0afdb4191c81, ELF sha256 28a397523667f592, WIDE × 30, -O2) 정리.

  python3 derive_wide.py        # 같은 폴더의 summary.csv → wide.md

목적
  1. 카운터 은닉 설계(57비트 = APID‖ST‖SST‖SeqCount‖MTC, 41비트 = MTC 제외)의 보드 비용: Dbit64 를 n = 27·41·57 에서.
  2. 11-10 측정에서 세운 경로 추론('32비트 코어에서 법 ≤ 2^24 이면 uint32, 그보다 크면 uint64 보다 Yang 을 먼저')을
     기수 2, n = 41(법 2^21)·57(법 2^29) 에서 같은 빌드의 D32·D·Y·A 로 확인.
값의 종류: 시간은 측정값, 비율·점유율은 그로부터 계산한 값.
대조: 같은 빌드의 Dbit(n = 27)를 11-10(campaign_20261110)·12-05(cmac_20261205) 캠페인과 견준다.
      GMP 구성(A·Y)은 빌드마다 수 % ~ 10 % 흔들리므로(A hw: 11-10 203.8 µs, 12-05 226.1 µs) 빌드 사이로 견주지 않는다.
x86 값: results/ff1c_x86_dbit64/summary.csv (같은 C 소스, 30 rep).
"""
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
FWB = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(FWB))
L_BYTES = 120                          # derive_cmac.py 와 같은 패킷 길이(120 B Space Packet)
RATE = 1e6                             # S 대역 1 Mbps
CMAC120 = {"hw": 4.937, "sw": 90.97}   # cmac_20261205/summary.csv, 120 B, warm (다른 빌드 — 합은 참고값)


def load(path):
    t = {}
    for r in csv.DictReader(open(path)):
        if r["opt"] != "-O2":
            continue
        t[(r["cfg"], r["aes"], int(r["tw"]), r["cache"])] = r
    return t


def us(t, cfg, aes, tw=8, cache="warm"):
    r = t.get((cfg, aes, tw, cache))
    return float(r["mean_us"]) if r else None


def sd(t, cfg, aes, tw=8, cache="warm"):
    r = t.get((cfg, aes, tw, cache))
    return float(r["sd_between_runs_us"]) if r else None


def fmt(x, d=2):
    return "—" if x is None else ("%%.%df" % d) % x


def main():
    c = load(os.path.join(HERE, "summary.csv"))
    old = load(os.path.join(FWB, "campaign_20261110/summary.csv"))
    cm = load(os.path.join(FWB, "cmac_20261205/summary.csv"))
    x86 = {}
    for r in csv.DictReader(open(os.path.join(ROOT, "results/ff1c_x86_dbit64/summary.csv"))):
        x86[(r["mode"], int(r["tw"]), int(r["n"]))] = float(r["mean_us"])
    bad = [k for k, r in c.items() if r["chk_bad"] != "0" or r["allocs"] != "0"]

    # 보드 구성 이름 → (x86 모드, n)
    def cfgname(mode, n):
        if mode == "Dbit":
            return "Dbit" if n == 27 else None
        return f"{mode}_n{n}"

    L = ["# 카운터 은닉 41·57비트와 경로 지침 보드 점 (보드 SAMV71Q21B, -O2, src_hash 9f6c0afdb4191c81, WIDE × 30)", "",
         "입력: `summary.csv` (`aggregate_fw_bench.py`, 로그 `../wide_O2.serial`). 이 파일: `derive_wide.py`.", "",
         "- 확인: chk·allocs 이상 %d 건 (summary.md: GATE 33 항목 × 30 회 모두 PASS, END mismatch 0 × 30)." % len(bad),
         "- 출력 대조: 각 구성의 출력 요약값을 x86 에서 만든 상수(`ff1c_vectors_wide.h`, x86 에서 D == Dbit64 전수, k < 2000 은 C++ NIST 와도 같음)와 견주었다.",
         "- 입력: n = 27 은 논문과 같은 블록(APID‖ST‖SST), n = 41·57 은 splitmix64 비트(카운터 은닉 블록의 길이만 같다).",
         ""]

    # 1. 같은 빌드 Dbit 와 이전 캠페인
    L += ["## 1. 같은 빌드의 기준 구성(Dbit, n = 27, 트윅 8 B)과 이전 캠페인 (µs)", "",
          "| AES | 캐시 | 이 캠페인 | 11-10 | 12-05 (CMAC) | 이 캠페인 / 11-10 |", "|---|---|---|---|---|---|"]
    for aes in ("hw", "sw"):
        for cache in ("warm",):
            a, b, e = us(c, "Dbit", aes, 8, cache), us(old, "Dbit", aes, 8, cache), us(cm, "Dbit", aes, 8, cache)
            L.append(f"| {aes} | {cache} | {fmt(a, 3)} | {fmt(b, 3)} | {fmt(e, 3)} | {100 * (a / b - 1):+.1f} % |")
    L.append("")

    # 2. 구성별 시간
    L += ["## 2. 구성별 시간 (µs, 트윅 8 B, warm, 30 회 평균 ± 회 사이 SD)", "",
          "| n | 법 M | AES | Dbit | Dbit64 | D32 | Y | D | A | 가장 빠른 구성 | 자릿수 경로 중 가장 빠른 것 |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for n in (27, 41, 57):
        for aes in ("hw", "sw"):
            cells, allv = [], {}
            for mode in ("Dbit", "Dbit64", "D32", "Y", "D", "A"):
                name = cfgname(mode, n)
                v = us(c, name, aes) if name else None
                if v is not None:
                    allv[mode] = v
                    cells.append(f"{v:.2f} ± {sd(c, name, aes):.2f}")
                else:
                    cells.append("—")
            best = min(allv, key=allv.get)
            dig = {m: v for m, v in allv.items() if m in ("D32", "Y", "D", "A")}
            dbest = min(dig, key=dig.get) if dig else "—"
            L.append(f"| {n} | 2^{n - n // 2} | {aes} | " + " | ".join(cells) + f" | {best} | {dbest} |")
    L += ["", "— : n = 27 의 D32·Y·D·A 는 이 빌드에 넣지 않았다(11-10 캠페인에서 잼). D32 는 법 > 2^24(n = 57)에서 쓸 수 없고, "
          "기존 Dbit 는 n ≤ 32 만 다룬다.", ""]

    # 3. 5.4 추론 확인
    L += ["## 3. 11-10 측정에서 세운 경로 추론과 비교 (자릿수 경로끼리, 같은 빌드)", "",
          "11-10 측정에서 세운 추론: '보드는 기수 2, n = 27 한 점만 측정하였는데, 이 점에서 uint32 경로는 Yang et al. 방식보다 2.1배 빨랐고 "
          "uint64 경로는 1.27배 느렸다(AES 주변장치). 따라서 32비트 코어에서는 법이 2^24 이하이면 uint32 경로를, 그보다 크면 "
          "uint64 경로보다 Yang et al. 방식을 먼저 검토하는 것이 타당하다. 이는 측정하지 않은 도메인에 대한 추론이다.'", "",
          "| n | 법 M | AES | Y / D32 | D / Y | 추론 | 측정 |", "|---|---|---|---|---|---|---|"]
    for aes in ("hw", "sw"):
        y27, d3227, d27 = us(old, "Y", aes), us(old, "D32", aes), us(old, "D", aes)
        L.append(f"| 27 (11-10) | 2^14 | {aes} | {y27 / d3227:.2f} | {d27 / y27:.2f} | uint32 | D32 가장 빠름 (11-10) |")
    for n in (41, 57):
        for aes in ("hw", "sw"):
            y, d = us(c, f"Y_n{n}", aes), us(c, f"D_n{n}", aes)
            d32 = us(c, f"D32_n{n}", aes)
            want = "uint32" if n == 41 else "Yang (uint64 보다 먼저)"
            if n == 41:
                got = "D32 가장 빠름" if d32 < y and d32 < d else "**다름**"
            else:
                got = "Y 가 D 보다 빠름" if y < d else "**다름**"
            L.append(f"| {n} | 2^{n - n // 2} | {aes} | {fmt(y / d32 if d32 else None)} | {d / y:.2f} | {want} | {got} |")
    L += ["", "- 기수 2 의 두 점에서 추론과 맞았다. 다른 기수는 여전히 보드에서 재지 않았다.",
          "- 다만 기수 2 에서는 이 세 경로보다 비트 묶음 경로(Dbit64)가 n = 41·57 에서도 가장 빨랐다(2 절).", ""]

    # 4. 카운터 은닉 비용
    L += ["## 4. 카운터 은닉 설계의 비용 (비트 묶음 경로, warm)", "",
          "같은 트윅(8 B)으로 견준 값과, 설계대로(27비트는 패킷별 트윅 8 B, 41·57비트는 에포크 트윅 4 B) 견준 값을 함께 적는다.", "",
          "| 블록 | 구성 | 트윅 | AES | 시간 µs | 27비트 Dbit 대비 | U @ 1 Mbps (FF1만) | U @ 1 Mbps (+ CMAC 120 B) |",
          "|---|---|---|---|---|---|---|---|"]
    pkt_us = 8 * L_BYTES / RATE * 1e6
    for aes in ("hw", "sw"):
        base = us(c, "Dbit", aes)
        rows = [("27비트 (기존 설계)", "Dbit", 8), ("27비트", "Dbit64_n27", 8), ("41비트", "Dbit64_n41", 8), ("41비트", "Dbit64_n41", 4),
                ("57비트", "Dbit64_n57", 8), ("57비트", "Dbit64_n57", 4)]
        for lab, cfg, tw in rows:
            v = us(c, cfg, aes, tw)
            L.append(f"| {lab} | {cfg} | {tw} B | {aes} | {v:.3f} | {100 * (v / base - 1):+.1f} % | {100 * v / pkt_us:.2f} % | "
                     f"{100 * (v + CMAC120[aes]) / pkt_us:.2f} % |")
    L += ["", f"U = t / (8·{L_BYTES} B / 1 Mbps = {pkt_us:.0f} µs): 120 B 패킷을 1 Mbps 로 꽉 채워 보낼 때 한 코어의 점유율. "
          "CMAC 120 B 는 12-05 캠페인 값(hw 4.94, sw 90.97 µs)이라 빌드가 다르다(참고값).", "",
          "- 트윅 4 B 가 8 B 보다 AES 주변장치에서 약 2 % 빠르다(Q 길이는 둘 다 16 B). 원인은 확인하지 않았다"
          "(추정: 라운드마다 Q 에 트윅 바이트를 복사하는 양). x86 에서는 차이가 없었다.", ""]

    # 5. 캐시 cold
    L += ["## 5. 캐시 cold (µs, 트윅 8 B)", "", "| 구성 | AES | 이 캠페인 | 12-05 Dbit (n = 27) |", "|---|---|---|---|"]
    for cfg in ("Dbit64_n41", "Dbit64_n57"):
        for aes in ("hw", "sw"):
            L.append(f"| {cfg} | {aes} | {fmt(us(c, cfg, aes, 8, 'cold'), 3)} | {fmt(us(cm, 'Dbit', aes, 8, 'cold'), 3)} |")
    L.append("")

    # 6. x86 와 나란히
    L += ["## 6. 같은 C 소스의 x86 값과 나란히 (µs, 트윅 8 B, warm)", "",
          "| n | 보드 hw: Dbit64 / D32 / Y / D / A | x86: Dbit64 / D32 / Y / D / A | 보드 D/Y | x86 D/Y |", "|---|---|---|---|---|"]
    for n in (27, 41, 57):
        b = [us(c, cfgname(m, n), "hw") if cfgname(m, n) else None for m in ("Dbit64", "D32", "Y", "D", "A")]
        xx = [x86.get((m, 8, n)) for m in ("Dbit64", "D32", "Y", "D", "A")]
        bdy = f"{b[3] / b[2]:.2f}" if b[2] and b[3] else "—"
        xdy = f"{xx[3] / xx[2]:.2f}" if xx[2] and xx[3] else "—"
        L.append(f"| {n} | " + " / ".join(fmt(v) for v in b) + " | " + " / ".join(fmt(v) for v in xx) + f" | {bdy} | {xdy} |")
    L += ["", "- n = 41 에서 x86 은 Y 가 D32 보다 빨랐지만(2.83 대 3.06 µs), 보드는 D32 가 Y 보다 1.8 배 빨랐다.",
          "- 보드의 D/Y 는 n 과 함께 커졌다(n = 27: 1.27 (11-10 빌드), 41: 1.59, 57: 1.92). x86 은 1.06 → 1.15 → 1.22 이다. "
          "32비트 코어에서 uint64 산술이 비싸다는 논문 설명과 같은 방향이다.", ""]
    open(os.path.join(HERE, "wide.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
