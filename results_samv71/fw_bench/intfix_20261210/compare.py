#!/usr/bin/env python3
"""compare.py — 반쪽 정수화 뒤 보드 재측정(2026-12-10 체인, src bf634551153db8ad)을 같은 날의 옛 빌드와 이전 캠페인(11-10·12-06·12-05)에 견준다. 새 측정 없음.

    python3 compare.py      → compare.md

입력 (같은 폴더, 모두 새로 잼, aggregate_fw_bench.py 로 만든 summary.csv):
  run_O2/  RUN × 30 -O2 (intfix_O2.elf, ELF sha256 8fd37c0e6f6189c9)
  run_Os/  RUN × 30 -Os (intfix_Os.elf, 5748e840a0ff5c60)
  wide_O2/ WIDE × 30 -O2, ext_O2/ EXT × 10 -O2 (둘 다 intfix_O2.elf)
  abold_O2/ RUN × 3 -O2, 옛 빌드 wide_O2.elf (src 9f6c0afdb4191c81, 12-06; B·D·D32·Dbit 는 반쪽 정수화 전 코드) — 같은 날 기준
기준 캠페인 (고치기 전 코드):
  ../campaign_20261110/ (RUN -O2·-Os × 30), ../wide_20261206/ (WIDE × 30), ../cmac_20261205/ (EXT × 30)
바뀐 코드: B·D·D32 (12-09: 반쪽을 정수로), D·D32 (12-10: 나눗셈 한 번), D·D32·Dbit·Dbit64 (12-10: Q 는 ql 바이트만 0).
GMP 구성(A·C·Y)과 ctr·gcm 은 코드가 같지만 보드에서는 빌드마다 코드 배치로 ±2–10 % 움직인다.
"""
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
FWB = os.path.dirname(HERE)
CHANGED = {"B", "D", "D32", "Dbit", "Dbit64"}


def load(path, opt=None):
    out = {}
    for r in csv.DictReader(open(path)):
        if opt and r["opt"] != opt:
            continue
        out[(r["cfg"], r["aes"], r["tw"], r["cache"])] = float(r["mean_us"])
    return out


def base(cfg):
    return cfg.split("_n")[0]


def table(L, title, cols, keys, note=None):
    L += ["## " + title, ""]
    if note:
        L += [note, ""]
    names = [c[0] for c in cols]
    L += ["| 구성 | AES | 트윅 | 캐시 | " + " | ".join(names) + " | 새/" + names[-2] + " |", "|" + "---|" * (len(cols) + 5)]
    for k in keys:
        vals = [c[1].get(k) for c in cols]
        if vals[-1] is None:
            continue
        cells = ["%.2f" % v if v is not None else "—" for v in vals]
        ratio = "%.3f" % (vals[-1] / vals[-2]) if vals[-2] else "—"
        mark = " *" if base(k[0]) in CHANGED else ""
        L.append("| %s%s | %s | %s | %s | %s | %s |" % (k[0], mark, k[1], k[2], k[3], " | ".join(cells), ratio))
    L += ["", "\\* 이번에 코드가 바뀐 구성.", ""]


def main():
    new = load(os.path.join(HERE, "run_O2", "summary.csv"))
    old_same_day = load(os.path.join(HERE, "abold_O2", "summary.csv"))
    ms_o2 = load(os.path.join(FWB, "campaign_20261110", "summary.csv"), "-O2")
    ms_os = load(os.path.join(FWB, "campaign_20261110", "summary.csv"), "-Os")
    new_os = load(os.path.join(HERE, "run_Os", "summary.csv"))
    wide_new = load(os.path.join(HERE, "wide_O2", "summary.csv"))
    wide_old = load(os.path.join(FWB, "wide_20261206", "summary.csv"))
    ext_new = load(os.path.join(HERE, "ext_O2", "summary.csv"))
    ext_old = load(os.path.join(FWB, "cmac_20261205", "summary.csv"))

    L = ["# 반쪽 정수화 뒤 보드 재측정 대조", "",
         "SAM V71 (Cortex-M7, 300 MHz), DWT CYCCNT, 구성마다 N 100,000 (cold 10,000). 값은 실행 평균의 평균 (µs). "
         "모든 실행 GATE PASS, mismatch 0, allocs 0 (각 폴더의 summary.md).", ""]
    order = ["A", "B", "C", "D", "D32", "Dbit", "Y", "ctr", "gcm"]
    keys = [(c, a, tw, ca) for ca in ("warm", "cold") for a in ("hw", "sw") for c in order
            for tw in ("8", "0") if (c, a, tw, ca) in new]
    table(L, "1. RUN -O2", [("11-10", ms_o2), ("같은 날 옛 빌드 (3 회)", old_same_day), ("새", new)], keys,
          "같은 날 옛 빌드는 12-06 WIDE 빌드(src 9f6c)다. 바뀐 구성의 새/옛은 반쪽 정수화(12-09)와 12-10 고침을 합친 효과다.")
    table(L, "2. RUN -Os", [("11-10", ms_os), ("새", new_os)],
          [(c, a, tw, ca) for ca in ("warm", "cold") for a in ("hw", "sw") for c in order for tw in ("8", "0") if (c, a, tw, ca) in new_os])
    wk = sorted(wide_new, key=lambda k: (k[3] != "warm", k[1], k[0], k[2]))
    table(L, "3. WIDE -O2 (기수 2, n = 27·41·57)", [("12-06", wide_old), ("새", wide_new)], wk)
    ek = sorted(ext_new, key=lambda k: (k[3] != "warm", k[1], k[0], k[2]))
    table(L, "4. EXT -O2 (AES-256, 주변장치 GCM, CMAC)", [("12-05 (CMAC 캠페인)", ext_old), ("새", ext_new)], ek)

    L += ["## 5. 같은 빌드 안의 비 (RUN -O2, warm, 트윅 8)", "", "| AES | A/D | Y/D | Y/D32 | D/Dbit | D32/Dbit | B/D | (11-10) A/D | Y/D |", "|---|---|---|---|---|---|---|---|---|"]
    for a in ("hw", "sw"):
        g = lambda c, src=new: src[(c, a, "8", "warm")]
        L.append("| %s | %.2f | %.2f | %.2f | %.2f | %.2f | %.2f | %.2f | %.2f |" % (
            a, g("A") / g("D"), g("Y") / g("D"), g("Y") / g("D32"), g("D") / g("Dbit"), g("D32") / g("Dbit"), g("B") / g("D"),
            g("A", ms_o2) / g("D", ms_o2), g("Y", ms_o2) / g("D", ms_o2)))
    L.append("")
    open(os.path.join(HERE, "compare.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
