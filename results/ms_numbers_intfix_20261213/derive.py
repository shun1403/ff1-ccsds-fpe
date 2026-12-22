#!/usr/bin/env python3
"""derive.py — 반쪽 정수화 뒤 재측정(12-10 소스)의 결과 CSV 에서 논문에 들어가는 숫자를 한곳에 계산한다 (2026-12-13).
새 측정 없음.

    python3 derive.py      → numbers.md (이 폴더)

입력:
  x86  results/ff1c_x86_intfix2_20261210/{main,sweep,dbit64}/summary.csv   (12-10, 30 rep)
  Pi   results/ff1c_pi_intfix2_20261212/{main,sweep,dbit64}/summary.csv    (12-12, main 30·dbit64 10·sweep 5 rep)
  보드 results_samv71/fw_bench/intfix_20261210/{run_O2,run_Os,wide_O2,ext_O2}/summary.csv (펌웨어 src bf634551153db8ad;
       RUN·WIDE 30 run, EXT 10 run)
  보드 코드 크기 results_samv71/code_size_intfix_20261210/code_size.csv
  보드 에너지 results_samv71/energy_20261212/summary.csv (V = 3.3023 V, 같은 펌웨어)
  빌드 간 차이(한계 문단): results_samv71/fw_bench/{campaign_20261110,ext_20261120,cmac_20261205,intfix_20261210/abold_O2}/summary.csv
  경로 지침: results/path_guide_intfix_20261213/summary.md (compute_path_guide.py)
  2026-12-18 덧붙인 절: results_samv71/fw_bench/{grid_20261215,yk_20261218}/summary.csv,
       results/ff1c_x86_yk_20261218/main27_30rep.csv
"""
import collections
import csv
import math
import os
import statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
NS3 = os.path.normpath(os.path.join(HERE, "..", ".."))
X86 = os.path.join(NS3, "results/ff1c_x86_intfix2_20261210")
PI = os.path.join(NS3, "results/ff1c_pi_intfix2_20261212")
FW = os.path.join(NS3, "results_samv71/fw_bench")
BRD = os.path.join(FW, "intfix_20261210")
L_PKT = 120                       # Space Packet (B)
RATE_1M = 1e6 / (8 * L_PKT)       # 1 Mbps 최대 패킷률 (pkt/s)
SYN_PKTS, SYN_SECS = 3221, 600    # 합성 트래픽(논문 V-B3): 시드 5개 평균 패킷 수, 길이
KMAX = 4                          # cycle-walking 상한 (논문 V-B1)
TAB_N = 1000                      # 표 조회 튜플 수 (논문 IV-E)


def host(path):
    t = {}
    for r in csv.DictReader(open(path)):
        if r["opt"].lstrip("-") != "O2":
            continue
        t[(r["mode"], r["tw"])] = r
    return t


def board(path, opt="-O2"):
    t = {}
    for r in csv.DictReader(open(path)):
        if r["opt"] != opt:
            continue
        t[(r["cfg"], r["aes"], r["tw"], r["cache"])] = r
    return t


def m(r):
    return float(r["mean_us"])


def share_int(a, b, c, d):
    """정수 표현의 몫: A→C→D 경로의 ln(C/D)/ln(A/D) 와 A→B→D 경로의 ln(A/B)/ln(A/D) 의 평균."""
    t = math.log(a / d)
    return (math.log(c / d) / t + math.log(a / b) / t) / 2


def main():
    x = host(os.path.join(X86, "main/summary.csv"))
    p = host(os.path.join(PI, "main/summary.csv"))
    b = board(os.path.join(BRD, "run_O2/summary.csv"))
    bs = board(os.path.join(BRD, "run_Os/summary.csv"), "-Os")
    e = board(os.path.join(BRD, "ext_O2/summary.csv"))
    w = board(os.path.join(BRD, "wide_O2/summary.csv"))
    L = ["# 논문 숫자 — 반쪽 정수화 뒤 재측정 판", "", "`derive.py` 가 만든다. 입력과 정의는 스크립트 머리말.", ""]

    def H(t):
        L.extend(["", "## " + t, ""])

    def P(*a):
        L.append("- " + " ".join(str(v) for v in a))

    FF = ["A", "C", "Y", "D", "D32", "Dbit"]
    bw = lambda c, aes, tw="8", cache="warm": m(b[(c, aes, tw, cache)])
    xw = lambda c, tw="8": m(x[(c, tw)])
    pw = lambda c, tw="8": m(p[(c, tw)])

    H("표 7 (µs, -O2, AES-128, FF1 트윅 8, ctr·gcm 트윅 0, 보드 warm)")
    L.append("| 구성 | x86 | Pi | 보드 hw | 보드 sw |")
    L.append("|---|---|---|---|---|")
    for c in FF:
        L.append("| %s | %.2f | %.1f | %.1f | %.1f |" % (c, xw(c), pw(c), bw(c, "hw"), bw(c, "sw")))
    L.append("| ctr | %.2f | %.1f | %.2f | %.1f |" % (xw("ctr", "0"), pw("ctr", "0"), bw("ctr", "hw", "0"), bw("ctr", "sw", "0")))
    gcmhw = m(e[("gcm", "hwgcm", "0", "warm")])
    L.append("| gcm | %.1f | %.1f | %.1f / %.2f (EXT) | %.1f |" % (xw("gcm", "0"), pw("gcm", "0"), bw("gcm", "hw", "0"), gcmhw, bw("gcm", "sw", "0")))
    # 실행 간 SD / 평균 (표 7 행만)
    def sdmax(t, keys, sdcol):
        return max(float(t[k][sdcol]) / float(t[k]["mean_us"]) for k in keys) * 100
    hk = [(c, "8") for c in FF] + [("ctr", "0"), ("gcm", "0")]
    bk = [(c, a, "8", "warm") for c in FF for a in ("hw", "sw")] + [(c, a, "0", "warm") for c in ("ctr", "gcm") for a in ("hw", "sw")]
    P("실행 간 SD/평균 최대: x86 %.2f %%, Pi %.3f %%, 보드 %.2f %% (EXT gcm hwgcm %.3f %%)" % (
        sdmax(x, hk, "sd_between_reps_us"), sdmax(p, hk, "sd_between_reps_us"), sdmax(b, bk, "sd_between_runs_us"),
        100 * float(e[("gcm", "hwgcm", "0", "warm")]["sd_between_runs_us"]) / gcmhw))
    worst = max(bk, key=lambda k: float(b[k]["sd_between_runs_us"]) / float(b[k]["mean_us"]))
    P("보드 SD/평균 최대 항목:", worst)

    H("V-C 첫 문단")
    for aes in ("hw", "sw"):
        P("보드 %s: Dbit %.2f, Y/Dbit %.2f, C/Dbit %.2f, A/Dbit %.2f" % (aes, bw("Dbit", aes), bw("Y", aes) / bw("Dbit", aes),
                                                                    bw("C", aes) / bw("Dbit", aes), bw("A", aes) / bw("Dbit", aes)))
    P("x86 Y/Dbit %.3f, Pi Y/Dbit %.3f" % (xw("Y") / xw("Dbit"), pw("Y") / pw("Dbit")))
    P("보드 hw D/D32 %.2f, sw D/D32 %.2f" % (bw("D", "hw") / bw("D32", "hw"), bw("D", "sw") / bw("D32", "sw")))

    H("표 8 (보드, -O2, hw, 트윅 8; 사이클·p99.9 는 warm, 최댓값은 cold 의 최댓값)")
    cs = {}
    for r in csv.DictReader(open(os.path.join(NS3, "results_samv71/code_size_intfix_20261210/code_size.csv"))):
        if r["opt"] == "O2" and r["key"] == "128":
            cs[(r["cfg"], r["aes"])] = (int(r["text_minus_none"]), int(r["data_minus_none"]) + int(r["bss_minus_none"]))
    L.append("| 구성 | 평균 사이클 | p99.9 | 최댓값(cold) | 코드 | 정적 RAM | 스택 |")
    L.append("|---|---|---|---|---|---|---|")
    for c in FF:
        rw, rc = b[(c, "hw", "8", "warm")], b[(c, "hw", "8", "cold")]
        L.append("| %s | %s | %.1f | %.1f | %s | %s | %s |" % (c, format(round(float(rw["mean_cyc"])), ","), float(rw["p999_us"]),
                                                       float(rc["max_us"]), format(cs[(c, "hw")][0], ","), format(cs[(c, "hw")][1], ","), rw["stack_B"]))
    P("고정폭 p99.9/평균 최대: %.3f" % max(float(b[(c, "hw", "8", "warm")]["p999_us"]) / bw(c, "hw") for c in ("D", "D32", "Dbit")))
    gmp_hw = [cs[(c, "hw")][0] for c in ("A", "C", "Y")]
    fix_hw = [cs[(c, "hw")][0] for c in ("D", "D32", "Dbit")]
    gmp_sw = [cs[(c, "sw")][0] for c in ("A", "C", "Y")]
    fix_sw = [cs[(c, "sw")][0] for c in ("D", "D32", "Dbit")]
    P("코드 hw: GMP %s B, 고정폭 %s B, 배수 %.1f–%.1f" % (gmp_hw, fix_hw, min(gmp_hw) / max(fix_hw), max(gmp_hw) / min(fix_hw)))
    P("코드 sw: GMP %s B, 고정폭 %s B" % (gmp_sw, fix_sw))
    P("스택 sw:", {c: b[(c, "sw", "8", "warm")]["stack_B"] for c in FF})
    P("-Os warm 트윅 8 hw: Dbit %.2f, Y %.2f, D %.2f, D32 %.2f; sw: Dbit %.2f, Y %.2f" % (
        m(bs[("Dbit", "hw", "8", "warm")]), m(bs[("Y", "hw", "8", "warm")]), m(bs[("D", "hw", "8", "warm")]), m(bs[("D32", "hw", "8", "warm")]),
        m(bs[("Dbit", "sw", "8", "warm")]), m(bs[("Y", "sw", "8", "warm")])))

    H("표 9 와 V-C 점유율 (120 B, 1 Mbps → %.2f pkt/s)" % RATE_1M)
    en = {(r["cfg"], r["aes"]): r for r in csv.DictReader(open(os.path.join(NS3, "results_samv71/energy_20261212/summary.csv")))}
    rows = [("A", "hw", bw("A", "hw")), ("C", "hw", bw("C", "hw")), ("Y", "hw", bw("Y", "hw")), ("D", "hw", bw("D", "hw")),
            ("D32", "hw", bw("D32", "hw")), ("Dbit", "hw", bw("Dbit", "hw")), ("Dbit", "sw", bw("Dbit", "sw")),
            ("ctr", "hw", bw("ctr", "hw", "0")), ("gcm", "hwgcm", gcmhw)]
    L.append("| 구성 | t µs | 최대 pkt/s | 1 Mbps | 10 Mbps | 100 Mbps | 최대 링크 Mbps | E µJ |")
    L.append("|---|---|---|---|---|---|---|---|")
    for c, aes, t in rows:
        u = RATE_1M * t * 1e-4
        E = en.get((c, aes))
        L.append("| %s %s | %.2f | %s | %.2f%% | %.1f%% | %.1f%% | %.1f | %s |" % (
            c, aes, t, format(round(1e6 / t), ","), u, 10 * u, 100 * u, 8 * L_PKT / t, ("%.3f" % float(E["E_uJ"])) if E else "–"))
    P("합성 트래픽 %.3f pkt/s: A hw %.3f %%, A sw %.3f %%" % (SYN_PKTS / SYN_SECS, SYN_PKTS / SYN_SECS * bw("A", "hw") * 1e-4,
                                                         SYN_PKTS / SYN_SECS * bw("A", "sw") * 1e-4))

    H("에너지 문단")
    ff = [r for (c, a), r in en.items() if c in ("A", "Y", "D", "D32", "Dbit")]
    ctrs = [en[("ctr", "hw")], en[("ctr", "sw")]]
    P("전류 FF1+CTR: %.1f–%.1f mA; GCM 주변장치 %.1f mA, E %.3f µJ" % (min(float(r["I_mA"]) for r in ff + ctrs), max(float(r["I_mA"]) for r in ff + ctrs),
                                                                float(en[("gcm", "hwgcm")]["I_mA"]), float(en[("gcm", "hwgcm")]["E_uJ"])))
    d = [float(r["t_loop_us"]) / float(r["t_pkt_us"]) - 1 for r in ff]
    P("LOOP/t_pkt − 1 (FF1): %+.1f … %+.1f %%" % (100 * min(d), 100 * max(d)))
    P("모든 FF1 구성보다 GCM 주변장치 E 가 작은가:", all(float(en[("gcm", "hwgcm")]["E_uJ"]) < float(r["E_uJ"]) for r in ff))

    H("AES-CTR·GCM 대비 (V-C)")
    P("보드 hw ctr %.2f 대 Dbit %.2f → %.2f배" % (bw("ctr", "hw", "0"), bw("Dbit", "hw"), bw("Dbit", "hw") / bw("ctr", "hw", "0")))
    P("x86 ctr %.2f 대 Dbit %.2f, Pi ctr %.2f 대 Dbit %.2f" % (xw("ctr", "0"), xw("Dbit"), pw("ctr", "0"), pw("Dbit")))
    P("보드 gcm sw %.1f 대 hwgcm %.2f → %.0f배; hwgcm 이 모든 FF1 보다 빠른가: %s" % (
        bw("gcm", "sw", "0"), gcmhw, bw("gcm", "sw", "0") / gcmhw, all(gcmhw < bw(c, "hw") for c in FF)))

    H("WCET (k_max = %d, 호출당 최댓값 = warm·cold 최댓값 중 큰 값)" % KMAX)
    for c, aes in (("A", "hw"), ("Dbit", "hw"), ("Dbit", "sw"), ("A", "sw")):
        mx = max(float(b[(c, aes, "8", k)]["max_us"]) for k in ("warm", "cold"))
        P("%s %s: 최댓값 %.2f → %.1f µs" % (c, aes, mx, KMAX * mx))

    H("표 조회 (N = %d)" % TAB_N)
    P("보드 Dbit hw × N = %.2f ms" % (TAB_N * bw("Dbit", "hw") * 1e-3))

    H("CMAC 120 B (EXT, 10 run, 같은 펌웨어; Dbit 도 EXT 값)")
    for aes in ("hw", "sw"):
        cm = m(e[("cmac120", aes, "0", "warm")])
        db = m(e[("Dbit", aes, "8", "warm")])
        P("%s: CMAC %.2f, Dbit %.2f, 합 %.2f µs, 1 Mbps U %.2f %%" % (aes, cm, db, cm + db, RATE_1M * (cm + db) * 1e-4))

    H("카운터 은닉 확장 (WIDE, 30 run; x86·Pi Dbit64 캠페인)")
    for aes in ("hw", "sw"):
        d27 = m(w[("Dbit", aes, "8", "warm")])
        L.append("- %s: Dbit(27) %.2f; " % (aes, d27) + "; ".join(
            "n%d tw8 %.2f (%+.1f %%), tw4 %s" % (n, m(w[("Dbit64_n%d" % n, aes, "8", "warm")]), 100 * (m(w[("Dbit64_n%d" % n, aes, "8", "warm")]) / d27 - 1),
                                              ("%.2f (%+.1f %% vs tw8)" % (m(w[("Dbit64_n%d" % n, aes, "4", "warm")]),
                                                                           100 * (m(w[("Dbit64_n%d" % n, aes, "4", "warm")]) / m(w[("Dbit64_n%d" % n, aes, "8", "warm")]) - 1)))
                                              if ("Dbit64_n%d" % n, aes, "4", "warm") in w else "—") for n in (41, 57)))
    for name, base in (("x86", X86), ("Pi", PI)):
        v = [float(r["mean_us"]) for r in csv.DictReader(open(os.path.join(base, "dbit64/summary.csv"))) if r["mode"] == "Dbit64" and r["tw"] == "8"]
        best = collections.defaultdict(dict)
        for r in csv.DictReader(open(os.path.join(base, "dbit64/summary.csv"))):
            if r["tw"] == "8":
                best[r["n"]][r["mode"]] = float(r["mean_us"])
        allbest = all(min(d_, key=d_.get) in ("Dbit64", "Dbit") for d_ in best.values())
        P("%s Dbit64 트윅 8: %.3f–%.3f µs (%d 점), 모든 점에서 비트 묶음이 가장 빠름: %s" % (name, min(v), max(v), len(v), allbest))

    H("표 10 과 요인 분석 (트윅 8)")
    plats = (("x86", xw), ("Pi", pw), ("보드 hw", lambda c: bw(c, "hw")), ("보드 sw", lambda c: bw(c, "sw")))
    L.append("| 구성 | " + " | ".join(n for n, _ in plats) + " |")
    L.append("|---|---|---|---|---|")
    for c in ("A", "B", "C", "D"):
        L.append("| %s | " % c + " | ".join(("%.2f" if n == "x86" else "%.1f") % f(c) for n, f in plats) + " |")
    L.append("| 정수 표현의 몫 | " + " | ".join("%.0f%%" % (100 * share_int(f("A"), f("B"), f("C"), f("D"))) for _, f in plats) + " |")
    for n, f in plats:
        P("%s: A/C %.3f, B/D %.3f, A/B %.2f, C/D %.2f, A/D %.2f" % (n, f("A") / f("C"), f("B") / f("D"), f("A") / f("B"), f("C") / f("D"), f("A") / f("D")))

    H("AES 호출 10회의 시간 (보드)")
    for aes in ("sw", "hw"):
        ctr10 = 10 * bw("ctr", aes, "0") / 8
        bd = bw("B", aes) - bw("D", aes)
        db = bw("Dbit", aes)
        P("%s: CTR 기준 %.2f, B−D %.2f → %.1f–%.1f µs, Dbit %.2f 의 %.0f–%.0f %%" % (aes, ctr10, bd, min(ctr10, bd), max(ctr10, bd), db,
                                                                             100 * min(ctr10, bd) / db, 100 * max(ctr10, bd) / db))

    H("AES-256 (보드 EXT, 10 run, 트윅 8, warm)")
    for aes in ("sw256", "hw256"):
        g = lambda c: m(e[(c, aes, "8", "warm")])
        P("%s: Dbit %.2f, Y %.2f, Y/Dbit %.2f, D %.2f, Y/D %.2f, A/C %.3f, B/D %.3f" % (aes, g("Dbit"), g("Y"), g("Y") / g("Dbit"), g("D"), g("Y") / g("D"),
                                                                                     g("A") / g("C"), g("B") / g("D")))
    P("AES-128 (EXT) sw: A/C %.3f, B/D %.3f" % (m(e[("A", "sw", "8", "warm")]) / m(e[("C", "sw", "8", "warm")]), m(e[("B", "sw", "8", "warm")]) / m(e[("D", "sw", "8", "warm")])))

    H("Yang et al. 비교 (V-D)")
    P("Y/D: x86 %.3f (%.3f 대 %.3f), Pi %.3f (%.2f 대 %.2f), 보드 hw %.3f (%.2f 대 %.2f), sw %.3f (%.2f 대 %.2f)" % (
        xw("Y") / xw("D"), xw("D"), xw("Y"), pw("Y") / pw("D"), pw("D"), pw("Y"), bw("Y", "hw") / bw("D", "hw"), bw("D", "hw"), bw("Y", "hw"),
        bw("Y", "sw") / bw("D", "sw"), bw("D", "sw"), bw("Y", "sw")))
    P("보드 hw 분해: Y→D32 %.2f배 (%.2f → %.2f), D32→Dbit %.2f배 (→ %.2f), 곱 %.2f" % (
        bw("Y", "hw") / bw("D32", "hw"), bw("Y", "hw"), bw("D32", "hw"), bw("D32", "hw") / bw("Dbit", "hw"), bw("Dbit", "hw"), bw("Y", "hw") / bw("Dbit", "hw")))
    P("보드 sw 분해: Y→D32 %.2f배, D32→Dbit %.2f배" % (bw("Y", "sw") / bw("D32", "sw"), bw("D32", "sw") / bw("Dbit", "sw")))
    for n in (41, 57):
        for aes in ("hw", "sw"):
            g = lambda c: m(w[("%s_n%d" % (c, n), aes, "8", "warm")]) if ("%s_n%d" % (c, n), aes, "8", "warm") in w else None
            parts = ["%s %.2f" % (c, g(c)) for c in ("D32", "D", "Y", "A") if g(c)]
            extra = (", Y/D32 %.2f" % (g("Y") / g("D32"))) if g("D32") else ""
            P("WIDE n%d %s: %s, Y/D %.2f%s" % (n, aes, ", ".join(parts), g("Y") / g("D"), extra))
    P("n27 hw Y/D32 %.2f, sw Y/D32 %.2f" % (bw("Y", "hw") / bw("D32", "hw"), bw("Y", "sw") / bw("D32", "sw")))

    H("스윕 (트윅 8, AES-128, -O2)")
    for name, base in (("x86", X86), ("Pi", PI)):
        t = collections.defaultdict(dict)
        for r in csv.DictReader(open(os.path.join(base, "sweep/summary.csv"))):
            if r["part"] == "sweep" and r["tw"] == "8" and r["keybits"] == "128":
                t[(int(r["radix"]), int(r["n"]))][r["mode"]] = float(r["mean_us"])
        dp = [k for k in t if "D" in t[k]]
        yd = [t[k]["Y"] / t[k]["D"] for k in dp]
        best = collections.Counter(min(t[k], key=t[k].get) for k in t)
        yb = sorted(k for k in t if min(t[k], key=t[k].get) == "Y")
        P("%s: 점 %d, D 점 %d, Y<D %d, Y/D %.3f–%.3f (중앙 %.3f), 가장 빠름 %s, Y 가 가장 빠른 점 %s (모두 D 밖: %s)" % (
            name, len(t), len(dp), sum(1 for v in yd if v < 1), min(yd), max(yd), st.median(yd), dict(best), yb, all("D" not in t[k] for k in yb)))
        rx = sorted({k[0] for k in t})
        P("%s 기수 %d 개: %s" % (name, len(rx), rx))

    H("빌드 간 차이 (보드, -O2·-Os, warm, FF1 트윅 8, ctr·gcm 트윅 0; 같은 코드의 빌드끼리)")
    builds = {"11-10": board(os.path.join(FW, "campaign_20261110/summary.csv")), "11-20": board(os.path.join(FW, "ext_20261120/summary.csv")),
              "12-05": board(os.path.join(FW, "cmac_20261205/summary.csv")), "12-06(abold)": board(os.path.join(BRD, "abold_O2/summary.csv")),
              "12-10": b}
    builds_os = {"11-10": board(os.path.join(FW, "campaign_20261110/summary.csv"), "-Os"), "11-20": board(os.path.join(FW, "ext_20261120/summary.csv"), "-Os"),
                 "12-10": bs}
    for lab, bb, cfgs in (("-O2", builds, ("A", "C", "Y", "ctr", "gcm")), ("-Os", builds_os, ("A", "C", "Y", "ctr", "gcm"))):
        for c in cfgs:
            for aes in ("hw", "sw"):
                tw = "0" if c in ("ctr", "gcm") else "8"
                v = {k: m(t[(c, aes, tw, "warm")]) for k, t in bb.items() if (c, aes, tw, "warm") in t}
                P("%s %s %s: %s → 최대/최소 %.3f" % (lab, c, aes, ", ".join("%s %.2f" % kv for kv in v.items()), max(v.values()) / min(v.values())))
    # 반쪽 정수화 이전 코드의 고정폭 경로(Dbit 는 12-07 코드가 11-10 … 12-06 빌드에서 같음)
    v = {k: m(t[("Dbit", a, "8", "warm")]) for k, t in builds.items() if k != "12-10" for a in ("hw",) if ("Dbit", a, "8", "warm") in t}
    P("Dbit hw (12-10 전 빌드들, 같은 코드): %s → 최대/최소 %.3f" % (v, max(v.values()) / min(v.values())))

    # ---- 2026-12-18 추가: 아래 세 절은 위의 값을 바꾸지 않고 덧붙인다 ----
    H("정수 표현의 몫 나누기 (V-D; C→Y 는 반쪽을 라운드마다 변환하지 않는 몫, Y→D 는 GMP 를 고정폭 산술로 바꾼 몫)")
    for n_, f in plats:
        t = math.log(f("C") / f("D"))
        P("%s: ln(C/Y)/ln(C/D) = %.1f %%, ln(Y/D)/ln(C/D) = %.1f %%" % (n_, 100 * math.log(f("C") / f("Y")) / t, 100 * math.log(f("Y") / f("D")) / t))

    H("Yang 재구현의 청크 계산 몫 (V-D; Yk = 청크 크기와 거듭제곱을 세션에서 한 번 계산, 출력은 Y 와 같음; 같은 빌드 안의 비)")
    yk = board(os.path.join(FW, "yk_20261218/summary.csv"))
    ykw = lambda c, aes: m(yk[(c, aes, "8", "warm")])
    for aes in ("hw", "sw"):
        P("보드 %s r2n27 (YK 빌드 3회): Y %.2f, Yk %.2f (%+.1f %%), D %.2f → Y/D %.3f, Yk/D %.3f" % (
            aes, ykw("Y_r2n27", aes), ykw("Yk_r2n27", aes), 100 * (ykw("Yk_r2n27", aes) / ykw("Y_r2n27", aes) - 1), ykw("D_r2n27", aes),
            ykw("Y_r2n27", aes) / ykw("D_r2n27", aes), ykw("Yk_r2n27", aes) / ykw("D_r2n27", aes)))
        r2 = [(n_, ykw("Yk_r2n%d" % n_, aes) - ykw("Y_r2n%d" % n_, aes)) for n_ in (20, 27, 32, 41, 48, 57, 64, 80, 96, 112)]
        P("보드 %s 기수 2 (n ≤ 112) Yk − Y: %.2f … %.2f µs" % (aes, min(v for _, v in r2), max(v for _, v in r2)))
        P("보드 %s r2n112: Yk/D %.3f, Y/D %.3f" % (aes, ykw("Yk_r2n112", aes) / ykw("D_r2n112", aes), ykw("Y_r2n112", aes) / ykw("D_r2n112", aes)))
    x30 = collections.defaultdict(list)
    for r in csv.DictReader(open(os.path.join(NS3, "results/ff1c_x86_yk_20261218/main27_30rep.csv"))):
        x30[r["mode"]].append(float(r["mean_us"]))
    xm = {k: st.mean(v) for k, v in x30.items()}
    P("x86 r2n27 (30회): Y %.3f, Yk %.3f (%+.2f %%), D %.3f" % (xm["Y"], xm["Yk"], 100 * (xm["Yk"] / xm["Y"] - 1), xm["D"]))
    for n_, f in plats[2:]:
        aes = "hw" if "hw" in n_ else "sw"
        k = ykw("Yk_r2n27", aes) / ykw("Y_r2n27", aes)
        P("%s: 표 7 의 Y/Dbit %.2f 에 같은 빌드의 Yk/Y %.3f 를 곱하면 %.2f (빌드를 섞은 어림)" % (n_, f("Y") / f("Dbit"), k, k * f("Y") / f("Dbit")))

    H("빌드 간 차이 2 (12-15 GRID, 12-18 YK 빌드 포함; -O2, warm, 트윅 8)")
    grid = board(os.path.join(FW, "grid_20261215/summary.csv"))
    w10 = w
    same = {  # 같은 소스 코드(12-10 이후)의 고정폭 경로: (빌드 이름, 표, 키 이름 규칙)
        27: [("12-10", b, "%s"), ("GRID", grid, "%s_r2n27"), ("YK", yk, "%s_r2n27")],
        41: [("12-10 WIDE", w10, "%s_n41"), ("GRID", grid, "%s_r2n41"), ("YK", yk, "%s_r2n41")],
        57: [("12-10 WIDE", w10, "%s_n57"), ("GRID", grid, "%s_r2n57"), ("YK", yk, "%s_r2n57")]}
    worst = (0, None)
    for n_, lst in same.items():
        for c in ("D", "D32", "Dbit", "Dbit64"):
            for aes in ("hw", "sw"):
                v = {lab: m(t[(pat % c, aes, "8", "warm")]) for lab, t, pat in lst if (pat % c, aes, "8", "warm") in t}
                if len(v) >= 2:
                    r = max(v.values()) / min(v.values())
                    if r > worst[0]:
                        worst = (r, (c, n_, aes, v))
    P("고정폭 경로(12-10 이후 같은 코드) 빌드 간 최대/최소 최대: %.3f %s" % worst)
    for n_, lst in same.items():
        for aes in ("hw", "sw"):
            v = {lab: m(t[(pat % "Y", aes, "8", "warm")]) for lab, t, pat in lst if (pat % "Y", aes, "8", "warm") in t}
            P("Y n%d %s: %s → 최대/최소 %.3f" % (n_, aes, ", ".join("%s %.2f" % kv for kv in v.items()), max(v.values()) / min(v.values())))
    for aes in ("hw", "sw"):
        mv = []
        for (cfg, a, tw, cache), r in grid.items():
            if a == aes and tw == "8" and cache == "warm" and cfg.startswith("Y_") and (cfg, a, tw, cache) in yk:
                mv.append((m(yk[(cfg, a, tw, cache)]) / m(r) - 1, cfg))
        P("스윕 점의 Y, GRID → YK %s: %+.1f … %+.1f %% (가장 큰 점 %s)" % (aes, 100 * min(mv)[0], 100 * max(mv)[0], max(mv)[1]))

    # ---- 2026-12-18 추가: 논문 값의 근거 계산 ----
    H("논문 값의 근거 (2026-12-18 추가)")
    xr = {(r["opt"], r["mode"], r["tw"]): float(r["mean_us"]) for r in csv.DictReader(open(os.path.join(NS3, "results/ff1c_x86_intfix2_20261210/main/summary.csv")))}
    pr = {(r["opt"], r["mode"], r["tw"]): float(r["mean_us"]) for r in csv.DictReader(open(os.path.join(NS3, "results/ff1c_pi_intfix2_20261212/main/summary.csv")))}
    P("V-A3 타이머 비용의 상한(conv 모드 시간 / 비트 묶음 경로 시간, -O2, 트윅 8): x86 %.4f/%.4f = %.2f %%, Pi %.4f/%.4f = %.2f %%"
      % (xr[("O2", "conv", "0")], xr[("O2", "Dbit", "8")], 100 * xr[("O2", "conv", "0")] / xr[("O2", "Dbit", "8")],
         pr[("O2", "conv", "0")], pr[("O2", "Dbit", "8")], 100 * pr[("O2", "conv", "0")] / pr[("O2", "Dbit", "8")]))
    rate = 1e6 / (8 * 120)
    n10 = rate * 10 * 365.25 * 86400
    P("IV-E 1 Mbps 최대 패킷률(120 B)로 10년: %.3e 건 = 2^%.2f" % (n10, math.log2(n10)))
    Re, h, c = 6371.0, 550.0, 299792.458
    for el in (80, 15):
        e = math.radians(el)
        sl = math.sqrt((Re + h) ** 2 - (Re * math.cos(e)) ** 2) - Re * math.sin(e)
        P("V-C 고도각 %d°: 경사 거리 %.1f km, 편도 지연 %.4f ms (Re 6371 km, 고도 550 km)" % (el, sl, sl / c * 1e3))

    open(os.path.join(HERE, "numbers.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
