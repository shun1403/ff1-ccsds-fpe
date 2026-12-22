#!/usr/bin/env python3
"""compute_cyclewalk_bound.py — 심사 R1-M2 · R2-C6e: cycle-walking 의 확률 한계와 상한 정책 (2026-11-23). 새 측정 없음.

    python3 compute_cyclewalk_bound.py   → bound.csv, summary.md

설정 (논문 V-B1): 도메인 D = 2^27, 제외 집합 E = APID ∈ {0, 2047} 인 점 = 2·2^16 = 2^17 개, 유효 입력 V = D − E = 2046·2^16.
유효 입력 x 에서 y1 = F(x), y_{j+1} = F(y_j) 를 y_j ∉ E 가 될 때까지 반복한다. 호출 수 K.

무작위 순열 모형: F 가 D 위의 무작위 순열이면, 유효 x 에서 시작한 걸음은 E 안의 서로 다른 점만 지나므로
  P(K > k) = P(y1, …, yk ∈ E) = ∏_{i=0}^{k−1} (E − i) / (D − i)          (k ≤ E 일 때, 정확한 값)
           ≤ (E/D)^k = 2^(−10k)
  E[K] = D / V = 2048/2046 (논문과 같음), 최악 K ≤ E + 1 = 2^17 + 1 (논문과 같음).
위 곱은 "x 의 상(y1)이 D 위에서 고르고, 이미 본 점을 다시 보지 않는다"는 조건부 계산이다. 정확히는 F(x) 는 D 위에서 고르게
분포하고, y_j ∈ E 일 때 F(y_j) 는 아직 쓰이지 않은 D − j 개 값 위에서 고르다. 그래서 i 번째 인자의 분모는 D − i 다.

실측과의 대조:
  - x86 키 12 개 × 유효 입력 전체 (results/review_v3/cyclewalk_keys/cw_keys.csv)
  - 보드 3 구성 × 유효 입력 전체 (results_samv71/fw_bench/sweeps_20261111.md: D sw 트윅 8, Dbit hw 트윅 0, Dbit hw 트윅 8)
상한 정책: 호출 수를 k_max 로 묶는다. 넘을 확률 p = P(K > k_max). 그때의 패킷은 버리고 사건을 기록하는 정책을 가정해
  패킷당 손실 확률 p, 최대 패킷률 R(1 Mbps, 162 B → 771.6 pkt/s) 에서 사건 사이 기대 시간 1/(R p) 를 적는다.
WCET 상한 = k_max × (호출당 최댓값). 호출당 최댓값은 보드 캠페인의 캐시 cold 최댓값을 쓴다(구성별, -O2, 트윅 8 B).

(2026-12-18) 입력과 출력 폴더를 환경 변수로 받는다. 주지 않으면 예전(2026-11-23)과 같다.
  PKT_BYTES=120  BOARD_SUMMARY=<보드 summary.csv>  OUT=<출력 폴더>
논문 값(120 B Space Packet, 2026-12-10 펌웨어)은 ../cyclewalk_bound_intfix_20261218/ 에 이 스크립트로 만들었다.
"""
import csv
import math
import os
from fractions import Fraction
from pathlib import Path

NS3 = Path(__file__).resolve().parent.parent.parent
HERE = Path(os.environ["OUT"]).resolve() if os.environ.get("OUT") else Path(__file__).resolve().parent
PKT_BYTES = int(os.environ.get("PKT_BYTES", "162"))
BOARD_SUMMARY = Path(os.environ.get("BOARD_SUMMARY", NS3 / "results_samv71/fw_bench/campaign_20261110/summary.csv")).resolve()
D, E = 2 ** 27, 2 ** 17
V = D - E
R = 1e6 / (PKT_BYTES * 8)
PASS_PKTS = 6000          # 논문 III-A: 5–10 분 패스, 0.1 s 간격 → 3000–6000 패킷


def p_more(k):
    p = Fraction(1)
    for i in range(k):
        p *= Fraction(E - i, D - i)
    return p


def observed():
    obs = []
    for r in csv.DictReader(open(NS3 / "results/review_v3/cyclewalk_keys/cw_keys.csv")):
        obs.append(dict(src=f"x86 key {r['key_name']}", n=int(r["valid_plaintexts"]),
                        c=[int(r["enc_calls_1"]), int(r["enc_calls_2"]), int(r["enc_calls_3"]), int(r["enc_calls_4plus"])]))
    # 보드 2^27 SWEEP (sweeps_20261111.md 의 표에서 옮김; 같은 파일을 아래에서 읽어 검증)
    txt = (NS3 / "results_samv71/fw_bench/sweeps_20261111.md").read_text()
    for line in txt.splitlines():
        if line.startswith("| D ") or line.startswith("| Dbit "):
            f = [x.strip() for x in line.strip("|").split("|")]
            c = [int(f[k].replace(",", "")) for k in (6, 7, 8, 9)]
            obs.append(dict(src=f"SAMV71 {f[0]} {f[1]} tw{f[2]}", n=sum(c), c=c, max_us=float(f[5].split()[0])))
    # 같은 순열을 두 번 세지 않는다: 보드 키는 NIST 예제 키 2B7E…(main.c)라 빈 트윅 보드 결과는 x86 nist_sample 과 같은 순열,
    # 보드 D sw tw8 과 Dbit hw tw8 은 같은 키·트윅이라 같은 순열. 순열 이름(perm)으로 묶는다.
    for o in obs:
        o["perm"] = {"SAMV71 Dbit hw tw0": "x86 key nist_sample", "SAMV71 Dbit hw tw8": "SAMV71 D sw tw8"}.get(o["src"], o["src"])
    return obs


def board_max_per_call():
    m = {}
    for r in csv.DictReader(open(BOARD_SUMMARY)):
        if r["opt"] == "-O2" and r["tw"] == "8" and r["cfg"] in ("D", "D32", "Dbit", "Y", "A"):
            key = (r["cfg"], r["aes"])
            m[key] = max(m.get(key, 0.0), float(r["max_us"]))      # warm·cold 중 큰 값
    return m


def main():
    L = ["# cycle-walking 확률 한계와 상한 정책 (심사 R1-M2, R2-C6e) — 계산과 기존 실측 대조", "",
         f"- 입력: 패킷 {PKT_BYTES} B (1 Mbps 최대 패킷률 {R:.1f} pkt/s), 보드 호출당 최댓값 `{BOARD_SUMMARY.relative_to(NS3)}`.",
         f"- D = 2^27, E = 2^17 (APID 0·2047), 유효 입력 V = 2046·2^16 = {V:,}. 무작위 순열 모형.",
         "- P(K > k) = ∏_{i<k} (E − i)/(D − i) ≤ 2^(−10k). E[K] = 2048/2046 ≈ 1.000978. 최악은 여전히 2^17 + 1 이지만 확률로 묶인다.", "",
         "## 1. 확률 한계", "",
         "| k | P(K > k) 정확 | 2^(−10k) | 1 Mbps 최대율에서 사건 사이 기대 시간 | 패스(6,000 패킷)당 확률 |", "|---|---|---|---|---|"]
    rows = []
    for k in range(1, 7):
        p = float(p_more(k))
        gap = 1 / (R * p)
        rows.append(dict(k=k, p_exact=p, p_bound=2.0 ** (-10 * k), mean_gap_s=gap, per_pass=-math.expm1(PASS_PKTS * math.log1p(-p))))
        g = (f"{gap:.2f} s" if gap < 120 else f"{gap / 3600:.1f} 시간" if gap < 86400 * 2 else
             f"{gap / 86400:.0f} 일" if gap < 86400 * 365 * 2 else f"{gap / (86400 * 365):,.0f} 년")
        L.append(f"| {k} | {p:.4e} | {2.0 ** (-10 * k):.4e} | {g} | {rows[-1]['per_pass']:.2e} |")
    with open(HERE / "bound.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        for r in rows:
            w.writerow({k: (f"{v:.6e}" if isinstance(v, float) else v) for k, v in r.items()})

    L += ["", "## 2. 실측 분포와 대조 (유효 입력 전체, 호출 수별 입력 개수)", "",
          "| 출처 | 입력 수 | 1 회 | 2 회 | 3 회 | 4 회 이상 | 관측 P(K>1) | 관측 P(K>2) |", "|---|---|---|---|---|---|---|---|"]
    obs = observed()
    tot = [0, 0, 0, 0]; ntot = 0; seen = {}
    for o in obs:
        n, c = o["n"], o["c"]
        assert n == V, (o["src"], n)
        if o["perm"] in seen:
            assert seen[o["perm"]] == c, (o["src"], "같은 순열인데 분포가 다름")
        else:
            seen[o["perm"]] = c
            tot = [a + b for a, b in zip(tot, c)]; ntot += n
        L.append(f"| {o['src']} | {n:,} | {c[0]:,} | {c[1]:,} | {c[2]:,} | {c[3]:,} | {(c[1] + c[2] + c[3]) / n:.4e} | {(c[2] + c[3]) / n:.4e} |")
    exp = [ntot * float(1 - p_more(1)), ntot * float(p_more(1) - p_more(2)), ntot * float(p_more(2) - p_more(3)), ntot * float(p_more(3))]
    L.append(f"| **합계 (서로 다른 순열 {len(seen)} 개)** | {ntot:,} | {tot[0]:,} | {tot[1]:,} | {tot[2]:,} | {tot[3]:,} | {(tot[1] + tot[2] + tot[3]) / ntot:.4e} | {(tot[2] + tot[3]) / ntot:.4e} |")
    L.append(f"| 모형 기대값 | {ntot:,} | {exp[0]:,.0f} | {exp[1]:,.0f} | {exp[2]:,.1f} | {exp[3]:.2f} | {float(p_more(1)):.4e} | {float(p_more(2)):.4e} |")
    L += ["", "보드는 NIST 예제 키 (2B7E…) 를 쓴다. 그래서 보드 Dbit 빈 트윅은 x86 nist_sample 과 같은 순열이고, 분포가 숫자까지 같다 (다른 기기·다른 구현에서 같은 결과).",
          "보드 D sw tw8 과 Dbit hw tw8 도 같은 키·트윅이라 같은 순열이다. 합계와 모형 기대값은 서로 다른 순열 13 개 (x86 키 12 개 + 보드 트윅 8 B) 로 셌다.",
          "4 회 이상은 모형 기대값과 같은 크기로 드물다 (논문: 키 하나에서 입력 하나가 4 회).", "",
          "## 3. 상한 k_max 와 WCET (보드, -O2, 트윅 8 B, 호출당 최댓값 = 캠페인 warm·cold 중 큰 최댓값)", "",
          "| 구성 | AES | 호출당 최댓값 µs | k_max = 3 | k_max = 4 | k_max = 5 |", "|---|---|---|---|---|---|"]
    names = {"A": "NIST FF1 (GMP)", "D": "uint64 path", "D32": "uint32 path", "Dbit": "bit-packed path (radix 2)", "Y": "Yang (GMP)"}
    bmax = board_max_per_call()
    for (cfg, aes), mx in sorted(bmax.items(), key=lambda kv: (kv[0][1], ["A", "Y", "D", "D32", "Dbit"].index(kv[0][0]))):
        L.append(f"| {names[cfg]} | {aes} | {mx:.2f} | {3 * mx:.1f} µs | {4 * mx:.1f} µs | {5 * mx:.1f} µs |")
    sw = [o for o in obs if o["src"].startswith("SAMV71")]
    # 2026-12-22 고침: 예전 문장은 "모두 위 k_max = 3 상한 안" 이라 했으나 D sw 는 위 표보다 크다.
    # 전수 최댓값은 반쪽 정수화 이전 펌웨어(sweeps_20261111) 의 것이고 위 표는 BOARD_SUMMARY 빌드의 호출당 최댓값이라 빌드가 다르다.
    cmp_ = []
    for o in sw:
        _, cfg, aes = o["src"].split()[:3]
        b3 = 3 * bmax[(cfg, aes)] if (cfg, aes) in bmax else None
        b4 = None if b3 is None else b3 / 3 * 4
        cmp_.append(f"{o['src']} {o['max_us']:.2f} µs" + ("" if b3 is None else (" (위 표 k_max = 3: %.1f µs %s, k_max = 4: %.1f µs %s)" % (b3, "안" if o["max_us"] <= b3 else "넘음", b4, "안" if o["max_us"] <= b4 else "넘음"))))
    L += ["", "보드 2^27 전수에서 cycle-walking 을 포함한 실측 최댓값: " + ", ".join(cmp_) +
          ". 모두 호출 3 회 이하에서 나왔다. 이 최댓값들은 반쪽 정수화 이전 펌웨어(results_samv71/fw_bench/sweeps_20261111.md)의 것이고, "
          "위 표는 다른 빌드의 호출당 최댓값이라 직접 비교할 수 없다(이전 빌드는 호출이 더 느렸다: uint64 경로는 반쪽을 라운드마다 변환했고, "
          "비트 묶음 경로는 평균 13.1 µs 였다). 그래서 k_max = 3 값을 넘는 것이 있지만, 논문이 쓰는 k_max = 4 값과 비교하면 모두 그 안이다.", "",
          "## 4. 정책 제안", "",
          "- 송신 쪽은 호출 수를 k_max 로 묶는다. k_max = 4 이면 넘을 확률이 패킷당 약 2^−40 ≈ 9.1e−13 이고, 1 Mbps 최대율로 쉬지 않고 보내도",
          "  사건 사이 기대 시간이 수십 년이다. WCET 는 k_max × 호출당 최댓값으로 정적으로 잡을 수 있다.",
          "- 넘으면 그 패킷을 보내지 않고 사건 카운터를 올린다(FDIR 보고). 지상은 SPP Packet Sequence Count 의 빈칸으로 손실을 안다.",
          "  보내 버리면 출력 APID 가 0 또는 2047 (유휴 패킷) 이라 수신 쪽이 잘못 해석하므로 보내면 안 된다.",
          "- 수신(지상)은 같은 걸음을 거꾸로 하므로 제약이 없다. 호출 수 공개는 [17] 모형에서 안전성을 해치지 않는다 (논문 V-B1).",
          "- 다른 선택지(트윅에 재시도 바이트를 넣어 다시 암호화 등)는 수신 쪽 규약이 바뀌므로 권하지 않는다.", ""]
    (HERE / "summary.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
