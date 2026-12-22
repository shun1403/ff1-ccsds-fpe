#!/usr/bin/env python3
"""label_attack_ctr_len.py — 카운터 은닉 설계(E57·E41)에서 평문 패킷 길이가 흐름을 다시 묶는지 (2026-12-06).

계획: results/label_attack_ctr_len/PLAN.md (실행 전 작성, sha256 은 PLAN.sha256). 이 스크립트는 계획 파일을 읽기만 한다.
label_attack_ctr.py 를 모듈로 불러 트래픽·암호화(P27·E57·E41·E41m)·공격자 AP/AT/AM·평가(evaluate)를 그대로 쓰고,
여기서는 다음만 더한다.
  - 길이 모형 L0–L3: 트래픽과 다른 난수열 random.Random(트래픽 시드 + 1000) 으로 (APID, ST, SST) 마다 고정 길이.
  - 공격자 ATL: AT 의 규칙을 같은 길이의 패킷끼리만 따로 적용 (전역 흐름 ("G", 유형) → 길이 칸마다 ("L<길이>", 유형)).
  - APL (P27 참고용) 은 계획대로 AP 와 같다고만 적는다 (따로 돌리지 않음).
AP·AT·AM 은 길이를 받지 않으므로 (시나리오, 시드, 설계)마다 한 번 계산해 L0–L3 행에 같은 값으로 적는다.
바이트코드 캐시는 쓰지 않는다.
  python3 label_attack_ctr_len.py   → results/label_attack_ctr_len/{len_runs.csv, summary.md}
L0 행이 results/label_attack_ctr/ctr_runs.csv 와 다르면 결과를 쓰지 않고 멈춘다.
"""
import sys
sys.dont_write_bytecode = True        # bench/review_v3/__pycache__ 를 건드리지 않는다

import collections
import csv
import hashlib
import importlib.util
import os
import random
import statistics as st
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
NS3 = os.path.abspath(os.path.join(HERE, "..", ".."))
OUT = os.path.join(NS3, "results", "label_attack_ctr_len")
REF = os.path.join(NS3, "results", "label_attack_ctr", "ctr_runs.csv")
PLAN = os.path.join(OUT, "PLAN.md")

_spec = importlib.util.spec_from_file_location("label_attack_ctr_lib", os.path.join(HERE, "label_attack_ctr.py"))
CT = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(CT)          # __main__ 이 아니므로 run() 은 돌지 않는다
LA = CT.LA

MODELS = ("L0", "L1", "L2", "L3")
L0_LEN = 128                          # L0: 모든 패킷 같은 길이 (값은 결과에 영향 없음)
VER_LEN = 26                          # (1,1)·(1,7): 6 + 14 + Request ID 4 + PEC 2
EVT_LEN = {1: 30, 2: 34, 3: 38, 4: 42}
NONPER_SC = ("S1_5APID", "S2_20APID")  # 판정에 쓰는 시나리오


def now():
    return subprocess.run(["date", "+%F %T %Z"], capture_output=True, text=True, check=True).stdout.strip()


# ---- 길이 모형 (PLAN.md "길이 모형") -------------------------------------------------------------
def length_table(model, seed, apids):
    """반환 {(APID, ST, SST): 패킷 전체 길이 B}. 트래픽 난수와 다른 random.Random(seed + 1000)."""
    tab = {}
    if model == "L0":
        for a in apids:
            for ty in LA.TYPES:
                tab[(a,) + ty] = L0_LEN
        return tab
    rng = random.Random(seed + 1000)
    if model == "L3":
        keys = [(a,) + ty for a in apids for ty in LA.TYPES]
        for k, v in zip(keys, rng.sample(range(26, 251), len(keys))):    # [26, 250], 서로 다르게
            tab[k] = v
        return tab
    hk = rng.sample(range(40, 201), len(apids))                          # [40, 200], APID 마다 서로 다르게
    off = rng.sample(range(0, 65), len(apids)) if model == "L2" else [0] * len(apids)   # L2: [0, 64], APID 마다 다르게
    for a, h, o in zip(apids, hk, off):
        tab[(a, 3, 25)] = h
        tab[(a, 1, 1)] = tab[(a, 1, 7)] = VER_LEN
        for s, base in EVT_LEN.items():
            tab[(a, 5, s)] = base + o
    return tab


def len_isolated(pk, lens):
    """(계획 밖 부수, 판정에 안 씀) 주기 아닌 참 흐름 가운데 그 길이 칸 패킷의 ≥ 95 % 가 그 흐름인 것의 수."""
    cls = collections.Counter(lens)
    flows = collections.defaultdict(list)
    for p, L in zip(pk, lens):
        flows[(p["apid"], p["st"], p["sst"])].append(L)
    return sum(1 for k, ls in flows.items()
               if LA.CLASS[k[1:]] != "HK" and len(ls) >= 0.95 * cls[ls[0]])


# ---- ATL: 길이 칸마다 AT 규칙 (PLAN.md "공격자") --------------------------------------------------
def attack_timing_len(obs, lens):
    by = collections.defaultdict(list)
    for o in obs:                                  # obs 는 도착 순 → 칸 안에서도 도착 순
        by[lens[o[0]]].append(o)
    clusters, hkp, glob = {}, {}, set()
    for L in sorted(by):
        cl, _, hp = CT.attack_timing(by[L])
        g = f"L{L}"
        glob.add(g)
        for i, (name, ty) in cl.items():
            clusters[i] = (g if name == "G" else f"{g}.{name}", ty)
        for name, P in hp.items():
            hkp[f"{g}.{name}"] = P
    lab = {cl: cl[1] for cl in set(clusters.values())}
    return clusters, lab, hkp, glob


def apid_map_len(obs, clusters, hkp, glob, documented, hk_table):
    """AT 의 apid_map_combs 와 같은 규칙. 건너뛰는 전역 흐름 이름만 "G" 대신 길이 칸 이름들."""
    if hk_table is not None:
        return LA.label_apids(obs, clusters, {}, {}, documented, hk_table, hkp)
    order = []
    for o in obs:
        ap = clusters[o[0]][0]
        if ap not in glob and ap not in order:
            order.append(ap)
    return {ap: documented[k % len(documented)] for k, ap in enumerate(order)}


# ---- 실행 ---------------------------------------------------------------------------------------
def finish(r):
    r["nonper_flows"] = r["flows_VER"] + r["flows_EVT"]
    r["nonper_svc_ok"] = r["svc_ok_VER"] + r["svc_ok_EVT"]
    return r


def run():
    rows = []
    examples = {}
    for tag, apids, mode in LA.SCEN:
        hk = LA.HK_TABLE if mode == "hk" else None
        for seed in range(1, 6):
            pk = CT.traffic(mode, seed, apids)
            tabs = {m: length_table(m, seed, apids) for m in MODELS}
            lens = {m: [tabs[m][(p["apid"], p["st"], p["sst"])] for p in pk] for m in MODELS}
            lex = {m: dict(length_model=m, len_classes=len(set(lens[m])), nonper_len_isolated=len_isolated(pk, lens[m]))
                   for m in MODELS}
            if tag == "S1_5APID" and seed == 1:
                examples = tabs
            base, atl = [], []
            # P27: 논문 설계 그대로 (label_attack_ctr.run 과 같은 순서)
            for tweak in (False, True):
                LA.encrypt(pk, tweak)
                obs = [(i, p["cuc"], p["seq"], p["mtc"], p["enc"]) for i, p in enumerate(pk)]
                method, cl, lab, apm = CT.attack_paper(obs, mode, tweak, apids)
                r = LA.evaluate(pk, cl, lab, apm)
                r.update(scenario=tag, seed=seed, design="P27", tweak="per-packet(seq)" if tweak else "empty",
                         attacker="AP", method=method, cw_steps=0, input_repeats=0)
                base.append(r)
            designs = [("E41", 41)] if mode == "nomtc" else [("E57", 57), ("E41m", 41)]
            for dname, n in designs:
                steps = CT.encrypt_wide(pk, n)
                reps = len(pk) - len({CT.pack(p, n, n == 57) for p in pk})
                obs = [(i, p["cuc"], p["seq_o"], p["mtc_o"], p["y"]) for i, p in enumerate(pk)]
                common = dict(scenario=tag, seed=seed, design=dname, tweak="empty", cw_steps=steps, input_repeats=reps)
                if dname != "E41m":
                    method, cl, lab, apm = CT.attack_paper(obs, mode, False, apids)
                    r = LA.evaluate(pk, cl, lab, apm); r.update(common, attacker="AP", method=method); base.append(r)
                else:
                    cl, lab, apm = CT.attack_mtc_global(obs, apids, hk)
                    r = LA.evaluate(pk, cl, lab, apm); r.update(common, attacker="AM", method="평문 MTC 전역 사슬"); base.append(r)
                cl, lab, hkp = CT.attack_timing(obs)
                apm = CT.apid_map_combs(obs, cl, hkp, apids, hk)
                r = LA.evaluate(pk, cl, lab, apm); r.update(common, attacker="AT", method="시각 빗살+간격"); base.append(r)
                for m in MODELS:
                    cl, lab, hkp, glob = attack_timing_len(obs, lens[m])
                    apm = apid_map_len(obs, cl, hkp, glob, apids, hk)
                    r = LA.evaluate(pk, cl, lab, apm)
                    r.update(common, attacker="ATL", method="길이 칸별 시각 빗살+간격", **lex[m])
                    atl.append(r)
            for m in MODELS:
                for r in base:
                    rows.append(finish(dict(r, **lex[m])))
                rows += [finish(r) for r in atl if r["length_model"] == m]
            print(f"[{now()}] {tag} seed {seed} 끝 (패킷 {len(pk)})", flush=True)
    order = {m: k for k, m in enumerate(MODELS)}
    rows.sort(key=lambda r: order[r["length_model"]])      # 안정 정렬: 길이 모형 안에서는 실행 순서
    return rows, examples


def fmt(v):
    return f"{v:.4f}" if isinstance(v, float) else v


KEYS = ["length_model"] + CT.KEYS + ["nonper_flows", "nonper_svc_ok", "len_classes", "nonper_len_isolated"]


def check_l0(rows):
    """L0 의 AP·AT·AM 행이 results/label_attack_ctr/ctr_runs.csv 와 모든 공통 열에서 같은가 (문자열 비교)."""
    ref = list(csv.DictReader(open(REF)))
    mine = {(r["scenario"], r["design"], r["tweak"], r["attacker"], str(r["seed"])): r
            for r in rows if r["length_model"] == "L0" and r["attacker"] != "ATL"}
    diff, seen = [], set()
    for o in ref:
        k = (o["scenario"], o["design"], o["tweak"], o["attacker"], o["seed"])
        seen.add(k)
        m = mine.get(k)
        if m is None:
            diff.append((k, ["(행 없음)"]))
            continue
        bad = [c for c in CT.KEYS if str(fmt(m[c])) != o[c]]
        if bad:
            diff.append((k, [f"{c}: {fmt(m[c])} ≠ {o[c]}" for c in bad]))
    extra = [k for k in mine if k not in seen]
    # ATL(L0) = AT(L0) 인가 (길이 칸이 하나뿐이므로 같아야 한다)
    metric = [c for c in CT.KEYS if c not in ("attacker", "method")]
    at = {(r["scenario"], r["design"], r["seed"]): r for r in rows if r["length_model"] == "L0" and r["attacker"] == "AT"}
    tl = {(r["scenario"], r["design"], r["seed"]): r for r in rows if r["length_model"] == "L0" and r["attacker"] == "ATL"}
    atl_diff = [k for k in at if k not in tl or any(fmt(at[k][c]) != fmt(tl[k][c]) for c in metric)]
    return len(ref), len(CT.KEYS), diff, extra, len(at), atl_diff


# ---- 요약 ---------------------------------------------------------------------------------------
def cell(rows, sc, L, de, tw="empty"):
    cand = {}
    for r in rows:
        if (r["scenario"], r["length_model"], r["design"], r["tweak"]) == (sc, L, de, tw):
            cand.setdefault(r["attacker"], []).append(r)
    return cand


def strongest(cand):
    at, rs = max(cand.items(), key=lambda kv: sum(r["svc_ok"] for r in kv[1]))
    top = sum(r["svc_ok"] for r in rs)
    ties = [a for a, x in cand.items() if sum(r["svc_ok"] for r in x) == top]
    return at, rs, ties


def agg(rs):
    S = lambda k: sum(r[k] for r in rs)
    M = lambda k: st.mean(r[k] for r in rs)
    return dict(svc=S("svc_ok"), flows=S("flows"), np_ok=S("nonper_svc_ok"), np=S("nonper_flows"),
                ver_ok=S("svc_ok_VER"), ver=S("flows_VER"), evt_ok=S("svc_ok_EVT"), evt=S("flows_EVT"),
                hk_ok=S("svc_ok_HK"), hk=S("flows_HK"), full=S("full_ok"), pkt=M("pkt_acc_svc"),
                apid_ok=S("apid_clusters_ok"), apids=S("apids"), bpf=S("base_prior_flows_ok"), bpp=M("base_prior_pkt_acc"),
                brf=S("base_random_flows_exp"), iso=S("nonper_len_isolated"), lcls=M("len_classes"))


def pct(a, b):
    return f"{a}/{b} ({a / b * 100:.1f} %)" if b else f"{a}/{b}"


def main_design(mode):
    return "E41" if mode == "nomtc" else "E57"


DEVIATIONS = [
    "아래는 계획이 정하지 않았거나 두 가지로 읽힐 수 있어 **실행 전에** 고른 것이다. 판정 기준과 길이 모형 자체는 바꾸지 않았다.",
    "",
    "1. **L2 오프셋을 APID 끼리 서로 다르게 뽑았다.**",
    "   - 계획 문구는 \"APID 마다 다른 오프셋([0, 64] B 에서 APID 마다 하나씩 뽑음)\" 이다. \"APID 마다 다른\" 을 글자 그대로 읽어 `random.sample(range(0, 65), APID 수)` 로 겹치지 않게 했다.",
    "   - HK 처럼 \"서로 다르게 한다\" 는 문구가 따로 있지는 않으므로, 겹침을 허용하는 읽기도 가능하다.",
    "2. **길이 값과 뽑는 순서.** 길이는 정수 바이트이고, 범위 양끝을 포함해 균등하게 뽑았다.",
    "   - L1·L2: `random.Random(시드 + 1000)` 에서 먼저 HK 길이를 시나리오의 APID 목록 순서로 `sample` 한다. L2 는 이어서 오프셋을 뽑는다. 그래서 같은 시드에서 L2 의 HK 길이는 L1 과 같다.",
    "   - L3: 새 `random.Random(시드 + 1000)` 에서, (APID 목록 순서 × 유형 순서 (3,25), (1,1), (1,7), (5,1)–(5,4)) 의 모든 튜플에 서로 다른 길이를 `sample` 로 준다. 트레이스에 나오지 않는 튜플도 포함한다.",
    "   - L0: 모든 패킷 128 B. 값은 결과에 영향이 없다.",
    "   - 계획대로 뽑았을 뿐 다른 겹침은 피하지 않았다. HK 길이 범위 [40, 200] 은 이벤트 길이(L1 30–42, L2 30–106)와 겹칠 수 있다. L2 에서는 서로 다른 APID·하위 유형의 이벤트 길이가 우연히 같을 수 있다.",
    "3. **AP·AT·AM 은 한 번만 계산했다.** 이 셋은 길이를 받지 않으므로 (시나리오, 시드, 설계)마다 한 번 계산해 L0–L3 행에 같은 값으로 적었다. 길이 모형마다 다시 돌려도 값은 같다.",
    "4. **ATL 의 흐름 이름과 APID 붙이기.**",
    "   - 길이 칸 ℓ 안의 빗살 흐름은 (\"Lℓ.C<k>\", (3,25)), 전역 흐름은 (\"Lℓ\", 유형) 이다.",
    "   - APID 붙이기는 AT 의 `apid_map_combs` 와 같은 규칙이다. 건너뛰는 이름만 \"G\" 대신 \"Lℓ\" 들이다.",
    "   - L0 에서는 길이 칸이 하나뿐이라 ATL 이 AT 와 같은 값을 내야 한다. 1절에서 확인했다.",
    "5. **ATL 을 돌린 설계.** AT 를 돌리던 설계(E57·E41·E41m)에만 돌렸다. P27 에는 계획대로 \"APL = AP\" 로만 적었다.",
    "   - ATL 은 CUC 시각과 길이만 쓴다. 그래서 P27 에 돌려도 같은 시나리오·길이 모형의 E57 ATL 과 같은 값이 나온다.",
    "6. **최강 공격과 주 지표.**",
    "   - 최강 공격은 서비스 라벨이 맞은 흐름(시드 합)이 가장 많은 공격자다. 같으면 앞선 공격자를 고른다. 순서는 AP 또는 AM, AT, ATL 이고, 기존 스크립트의 `max` 와 같다.",
    "   - 주 지표는 글자 그대로 그 최강 공격자가 맞힌 주기 아닌 흐름 수다.",
    "   - 최강이 아닌 공격자가 주기 아닌 흐름을 더 맞히는 경우가 있다. 기존 결과에서도 E57 S1 의 AP 가 1회뿐인 이벤트 흐름 5개를 맞혔다.",
    "   - 그래서 3절에 모든 공격자 가운데 최대값을 민감도로 함께 적고, 판정이 바뀌는지 적는다.",
    "7. **계획 밖 추가: \"길이로 떨어지는 주기 아닌 흐름\".** 판정에는 쓰지 않는다.",
    "   - 주기 아닌 참 흐름 가운데, 그 흐름의 길이 칸 패킷의 95 % 이상이 그 흐름인 것의 수다.",
    "   - 길이·시각 공격자가 흐름을 따로 떼어 낼 수 있는 대략의 상한이다(형식 증명 아님). ATL 의 고정된 이름 규칙이 놓치는 몫을 보이려고 넣었다.",
    "   - ATL 은 짝을 못 이룬 패킷을 모두 (5,1) 로 부른다. 그래서 (5,2)–(5,4) 흐름과, 길이가 갈라진 (1,1)·(1,7) 흐름(L3)은 떨어져 있어도 맞힐 수 없다.",
]


def summarize(rows, examples, chk, t0, t1):
    nref, ncol, diff, extra, n_at, atl_diff = chk
    plan_sha = hashlib.sha256(open(PLAN, "rb").read()).hexdigest()
    rec_sha = open(os.path.join(OUT, "PLAN.sha256")).read().split()[0]
    plan_mtime = subprocess.run(["date", "-r", PLAN, "+%F %T %Z"], capture_output=True, text=True, check=True).stdout.strip()
    L = ["# 카운터 은닉 설계의 패킷 길이 시험 — 결과", "",
         "## 0. 계획", "",
         "- 계획: [`PLAN.md`](PLAN.md). 길이 모형 L0–L3, 공격자 ATL·APL, 판정 기준을 이 파일에 먼저 적었다.",
         f"  - sha256 `{plan_sha}`. `PLAN.sha256` 에 적힌 값 `{rec_sha}` 과 {'같다' if plan_sha == rec_sha else '**다르다**'}.",
         f"  - `PLAN.md` 의 수정 시각은 {plan_mtime} 이다. 이 스크립트의 실행은 {t0} 에 시작해 {t1} 에 끝났다.",
         "  - 따라서 계획은 실행보다 먼저 쓰였다. 판정 기준은 실행 뒤 바꾸지 않았다.",
         "- 스크립트: `bench/review_v3/label_attack_ctr_len.py`.",
         "  - `label_attack_ctr.py` 를 모듈로 불러 트래픽·암호화·AP/AT/AM·`evaluate` 를 그대로 쓴다. 길이 모형과 ATL 만 더했다.",
         "- 원자료: `len_runs.csv`. 한 행이 (길이 모형, 시나리오, 설계, 트윅, 공격자, 시드) 하나다.", "",
         "## 1. L0 재현 확인", "",
         f"- L0 의 AP·AT·AM 행을 `results/label_attack_ctr/ctr_runs.csv` 의 {nref}개 행과 맞대어 보았다. 열 {ncol}개를 모두 문자열로 비교했다.",
         f"  - 결과: 다른 행 **{len(diff)}개**, 참조에 없는 행 {len(extra)}개.",
         f"- ATL(L0) 과 AT(L0) 도 맞대어 보았다. {n_at}개 (시나리오, 설계, 시드) 가운데 attacker·method 를 뺀 열이 다른 것은 **{len(atl_diff)}개** 다.",
         "  - L0 에서는 길이 칸이 하나뿐이므로 둘이 같아야 한다.", ""]
    # ---- 2. 결과 표
    L += ["## 2. 결과", "",
          "- 수치는 시드 5개의 합이다. 정확도와 길이 칸 수는 평균이다.",
          "- \"주기 아닌 흐름\" 은 요청 검증 (1,1)·(1,7) 과 이벤트 (5,1)–(5,4) 흐름이다. 흐름이 맞다는 것은 95 %/95 % 순도에 라벨까지 일치한다는 뜻이다(`evaluate`).",
          "- 최강 공격은 서비스 라벨 맞은 흐름이 가장 많은 공격자다. 공동 1위가 있으면 괄호에 적는다.",
          "- 넓힌 설계의 AP 행에서 \"APID 군집 맞음\" 은 의미가 없다. A2 가 거의 모든 패킷을 혼자인 군집으로 만들고, 공개 목록을 돌려 붙이다 우연히 맞은 수까지 세기 때문이다.",
          "- \"길이로 떨어짐\" 은 계획 밖의 부수 지표다(4절 7번). 판정에 쓰지 않는다.", "",
          "### 2.1 길이 표 예 (S1, 시드 1)", ""]
    ex = examples
    ap1 = sorted({k[0] for k in ex["L1"]})
    L.append("- L1 HK 길이: " + ", ".join(f"APID {a} → {ex['L1'][(a, 3, 25)]} B" for a in ap1)
             + ". 요청 검증은 26 B, 이벤트는 (5,1)–(5,4) 가 30/34/38/42 B 다.")
    L.append("- L2 이벤트 (5,1) 길이 (= 30 + 오프셋): " + ", ".join(f"APID {a} → {ex['L2'][(a, 5, 1)]} B" for a in ap1)
             + ". HK 길이는 L1 과 같다.")
    L.append("- L3 APID 100 의 길이: " + ", ".join(f"{ty} → {ex['L3'][(100,) + ty]} B" for ty in LA.TYPES)
             + ". 다른 APID 도 각각 서로 다른 길이를 받는다.")
    L.append("")
    # 2.2 주 설계 (E57 / S6 은 E41)
    L += ["### 2.2 카운터 은닉 설계 E57 (S6 은 E41) — 시나리오 × 길이 모형, 최강 공격", "",
          "| 시나리오 | 설계 | 길이 모형 | 최강 공격 | 서비스 맞은 흐름 | **주기 아닌 흐름 맞음** | 그중 요청 검증 / 이벤트 | HK 흐름 맞음 | 패킷 정확도 (서비스) | APID 군집 맞음 | 기준선: 모두 (3,25) 흐름 · 패킷 | 기준선: 무작위 흐름 기대 | 길이 칸 수 (평균) | 길이로 떨어지는 주기 아닌 흐름 (부수) |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for tag, _, mode in LA.SCEN:
        de = main_design(mode)
        for m in MODELS:
            cand = cell(rows, tag, m, de)
            at, rs, ties = strongest(cand)
            a = agg(rs)
            tie = f" ({'='.join(ties)} 공동)" if len(ties) > 1 else ""
            L.append(f"| {tag} | {de} | {m} | {at}{tie} | {a['svc']}/{a['flows']} | **{pct(a['np_ok'], a['np'])}** | "
                     f"{a['ver_ok']}/{a['ver']} / {a['evt_ok']}/{a['evt']} | {a['hk_ok']}/{a['hk']} | {a['pkt'] * 100:.2f} % | "
                     f"{a['apid_ok']}/{a['apids']} | {a['bpf']} · {a['bpp'] * 100:.1f} % | {a['brf']:.1f} | {a['lcls']:.1f} | {pct(a['iso'], a['np'])} |")
    L.append("")
    # 2.3 공격자별 (E57 / E41)
    L += ["### 2.3 E57 (S6 은 E41) — 공격자별", "",
          "AP 와 AT 는 길이를 쓰지 않으므로 L0–L3 에서 값이 같다. 그래서 한 번만 적는다.", "",
          "| 시나리오 | 공격자 | 길이 모형 | 서비스 맞은 흐름 | 주기 아닌 흐름 맞음 | 요청 검증 / 이벤트 | HK 흐름 맞음 | 패킷 정확도 (서비스) | APID 군집 맞음 |",
          "|---|---|---|---|---|---|---|---|---|"]
    for tag, _, mode in LA.SCEN:
        de = main_design(mode)
        for at, ms in (("AP", ("L0",)), ("AT", ("L0",)), ("ATL", MODELS)):
            for m in ms:
                a = agg(cell(rows, tag, m, de)[at])
                L.append(f"| {tag} | {at} | {'L0–L3' if at != 'ATL' else m} | {a['svc']}/{a['flows']} | {pct(a['np_ok'], a['np'])} | "
                         f"{a['ver_ok']}/{a['ver']} / {a['evt_ok']}/{a['evt']} | {a['hk_ok']}/{a['hk']} | {a['pkt'] * 100:.2f} % | {a['apid_ok']}/{a['apids']} |")
    L.append("")
    # 2.4 다른 설계 (P27, E41m)
    L += ["### 2.4 다른 설계 — P27 (논문 설계, L0–L3 모두 같음, APL = AP) 와 E41m (MTC 평문) 의 최강 공격", "",
          "| 시나리오 | 설계 | 트윅 | 길이 모형 | 최강 공격 | 서비스 맞은 흐름 | 주기 아닌 흐름 맞음 | HK 흐름 맞음 | 패킷 정확도 (서비스) | APID 군집 맞음 | 기준선: 모두 (3,25) 흐름 · 패킷 |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for tag, _, mode in LA.SCEN:
        for de, tw, ms in (("P27", "empty", ("L0",)), ("P27", "per-packet(seq)", ("L0",)), ("E41m", "empty", MODELS)):
            for m in ms:
                cand = cell(rows, tag, m, de, tw)
                if not cand:
                    continue
                at, rs, ties = strongest(cand)
                a = agg(rs)
                tie = f" ({'='.join(ties)} 공동)" if len(ties) > 1 else ""
                name = "AP (= APL)" if de == "P27" else at
                L.append(f"| {tag} | {de} | {tw} | {'L0–L3' if de == 'P27' else m} | {name}{tie} | {a['svc']}/{a['flows']} | "
                         f"{pct(a['np_ok'], a['np'])} | {a['hk_ok']}/{a['hk']} | {a['pkt'] * 100:.2f} % | {a['apid_ok']}/{a['apids']} | "
                         f"{a['bpf']} · {a['bpp'] * 100:.1f} % |")
    L.append("")
    # ---- 3. 판정
    L += ["## 3. 판정 (PLAN.md 의 기준을 글자 그대로 적용)", "",
          "- 기준은 계획에 있다. 주 지표는 L1, E57 설계, S1·S2 에서 최강 공격이 서비스 라벨을 맞힌 주기 아닌 흐름의 비율이다(시드 5개 합).",
          "  - S1·S2 모두 10 % 이하이면 \"효과 있음\".",
          "  - 하나라도 50 % 이상이면 \"효과 없음\".",
          "  - 그 사이이면 \"판정 보류\".", "",
          "| 시나리오 | 최강 공격 (L1, E57) | 주기 아닌 흐름 맞음 (주 지표) | 민감도: 모든 공격자 중 최대 | 참고: P27 (논문 설계) 최강 공격 |",
          "|---|---|---|---|---|"]
    fr, fr_max = [], []
    for sc in NONPER_SC:
        cand = cell(rows, sc, "L1", "E57")
        at, rs, ties = strongest(cand)
        a = agg(rs)
        best_np = max(((agg(x)["np_ok"], k) for k, x in cand.items()), key=lambda v: v[0])
        p27 = agg(strongest(cell(rows, sc, "L1", "P27"))[1])
        fr.append(a["np_ok"] / a["np"])
        fr_max.append(best_np[0] / a["np"])
        tie = f" ({'='.join(ties)} 공동)" if len(ties) > 1 else ""
        L.append(f"| {sc} | {at}{tie} | **{pct(a['np_ok'], a['np'])}** | {pct(best_np[0], a['np'])} ({best_np[1]}) | {pct(p27['np_ok'], p27['np'])} |")

    def rule(xs):
        if all(x <= 0.10 for x in xs):
            return "효과 있음"
        if any(x >= 0.50 for x in xs):
            return "효과 없음"
        return "판정 보류"
    v, v_max = rule(fr), rule(fr_max)
    L += ["", f"**판정: {v}.**", "",
          f"- 민감도: 최강 공격 대신 모든 공격자 중 최대값을 써도 판정은 \"{v_max}\" 이다. "
          + ("판정이 같다." if v == v_max else "**판정이 달라진다.**"),
          "- L2·L3 은 판정에 쓰지 않는다. \"어떤 길이 조건에서 효과가 사라지는가\" 를 보이려고 2.2절 표에 함께 실었다.",
          "  - 아래 \"실행 뒤 관찰\" 에 요약했다.", ""]
    L += ["## 4. 계획과 다른 점", ""] + DEVIATIONS + [""]
    with open(os.path.join(OUT, "summary.md"), "w") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L))
    return v


def main():
    t0 = now()
    rows, examples = run()
    chk = check_l0(rows)
    nref, ncol, diff, extra, n_at, atl_diff = chk
    print(f"L0 재현: 참조 {nref}행, 다른 행 {len(diff)}, 참조에 없는 행 {len(extra)}, ATL≠AT {len(atl_diff)}", flush=True)
    if diff or extra:
        for k, b in diff[:20]:
            print("  다름:", k, b[:5])
        for k in extra[:20]:
            print("  참조에 없음:", k)
        print("L0 이 재현되지 않아 결과를 쓰지 않고 멈춘다.", flush=True)
        sys.exit(2)
    with open(os.path.join(OUT, "len_runs.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=KEYS)
        w.writeheader()
        for r in rows:
            w.writerow({k: fmt(r[k]) for k in KEYS})
    t1 = now()
    summarize(rows, examples, chk, t0, t1)


if __name__ == "__main__":
    main()
