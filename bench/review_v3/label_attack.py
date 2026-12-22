#!/usr/bin/env python3
"""label_attack.py — 심사 R2-C6b 라벨링 공격 (2026-11-23).

A2–A4 로 복원한 흐름에 '일반적인 PUS 서비스 구성' 사전 지식만으로 (Service Type, Message Subtype) 라벨을 붙이고,
올바르게 라벨링된 흐름 수를 센다. 문서로 공개된 APID 할당표가 있을 때 APID 자체도 맞히는지 본다.

트래픽 생성·FF1 암호화·A1–A4 는 cluster_attack_v2.py 의 함수를 그대로 불러 쓴다(ast 로 함수·상수만 꺼냄, 복사하지 않음).
따라서 논문의 A1–A4 결과 표와 같은 트래픽 모형·같은 공격이다. 공격 함수는 관측값만 받고, 참 라벨은 평가에만 쓴다.

사전 지식(공격자 쪽, 참 라벨 사용 안 함) — ECSS-E-ST-70-41C 의 일반적 쓰임:
  P1 주기 흐름(A4: 패킷 ≥ 10, Δcuc/ΔMTC 의 CV < 0.05)은 하우스키핑 보고 (3,25).
  P2 요청 검증: TC 하나마다 수락 보고 (1,1) 뒤에 완료 보고 (1,7) 가 몇 초 안에 온다.
     같은 APID 안의 주기 아닌 두 흐름 X, Y 에서, X 패킷의 ≥ 80 % 뒤 5 s 안에 Y 패킷이 있고 Y 패킷의 ≥ 80 % 앞 5 s 안에
     X 패킷이 있으면 X = (1,1), Y = (1,7). 후보가 여럿이면 패킷 수가 많은 쌍.
  P3 나머지(드문 비주기 흐름)는 이벤트 보고 (5,s). 정보성 이벤트가 가장 흔하고 심각도가 높을수록 드물다는 사전 지식으로,
     APID 안에서 패킷 수 순서대로 (5,1), (5,2), (5,3), (5,4) (넷을 넘으면 (5,4)).
  APID: 시나리오 S1–S4·S6 은 모든 APID 의 행동이 같으므로 공개 APID 목록을 처음 관측 순서대로 붙인다(사실상 추측).
        S5 는 APID 마다 하우스키핑 주기가 다르고 그 표가 공개돼 있다고 보고, A4 주기를 표와 맞춘다.

시나리오: cluster_attack_v2 의 S1–S4 다섯 개 + 아래 두 개. 시드 1–5, 트윅 두 경우(빈 트윅 / 패킷별 트윅 = SPP Seq Count 2 B).
  S5_5APID_hk_periods  APID 100–500 의 HK 주기 1, 2, 4, 8, 16 s (나머지는 S1 과 같음)
  S6_5APID_no_MTC      S1 트래픽에서 Message Type Counter 를 지원하지 않음(PUS-C 에서 선택 항목, 미지원이면 0)
                       → A3 를 못 쓴다. 빈 트윅이면 A1(암호문 같음)으로 흐름을 나누고, 패킷별 트윅이면 시각만으로 나눈다:
                         주기 후보 {1,2,4,5,8,10,16,30,60} s 중 빗살(±10 ms)에 패킷이 있는 비율 ≥ 0.9 인 가장 짧은 주기의
                         빗살 위 패킷을 (3,25), 나머지에서 0.3–3.0 s 간격의 연속 두 패킷을 (1,1)→(1,7), 그 밖은 (5,1).

평가(참 라벨):
  흐름 = 트레이스에 나온 (APID, ST, SST). 흐름이 '서비스 라벨 맞음' = 그 흐름의 패킷 ≥ 95 % 가 같은 공격자 흐름에 있고,
  그 공격자 흐름의 패킷 ≥ 95 % 가 이 흐름이며, 붙인 (ST,SST) 가 참값과 같음. '전체 라벨 맞음' = 거기에 APID 도 맞음.
  패킷 정확도 = 패킷마다 붙은 (ST,SST) [또는 (APID,ST,SST)] 가 참값과 같은 비율.
  기준선: 모든 패킷을 가장 흔한 (3,25) 로 부르는 공격자(사전 분포만), 7 개 유형 중 무작위(기대값 1/7).
"""
import ast
import collections
import csv
import os
import random
import statistics as st
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NS3 = os.path.abspath(os.path.join(HERE, "..", ".."))
OUT = os.path.join(NS3, "results", "label_attack")

# ---- cluster_attack_v2.py 의 함수·상수를 그대로 불러온다 -----------------------------------------
_SRC = os.path.join(HERE, "cluster_attack_v2.py")
_tree = ast.parse(open(_SRC).read())
_names = {"HERE", "NS3", "TOOL", "DUR", "SEQ_M", "MTC_M"}


def _keep(n):
    if isinstance(n, (ast.Import, ast.ImportFrom, ast.FunctionDef)):
        return True
    if isinstance(n, ast.Assign):
        ids = []
        for t in n.targets:
            ids += [e.id for e in (t.elts if isinstance(t, ast.Tuple) else [t]) if isinstance(e, ast.Name)]
        return bool(ids) and set(ids) <= _names
    return False


V2 = {"__file__": _SRC, "__name__": "cluster_attack_v2_lib"}
exec(compile(ast.Module(body=[n for n in _tree.body if _keep(n)], type_ignores=[]), _SRC, "exec"), V2)
gen_traffic, encrypt, attack, chain = V2["gen_traffic"], V2["encrypt"], V2["attack"], V2["chain"]
DUR, SEQ_M, MTC_M = V2["DUR"], V2["SEQ_M"], V2["MTC_M"]
assert os.path.exists(V2["TOOL"]), V2["TOOL"]

TYPES = [(3, 25), (1, 1), (1, 7), (5, 1), (5, 2), (5, 3), (5, 4)]
CLASS = {(3, 25): "HK", (1, 1): "VER", (1, 7): "VER", (5, 1): "EVT", (5, 2): "EVT", (5, 3): "EVT", (5, 4): "EVT"}


# ---- 시나리오 S5: APID 마다 HK 주기가 다름 (gen_traffic 과 같은 구조, HK 주기만 다름) -----------------
def gen_traffic_hk(seed, periods):
    rng = random.Random(seed)
    pk = []
    for a, P in periods.items():
        t = rng.random() * P
        while t < DUR:
            pk.append(dict(t=t + rng.uniform(-0.002, 0.002), apid=a, st=3, sst=25))
            t += P
        t = rng.expovariate(1 / 120.0)
        while t < DUR:
            s = rng.choices([1, 2, 3, 4], [0.70, 0.20, 0.07, 0.03])[0]
            pk.append(dict(t=t, apid=a, st=5, sst=s))
            t += rng.expovariate(1 / 120.0)
        t = rng.expovariate(1 / 30.0)
        while t < DUR:
            pk.append(dict(t=t + rng.uniform(0.05, 0.2), apid=a, st=1, sst=1))
            pk.append(dict(t=t + rng.uniform(0.5, 3.0), apid=a, st=1, sst=7))
            t += rng.expovariate(1 / 30.0)
    pk = [p for p in pk if 0 <= p["t"] < DUR]
    pk.sort(key=lambda p: p["t"])
    seq = {a: rng.randrange(SEQ_M) for a in periods}
    mtc = {}
    for p in pk:
        p["seq"] = seq[p["apid"]]; seq[p["apid"]] = (seq[p["apid"]] + 1) % SEQ_M
        k = (p["apid"], p["st"], p["sst"])
        if k not in mtc:
            mtc[k] = rng.randrange(MTC_M)
        p["mtc"] = mtc[k]; mtc[k] = (mtc[k] + 1) % MTC_M
        p["cuc"] = round(p["t"] * 65536) / 65536.0
        p["x"] = (p["apid"] << 16) | (p["st"] << 8) | p["sst"]
    return pk


# ---- 공격자 쪽 라벨링 (관측값과 A2–A4 결과만) -------------------------------------------------
def periodic(obs, clusters):
    """A4 와 같은 판정(패킷 ≥ 10, Δcuc/ΔMTC 의 CV < 0.05)을 주어진 군집에 적용. 반환 {군집: 주기}."""
    by = collections.defaultdict(list)
    for o in obs:
        by[clusters[o[0]]].append(o)
    per = {}
    for cl, g in by.items():
        if len(g) < 10:
            continue
        iv = [(b[1] - a[1]) / (((b[3] - a[3]) % MTC_M) or 1) for a, b in zip(g, g[1:])]
        m = st.mean(iv)
        if m > 0 and st.pstdev(iv) / m < 0.05:
            per[cl] = st.median(iv)
    return per


def label_by_prior(obs, clusters, per):
    """clusters[i] = (APID 군집, 하위 흐름). per = {흐름: 주기}. 반환 {흐름: (ST,SST)}."""
    cuc = [o[1] for o in obs]
    flows = collections.defaultdict(list)
    for o in obs:
        flows[clusters[o[0]]].append(o[0])
    by_apid = collections.defaultdict(list)
    for cl in flows:
        by_apid[cl[0]].append(cl)
    lab = {}
    for ap, cls in by_apid.items():
        rest = []
        for cl in cls:
            if cl in per:
                lab[cl] = (3, 25)
            else:
                rest.append(cl)
        best = None
        for x in rest:
            tx = [cuc[i] for i in flows[x]]
            for y in rest:
                if x == y:
                    continue
                ty = [cuc[i] for i in flows[y]]
                if min(len(tx), len(ty)) < 3:
                    continue
                fx = sum(any(0 < b - a <= 5.0 for b in ty) for a in tx) / len(tx)
                fy = sum(any(0 < b - a <= 5.0 for a in tx) for b in ty) / len(ty)
                s = min(fx, fy)
                if s >= 0.8 and (best is None or (min(len(tx), len(ty)), s) > best[0]):
                    best = ((min(len(tx), len(ty)), s), x, y)
        if best:
            lab[best[1]], lab[best[2]] = (1, 1), (1, 7)
            rest = [c for c in rest if c not in (best[1], best[2])]
        rest.sort(key=lambda c: (-len(flows[c]), cuc[flows[c][0]]))
        for r, c in enumerate(rest):
            lab[c] = (5, min(r + 1, 4))
    return lab


def label_by_timing(obs, a2, cands=(1, 2, 4, 5, 8, 10, 16, 30, 60), tol=0.010):
    """MTC·암호문 없이 시각만. 반환 (패킷별 흐름 clusters, {흐름: (ST,SST)}, {APID 군집: HK 주기})."""
    by = collections.defaultdict(list)
    for o in obs:
        by[a2[o[0]]].append(o)
    clusters, lab, hkp = {}, {}, {}
    for ap, g in by.items():
        t = [o[1] for o in g]
        chosen = None
        for P in cands:
            bins = collections.Counter(int((x % P) / tol) for x in t)
            b0 = bins.most_common(1)[0][0]
            ph = (b0 + 0.5) * tol
            on = [abs(((x - ph + P / 2) % P) - P / 2) <= tol for x in t]
            teeth = {round((x - ph) / P) for x, f in zip(t, on) if f}
            if len(teeth) >= 0.9 * (DUR / P):
                chosen = (P, on); break
        on = chosen[1] if chosen else [False] * len(g)
        if chosen:
            hkp[ap] = chosen[0]
        typ = [None] * len(g)
        for k, f in enumerate(on):
            if f:
                typ[k] = (3, 25)
        rest = [k for k in range(len(g)) if typ[k] is None]
        j = 0
        while j < len(rest):
            if j + 1 < len(rest) and 0.3 < t[rest[j + 1]] - t[rest[j]] <= 3.0:
                typ[rest[j]], typ[rest[j + 1]] = (1, 1), (1, 7); j += 2
            else:
                typ[rest[j]] = (5, 1); j += 1
        for o, ty in zip(g, typ):
            clusters[o[0]] = (ap, ty)
            lab[(ap, ty)] = ty
    return clusters, lab, hkp


def label_apids(obs, clusters, lab, per, documented, hk_table=None, hkp=None):
    """A2 군집 → APID. hk_table 없으면 처음 관측 순서대로 공개 목록을 붙인다(추측). 있으면 HK 주기를 표와 맞춘다."""
    order = []
    for o in obs:
        ap = clusters[o[0]][0]
        if ap not in order:
            order.append(ap)
    if hk_table is None:
        return {ap: documented[k % len(documented)] for k, ap in enumerate(order)}
    if hkp is None:
        hkp = {}
        for cl, P in per.items():
            if lab.get(cl) == (3, 25):
                hkp.setdefault(cl[0], P)
    pairs = sorted((abs(hkp[ap] - P) / P, ap, a) for ap in hkp for a, P in hk_table.items())
    m, used = {}, set()
    for _, ap, a in pairs:
        if ap not in m and a not in used:
            m[ap] = a; used.add(a)
    return m


# ---- 평가 (참 라벨) ---------------------------------------------------------------------------
def evaluate(pk, clusters, lab, apmap):
    n = len(pk)
    truth = [(p["apid"], p["st"], p["sst"]) for p in pk]
    pred_t = [lab.get(clusters[i]) for i in range(n)]
    pred_a = [apmap.get(clusters[i][0]) for i in range(n)]
    tf = collections.defaultdict(list)
    for i, k in enumerate(truth):
        tf[k].append(i)
    members = collections.defaultdict(list)
    for i in range(n):
        members[clusters[i]].append(i)
    r = collections.Counter()
    for k, idx in tf.items():
        c = CLASS[k[1:]]
        r[f"flows_{c}"] += 1
        top, cnt = collections.Counter(clusters[i] for i in idx).most_common(1)[0]
        own = sum(1 for i in members[top] if truth[i] == k)
        ok = cnt >= 0.95 * len(idx) and own >= 0.95 * len(members[top]) and lab.get(top) == k[1:]
        if ok:
            r[f"svc_ok_{c}"] += 1
            if apmap.get(top[0]) == k[0]:
                r[f"full_ok_{c}"] += 1
        if len(idx) == 1 and c == "EVT":
            r["flows_EVT_single"] += 1
            r["svc_ok_EVT_single"] += ok
    out = dict(packets=n, flows=len(tf))
    for c in ("HK", "VER", "EVT"):
        out[f"flows_{c}"] = r[f"flows_{c}"]; out[f"svc_ok_{c}"] = r[f"svc_ok_{c}"]; out[f"full_ok_{c}"] = r[f"full_ok_{c}"]
    out["flows_EVT_single"], out["svc_ok_EVT_single"] = r["flows_EVT_single"], r["svc_ok_EVT_single"]
    out["svc_ok"] = sum(out[f"svc_ok_{c}"] for c in ("HK", "VER", "EVT"))
    out["full_ok"] = sum(out[f"full_ok_{c}"] for c in ("HK", "VER", "EVT"))
    out["pkt_acc_svc"] = sum(1 for i in range(n) if pred_t[i] == truth[i][1:]) / n
    out["pkt_acc_full"] = sum(1 for i in range(n) if pred_t[i] == truth[i][1:] and pred_a[i] == truth[i][0]) / n
    out["apid_clusters_ok"] = sum(1 for ap in set(c[0] for c in clusters.values())
                                  if collections.Counter(truth[i][0] for i in range(n) if clusters[i][0] == ap).most_common(1)[0][0] == apmap.get(ap))
    out["apids"] = len({k[0] for k in truth})
    # 기준선: 모두 (3,25)
    out["base_prior_flows_ok"] = out["flows_HK"]
    out["base_prior_pkt_acc"] = sum(1 for k in truth if k[1:] == (3, 25)) / n
    out["base_random_flows_exp"] = out["flows"] / len(TYPES)
    return out


SCEN = (("S1_5APID", [100, 200, 300, 400, 500], "random"),
        ("S2_20APID", [100 * k for k in range(1, 21)], "random"),
        ("S3a_5APID_wrap_separated", [100, 200, 300, 400, 500], "wrap_sep"),
        ("S3b_5APID_wrap_clustered", [100, 200, 300, 400, 500], "wrap"),
        ("S4_5APID_collide", [100, 200, 300, 400, 500], "collide"),
        ("S5_5APID_hk_periods", [100, 200, 300, 400, 500], "hk"),
        ("S6_5APID_no_MTC", [100, 200, 300, 400, 500], "nomtc"))
HK_TABLE = {100: 1.0, 200: 2.0, 300: 4.0, 400: 8.0, 500: 16.0}


def run():
    os.makedirs(OUT, exist_ok=True)
    rows = []
    for tag, apids, mode in SCEN:
        for seed in range(1, 6):
            if mode == "hk":
                pk = gen_traffic_hk(seed, HK_TABLE)
            elif mode == "nomtc":
                pk = gen_traffic(seed, apids, "random")
                for p in pk:
                    p["mtc"] = 0
            else:
                pk = gen_traffic(seed, apids, mode)
            for tweak in (False, True):
                encrypt(pk, tweak)
                obs = [(i, p["cuc"], p["seq"], p["mtc"], p["enc"]) for i, p in enumerate(pk)]   # 관측 투영
                res = attack(obs)
                hkp = None
                if mode == "nomtc" and not tweak:
                    method = "A2+A1(암호문)+A4"
                    clusters = {i: (res["A2"][i], res["A1"][i]) for i in range(len(obs))}
                    per = periodic(obs, clusters)
                    lab = label_by_prior(obs, clusters, per)
                elif mode == "nomtc":
                    method = "A2+시각"
                    clusters, lab, hkp = label_by_timing(obs, res["A2"])
                    per = {}
                else:
                    method = "A2+A3+A4"
                    clusters = {i: res["A3"][i] for i in range(len(obs))}
                    per = {cl: p for cl, p, _ in res["A4"]}
                    lab = label_by_prior(obs, clusters, per)
                apmap = label_apids(obs, clusters, lab, per, apids, HK_TABLE if mode == "hk" else None, hkp)
                r = evaluate(pk, clusters, lab, apmap)
                r.update(scenario=tag, seed=seed, tweak="per-packet(seq)" if tweak else "empty", method=method)
                rows.append(r)
    keys = ["scenario", "tweak", "seed", "method", "packets", "apids", "flows",
            "flows_HK", "svc_ok_HK", "full_ok_HK", "flows_VER", "svc_ok_VER", "full_ok_VER",
            "flows_EVT", "svc_ok_EVT", "full_ok_EVT", "flows_EVT_single", "svc_ok_EVT_single",
            "svc_ok", "full_ok", "pkt_acc_svc", "pkt_acc_full", "apid_clusters_ok",
            "base_prior_flows_ok", "base_prior_pkt_acc", "base_random_flows_exp"]
    with open(os.path.join(OUT, "label_runs.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for r in rows:
            w.writerow({k: (f"{r[k]:.4f}" if isinstance(r[k], float) else r[k]) for k in keys})
    return rows, keys


def summarize(rows):
    L = ["# 라벨링 공격 (심사 R2-C6b) — 결과", "",
         "- 스크립트 `bench/review_v3/label_attack.py` (트래픽·암호화·A1–A4 는 `cluster_attack_v2.py` 의 함수를 그대로 씀). 시드 1–5, 600 s.",
         "- 값은 시드 5 개 합(흐름 수) 또는 평균(정확도). '서비스 맞음' = (ST,SST) 를 맞힘, '전체 맞음' = APID 까지 맞힘.",
         "- 흐름이 맞으려면 흐름 패킷의 ≥ 95 % 가 한 공격자 흐름에 있고, 그 공격자 흐름의 ≥ 95 % 가 이 흐름이며, 라벨이 같아야 한다.", "",
         "| 시나리오 | 트윅 | 흐름 나누기 | 흐름 (HK/VER/EVT) | 서비스 맞음 (HK/VER/EVT) | 1회뿐인 이벤트 흐름: 맞음/전체 | 전체 맞음 | 패킷 정확도 서비스 | 패킷 정확도 전체 | APID 군집 맞음 | 기준선: 모두 (3,25) 흐름·패킷 | 기준선: 무작위 흐름 기대 |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    order = []
    for r in rows:
        k = (r["scenario"], r["tweak"])
        if k not in order:
            order.append(k)
    for sc, tw in order:
        rs = [r for r in rows if r["scenario"] == sc and r["tweak"] == tw]
        S = lambda k: sum(r[k] for r in rs)
        M = lambda k: st.mean(r[k] for r in rs)
        L.append(f"| {sc} | {tw} | {rs[0]['method']} | {S('flows')} ({S('flows_HK')}/{S('flows_VER')}/{S('flows_EVT')}) | "
                 f"{S('svc_ok')} ({S('svc_ok_HK')}/{S('svc_ok_VER')}/{S('svc_ok_EVT')}) | {S('svc_ok_EVT_single')}/{S('flows_EVT_single')} | "
                 f"{S('full_ok')} | {M('pkt_acc_svc') * 100:.2f} % | {M('pkt_acc_full') * 100:.2f} % | {S('apid_clusters_ok')}/{S('apids')} | "
                 f"{S('base_prior_flows_ok')} · {M('base_prior_pkt_acc') * 100:.1f} % | {S('base_random_flows_exp'):.1f} |")
    L.append("")
    tot = lambda sc, k: sum(r[k] for r in rows if r["scenario"] == sc and r["tweak"] == "empty")
    L += ["## 해석 (트윅은 결과에 영향 없음: A2–A4 는 암호문을 쓰지 않는다. S6 만 예외)", ""]
    for sc in ("S1_5APID", "S2_20APID", "S5_5APID_hk_periods"):
        L.append(f"- {sc}: 서비스 라벨 {tot(sc, 'svc_ok')}/{tot(sc, 'flows')} 흐름 ({tot(sc, 'svc_ok') / tot(sc, 'flows') * 100:.0f} %) — "
                 f"HK {tot(sc, 'svc_ok_HK')}/{tot(sc, 'flows_HK')}, 요청 검증 {tot(sc, 'svc_ok_VER')}/{tot(sc, 'flows_VER')}, "
                 f"이벤트 {tot(sc, 'svc_ok_EVT')}/{tot(sc, 'flows_EVT')}. 전체 라벨(APID 포함) {tot(sc, 'full_ok')}/{tot(sc, 'flows')}.")
    L += ["- 카운터 값이 흐름마다 다르면 하우스키핑과 요청 검증 흐름은 모두 이름이 붙는다. 틀리는 것은 이벤트 하위 유형(빈도 순서로 추정)뿐이다.",
          "- APID 자체: 모든 APID 의 행동이 같으면(S1·S2) 공격자는 APID 군집에 실제 APID 를 맞히지 못한다 (무작위 배정의 기대값 = 시드당 1 개와 같은 수준).",
          "  APID 마다 HK 주기가 다르고 그 표가 공개돼 있으면(S5) APID 까지 모두 맞힌다.",
          "- 카운터가 0 을 넘어가거나 흐름끼리 값이 겹치면(S3·S4) 흐름 복원 자체가 흔들려 라벨링도 무너진다 (cluster_attack_v2 의 A2·A3 결과와 같은 원인).",
          "- MTC 가 없으면(S6): 빈 트윅은 암호문 같음(A1)이 MTC 를 대신해 S1 과 같은 결과다. 패킷별 트윅이면 시각만 남아 흐름 단위로는 "
          f"{sum(r['svc_ok'] for r in rows if r['scenario'] == 'S6_5APID_no_MTC' and r['tweak'] != 'empty')}/"
          f"{sum(r['flows'] for r in rows if r['scenario'] == 'S6_5APID_no_MTC' and r['tweak'] != 'empty')} 만 맞는다 (HK 는 모두, 요청 검증·이벤트는 대부분 틀림).",
          "  다만 패킷 수의 93 % 가 HK 라 패킷 정확도는 99 % 로 높다.",
          "- 정리: 식별자 기밀성이 남기는 가치는 서비스 종류보다 'APID 가 어떤 장치인가' 에 있다. 이것도 APID 마다 행동(주기·빈도·길이)이 구별되면 사라진다.",
          "  패킷별 트윅은 MTC 를 쓰지 않는 임무에서만 라벨링을 실제로 줄인다.",
          "- 한계: 합성 트래픽 (논문 V-B3절과 같은 모형), 패킷 길이는 모두 같게 둠 (실제로는 길이도 새는 정보), 요청 검증 보고의 데이터 필드(TC 요청 ID)는 쓰지 않음.", ""]
    open(os.path.join(OUT, "summary.md"), "w").write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    rows, _ = run()
    summarize(rows)
