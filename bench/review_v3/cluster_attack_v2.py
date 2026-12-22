#!/usr/bin/env python3
"""평문 필드 군집화 공격 v2 — 라벨 누출 차단 + wrap-around / 모호성 계수 (2026-09-29).

첫 판(v1)과의 차이:
  * 공격 함수는 관측 가능한 필드만 담은 튜플 목록을 받는다: (도착 순번, CUC 시각, SPP Seq Count, PUS MTC, 암호문 27비트).
    참 라벨(APID, ST, SST)과 참 시각 t 는 공격 함수에 전달되지 않는다 (v1 은 사슬 간격 판정에 참 시각 t 를 썼다).
  * 사슬 간격 판정과 A4 주기 계산은 CUC 시각만 쓴다.
  * A4 의 HK 군집 선택을 참 라벨 다수결 대신 공격자 쪽 규칙으로 바꿨다:
      군집 크기 ≥ 10 이고 Δcuc/ΔMTC 의 변동계수(CV) < 0.05 → '주기 흐름'으로 판정, 주기 = 중앙값.
    참 라벨은 판정이 끝난 뒤 평가(맞는 흐름인지, 오차)에만 쓴다.
  * 모호성 사건(기다리는 사슬 후보가 2개 이상) 수와, 그중 규칙(가장 최근 사슬)이 틀린 수를 센다 (틀림 판정은 평가 단계).
  * wrap-around 강제 시나리오와 카운터 충돌 최악 시나리오를 추가했다.
  * 대조군: 참 라벨을 무작위로 섞은 라벨에 대한 ARI (≈0 이어야 함) — ARI 계산 자체가 1 로 치우치지 않는지 확인.

시나리오 (트래픽 모형은 v1 과 같음: HK (3,25) 1 Hz ± 2 ms, 이벤트 (5,s) 포아송 평균 120 s, 요청 검증 (1,1)/(1,7) TC 평균 30 s):
  S1 5APID   카운터 시작값 무작위 (seq ∈ [0,2^14), MTC ∈ [0,2^16))
  S2 20APID  카운터 시작값 무작위
  S3a 5APID wrap_separated  seq 시작 = 2^14 − 600 + 110k (k=0..4, APID 간 110 간격) → 모든 APID 가 0 을 넘어감;
                MTC 시작 = 2^16 − 300 (HK), 2^16 − 8 (1,1), 2^16 − 18 (1,7), 2^16 − 1000·s (5,s; 넘어가지 않음)
                → wrap 은 일어나되 서로 다른 흐름의 카운터 값은 동시에 겹치지 않게 둔 경우 (wrap 처리만 시험)
  S3b 5APID wrap_clustered seq 시작 = 2^14 − 100 − U{0..49},  MTC 시작 = 2^16 − 5 − U{0..4}
                → wrap + 흐름 간 카운터 값이 50 이내로 몰려 겹침 (wrap 과 충돌이 섞인 경우)
  S4 5APID collide 모든 APID seq 시작 = 0, 모든 유형 MTC 시작 = 0, HK 위상 동일(0.5 s) → 서로 다른 흐름의 카운터 값이 동시에 겹치는 최악 경우
각 시나리오 시드 1–5, 트윅 두 경우 (빈 트윅 / 패킷별 트윅 = SPP Seq Count 2바이트).
"""
import collections
import csv
import os
import random
import statistics as st
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
NS3 = os.path.abspath(os.path.join(HERE, "..", ".."))
OUT = os.path.join(NS3, "results", "review_v3", "cluster_attack_v2")
os.makedirs(OUT, exist_ok=True)
TOOL = os.path.join(HERE, "bin", "ff1_tool")
DUR = 600.0
SEQ_M, MTC_M = 1 << 14, 1 << 16


def gen_traffic(seed, apids, mode):
    rng = random.Random(seed)
    pk = []
    for a in apids:
        ph = 0.5 if mode == "collide" else rng.random()
        t = ph
        while t < DUR:
            pk.append(dict(t=t + rng.uniform(-0.002, 0.002), apid=a, st=3, sst=25))
            t += 1.0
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
    pk.sort(key=lambda p: p["t"])           # 온보드 발생(=송신) 순서 = 지상 도착 순서
    if mode == "wrap_sep":
        seq = {a: SEQ_M - 600 + 110 * k for k, a in enumerate(apids)}
    elif mode == "wrap":
        seq = {a: SEQ_M - 100 - rng.randrange(50) for a in apids}
    elif mode == "collide":
        seq = {a: 0 for a in apids}
    else:
        seq = {a: rng.randrange(SEQ_M) for a in apids}
    mtc = {}
    for p in pk:
        p["seq"] = seq[p["apid"]]; seq[p["apid"]] = (seq[p["apid"]] + 1) % SEQ_M
        k = (p["apid"], p["st"], p["sst"])
        if k not in mtc:
            if mode == "wrap_sep":
                mtc[k] = MTC_M - {(3, 25): 300, (1, 1): 8, (1, 7): 18}.get(k[1:], 1000 * k[2])
            else:
                mtc[k] = MTC_M - 5 - rng.randrange(5) if mode == "wrap" else 0 if mode == "collide" else rng.randrange(MTC_M)
        p["mtc"] = mtc[k]; mtc[k] = (mtc[k] + 1) % MTC_M
        p["cuc"] = round(p["t"] * 65536) / 65536.0
        p["x"] = (p["apid"] << 16) | (p["st"] << 8) | p["sst"]
    return pk


def encrypt(pk, per_packet_tweak):
    lines = [f"{p['x']} {p['seq']:04x}" if per_packet_tweak else f"{p['x']}" for p in pk]
    out = subprocess.run([TOOL], input="\n".join(lines) + "\n", capture_output=True, text=True, check=True).stdout.split()
    for p, y in zip(pk, out):
        p["enc"] = int(y)


# ---------------------------------------------------------------- 공격 (관측값만) ----
def chain(items, modulus, max_gap):
    """items: 도착 순 [(idx, cuc, counter)]. counter == last+1 (mod m) 을 기다리는 열린 사슬 중 CUC 간격 ≤ max_gap 인 것.
    후보 여럿이면 마지막 패킷 CUC 가 가장 최근인 사슬 (동률이면 먼저 만든 사슬). 후보 없으면 새 사슬.
    반환: (라벨 dict, 모호성 사건 목록 [(idx, 후보 사슬 수)])"""
    last = {}
    waiting = collections.defaultdict(list)
    lab, amb = {}, []
    nxt = 0
    for idx, t, c in items:
        cand = [cid for cid in waiting.get(c, []) if t - last[cid][1] <= max_gap]
        if cand:
            if len(cand) > 1:
                amb.append((idx, len(cand)))
            cid = max(cand, key=lambda k: (last[k][1], -k))
            waiting[c].remove(cid)
        else:
            cid = nxt; nxt += 1
        last[cid] = (c, t)
        waiting[(c + 1) % modulus].append(cid)
        lab[idx] = cid
    return lab, amb


def attack(obs):
    """obs: [(i, cuc, seq, mtc, enc)] 도착 순. 참 라벨 없음."""
    n = len(obs)
    out = {"A1": [o[4] for o in obs]}
    lab2, amb2 = chain([(o[0], o[1], o[2]) for o in obs], SEQ_M, 30.0)
    out["A2"] = [lab2[i] for i in range(n)]
    a3, amb3 = [None] * n, []
    groups = collections.defaultdict(list)
    for o in obs:
        groups[out["A2"][o[0]]].append(o)
    for cid, g in groups.items():
        lab, amb = chain([(o[0], o[1], o[3]) for o in g], MTC_M, float("inf"))
        amb3 += amb
        for o in g:
            a3[o[0]] = (cid, lab[o[0]])
    out["A3"] = a3
    # A4: 공격자 쪽 주기 흐름 판정
    per = []
    by = collections.defaultdict(list)
    for o in obs:
        by[a3[o[0]]].append(o)
    for cl, g in by.items():
        if len(g) < 10:
            continue
        iv = [(b[1] - a[1]) / (((b[3] - a[3]) % MTC_M) or 1) for a, b in zip(g, g[1:])]
        m = st.mean(iv)
        cv = st.pstdev(iv) / m if m > 0 else float("inf")
        if cv < 0.05:
            per.append((cl, st.median(iv), cv))
    out["A4"] = per
    out["amb2"], out["amb3"] = amb2, amb3
    return out


# ---------------------------------------------------------------- 평가 (참 라벨) ----
def ari(lt, lp):
    n = len(lt)
    cont = collections.Counter(zip(lt, lp))
    a, b = collections.Counter(lt), collections.Counter(lp)
    c2 = lambda k: k * (k - 1) / 2
    sij = sum(c2(v) for v in cont.values()); sa = sum(c2(v) for v in a.values()); sb = sum(c2(v) for v in b.values())
    exp = sa * sb / c2(n); mx = (sa + sb) / 2
    return 1.0 if mx == exp else (sij - exp) / (mx - exp)


def purity(lt, lp):
    by = collections.defaultdict(collections.Counter)
    for t, p in zip(lt, lp):
        by[p][t] += 1
    return sum(c.most_common(1)[0][1] for c in by.values()) / len(lt)


def evaluate(pk, res, seed):
    n = len(pk)
    t_apid = [p["apid"] for p in pk]
    t_type = [(p["apid"], p["st"], p["sst"]) for p in pk]
    r = {}
    r["A1_clusters"] = len(set(res["A1"])); r["A1_ari_type"] = ari(t_type, res["A1"]); r["A1_purity_type"] = purity(t_type, res["A1"])
    r["A2_clusters"] = len(set(res["A2"])); r["A2_ari_apid"] = ari(t_apid, res["A2"]); r["A2_purity_apid"] = purity(t_apid, res["A2"])
    r["A3_clusters"] = len(set(res["A3"])); r["A3_ari_type"] = ari(t_type, res["A3"]); r["A3_purity_type"] = purity(t_type, res["A3"])
    # 대조군: 참 라벨을 섞었을 때 (A3 예측 기준)
    sh = t_type[:]; random.Random(1000 + seed).shuffle(sh)
    r["ctrl_ari_shuffled_labels"] = ari(sh, res["A3"])
    # wrap-around 실제 발생 수 (참 흐름 안에서 카운터가 0 을 지나간 횟수)
    last_s, last_m, ws, wm = {}, {}, 0, 0
    for p in pk:
        a, k = p["apid"], (p["apid"], p["st"], p["sst"])
        if a in last_s and p["seq"] < last_s[a]: ws += 1
        if k in last_m and p["mtc"] < last_m[k]: wm += 1
        last_s[a], last_m[k] = p["seq"], p["mtc"]
    r["wraps_seq"], r["wraps_mtc"] = ws, wm
    # 모호성: 사건 수와, 규칙이 고른 사슬이 틀린 경우 (고른 사슬의 직전 패킷과 참 라벨이 다름)
    def amb_wrong(labels, amb, truth):
        prev = {}
        member = collections.defaultdict(list)
        for i in range(n):
            member[labels[i]].append(i)
        for cl, idxs in member.items():
            for u, v in zip(idxs, idxs[1:]):
                prev[v] = u
        return sum(1 for i, _ in amb if i in prev and truth[prev[i]] != truth[i])
    r["A2_ambiguous"] = len(res["amb2"]); r["A2_ambiguous_wrong"] = amb_wrong(res["A2"], res["amb2"], t_apid)
    r["A3_ambiguous"] = len(res["amb3"]); r["A3_ambiguous_wrong"] = amb_wrong(res["A3"], res["amb3"], t_type)
    # A4 평가
    idx_of = collections.defaultdict(list)
    for i in range(n):
        idx_of[res["A3"][i]].append(i)
    true_hk = {k for k in t_type if k[1:] == (3, 25)}
    hit, fp, errs = set(), 0, []
    for cl, period, cv in res["A4"]:
        maj, cnt = collections.Counter(t_type[i] for i in idx_of[cl]).most_common(1)[0]
        if maj[1:] == (3, 25) and cnt == len(idx_of[cl]):
            hit.add(maj); errs.append(abs(period - 1.0))
        else:
            fp += 1
    r["A4_true_hk_streams"] = len(true_hk); r["A4_detected_periodic"] = len(res["A4"])
    r["A4_hk_recovered"] = len(hit); r["A4_false_periodic"] = fp
    r["A4_period_abs_err_ms_mean"] = 1000 * st.mean(errs) if errs else float("nan")
    r["A4_period_abs_err_ms_max"] = 1000 * max(errs) if errs else float("nan")
    return r


SCEN = (("S1_5APID", [100, 200, 300, 400, 500], "random"),
        ("S2_20APID", [100 * k for k in range(1, 21)], "random"),
        ("S3a_5APID_wrap_separated", [100, 200, 300, 400, 500], "wrap_sep"),
        ("S3b_5APID_wrap_clustered", [100, 200, 300, 400, 500], "wrap"),
        ("S4_5APID_collide", [100, 200, 300, 400, 500], "collide"))
rows = []
for tag, apids, mode in SCEN:
    for seed in range(1, 6):
        pk = gen_traffic(seed, apids, mode)
        for tweak in (False, True):
            encrypt(pk, tweak)
            obs = [(i, p["cuc"], p["seq"], p["mtc"], p["enc"]) for i, p in enumerate(pk)]   # 관측 투영
            res = attack(obs)
            r = evaluate(pk, res, seed)
            r.update(dict(scenario=tag, seed=seed, tweak="per-packet(seq)" if tweak else "empty", packets=len(pk),
                          types=len({(p['apid'], p['st'], p['sst']) for p in pk})))
            rows.append(r)

keys = ["scenario", "tweak", "seed", "packets", "types", "wraps_seq", "wraps_mtc",
        "A1_clusters", "A1_ari_type", "A1_purity_type",
        "A2_clusters", "A2_ari_apid", "A2_purity_apid", "A2_ambiguous", "A2_ambiguous_wrong",
        "A3_clusters", "A3_ari_type", "A3_purity_type", "A3_ambiguous", "A3_ambiguous_wrong", "ctrl_ari_shuffled_labels",
        "A4_true_hk_streams", "A4_detected_periodic", "A4_hk_recovered", "A4_false_periodic",
        "A4_period_abs_err_ms_mean", "A4_period_abs_err_ms_max"]
with open(os.path.join(OUT, "attack_runs_v2.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=keys)
    w.writeheader()
    for r in rows:
        w.writerow({k: (f"{r[k]:.4f}" if isinstance(r[k], float) else r[k]) for k in keys})

L = ["# 평문 필드 군집화 공격 v2 — 결과 (시드 5개: 평균, 괄호 최소–최대)\n"]
for tag, _, _ in SCEN:
    for tw in ("empty", "per-packet(seq)"):
        rs = [r for r in rows if r["scenario"] == tag and r["tweak"] == tw]
        f = lambda k: f"{st.mean(r[k] for r in rs):.4f} ({min(r[k] for r in rs):.4f}–{max(r[k] for r in rs):.4f})"
        L.append(f"## {tag}, 트윅 = {tw}  (패킷 {st.mean(r['packets'] for r in rs):.0f}개, 실제 유형 {st.mean(r['types'] for r in rs):.1f}개)\n")
        L.append("| 지표 | 값 |")
        L.append("|---|---|")
        for k in keys[5:]:
            L.append(f"| {k} | {f(k)} |")
        L.append("")
with open(os.path.join(OUT, "summary_v2.md"), "w") as fo:
    fo.write("\n".join(L) + "\n")
print("\n".join(L))
