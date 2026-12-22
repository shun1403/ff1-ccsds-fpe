#!/usr/bin/env python3
"""label_attack_ctr.py — 카운터까지 숨기는 설계(E57·E41)의 라벨링 공격 가능성 검사 (2026-12-05).

설계·공격자 정의는 results/label_attack_ctr/summary.md 0절(실행 전에 적음)과 같다.
트래픽·27비트 암호화·A1–A4·라벨링·평가는 label_attack.py 를 모듈로 불러 그대로 쓴다(그 파일은 cluster_attack_v2.py 를
ast 로 불러 쓰므로, 트래픽 모형과 공격은 논문과 같다).
57·41비트 FF1 은 bench/ff1c 의 D 경로(사본 빌드 bench/ff1c/build/ctrhide-x86/ctrhide_tool)로 한다.
  python3 label_attack_ctr.py           → results/label_attack_ctr/{ctr_runs.csv, summary.md 에 결과 덧붙임}
"""
import collections
import csv
import importlib.util
import os
import statistics as st
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
NS3 = os.path.abspath(os.path.join(HERE, "..", ".."))
OUT = os.path.join(NS3, "results", "label_attack_ctr")
TOOL = os.path.join(NS3, "bench", "ff1c", "build", "ctrhide-x86", "ctrhide_tool")

_spec = importlib.util.spec_from_file_location("label_attack_lib", os.path.join(HERE, "label_attack.py"))
LA = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(LA)          # __main__ 이 아니므로 run() 은 돌지 않는다
V2 = LA.V2
SEQ_M, MTC_M = LA.SEQ_M, LA.MTC_M
INVALID_APID = (0, 2047)


# ---- 57·41비트 FF1 (D 경로) + cycle-walking ------------------------------------------------------
def pack(p, n, with_mtc):
    if n == 57:
        return (p["apid"] << 46) | (p["st"] << 38) | (p["sst"] << 30) | (p["seq"] << 16) | p["mtc"]
    return (p["apid"] << 30) | (p["st"] << 22) | (p["sst"] << 14) | p["seq"]


def apid_of(y, n):
    return y >> (46 if n == 57 else 30)


def ff1_wide(xs, n):
    out = subprocess.run([TOOL, "enc", str(n)], input="".join(f"{x:x}\n" for x in xs),
                         capture_output=True, text=True, check=True).stdout.split()
    return [int(y, 16) for y in out]


def encrypt_wide(pk, n):
    """반환: cycle-walking 추가 호출 수. 각 패킷에 y(암호문 전체)·seq_o·mtc_o·apid_o 를 넣는다."""
    xs = [pack(p, n, n == 57) for p in pk]
    ys = ff1_wide(xs, n)
    steps = 0
    todo = [i for i, y in enumerate(ys) if apid_of(y, n) in INVALID_APID]
    while todo:
        steps += len(todo)
        again = ff1_wide([ys[i] for i in todo], n)
        for i, y in zip(todo, again):
            ys[i] = y
        todo = [i for i in todo if apid_of(ys[i], n) in INVALID_APID]
    for p, y in zip(pk, ys):
        p["y"] = y
        p["apid_o"] = apid_of(y, n)
        if n == 57:
            p["seq_o"], p["mtc_o"] = (y >> 16) & (SEQ_M - 1), y & (MTC_M - 1)
        else:
            p["seq_o"], p["mtc_o"] = y & (SEQ_M - 1), p["mtc"]      # E41: MTC 는 없거나(S6 = 0) 평문(E41m)
    return steps


# ---- AT: 시각 공격자 (0절 정의) ------------------------------------------------------------------
def attack_timing(obs, cands=(1, 2, 4, 5, 8, 10, 16, 30, 60), tol=0.010):
    t = {o[0]: o[1] for o in obs}
    remaining = set(t)
    combs = []
    while True:
        acc = None
        for P in cands:
            if not remaining:
                break
            bins = collections.Counter(int((t[i] % P) / tol) for i in remaining)
            b0 = bins.most_common(1)[0][0]
            ph = (b0 + 0.5) * tol
            mem = [i for i in remaining if abs(((t[i] - ph + P / 2) % P) - P / 2) <= tol]
            teeth = {round((t[i] - ph) / P) for i in mem}
            if len(teeth) >= 0.9 * (LA.DUR / P):
                acc = (P, ph, mem)
                break
        if acc is None:
            break
        combs.append(acc)
        remaining -= set(acc[2])
    clusters, hkp = {}, {}
    for k, (P, ph, mem) in enumerate(combs):
        for i in mem:
            clusters[i] = (f"C{k}", (3, 25))
        hkp[f"C{k}"] = P
    rest = sorted(remaining, key=lambda i: (t[i], i))
    j = 0
    while j < len(rest):
        if j + 1 < len(rest) and 0.3 < t[rest[j + 1]] - t[rest[j]] <= 3.0:
            clusters[rest[j]], clusters[rest[j + 1]] = ("G", (1, 1)), ("G", (1, 7)); j += 2
        else:
            clusters[rest[j]] = ("G", (5, 1)); j += 1
    lab = {cl: cl[1] for cl in set(clusters.values())}
    return clusters, lab, hkp


def apid_map_combs(obs, clusters, hkp, documented, hk_table):
    if hk_table is not None:
        return LA.label_apids(obs, clusters, {}, {}, documented, hk_table, hkp)
    order = []
    for o in obs:
        ap = clusters[o[0]][0]
        if ap != "G" and ap not in order:
            order.append(ap)
    return {ap: documented[k % len(documented)] for k, ap in enumerate(order)}


# ---- AM: 평문 MTC 를 전역으로 잇는 공격자 (E41m) ----------------------------------------------------
def attack_mtc_global(obs, documented, hk_table):
    lab_c, _ = LA.chain([(o[0], o[1], o[3]) for o in obs], MTC_M, float("inf"))
    flow = {o[0]: lab_c[o[0]] for o in obs}
    per = LA.periodic(obs, flow)
    cuc = {o[0]: o[1] for o in obs}
    members = collections.defaultdict(list)
    for o in obs:
        members[flow[o[0]]].append(o[0])
    nonper = [f for f in members if f not in per]
    tm = {f: [cuc[i] for i in members[f]] for f in nonper}
    cand = []
    for x in nonper:
        if len(tm[x]) < 3:
            continue
        for y in nonper:
            if x == y or len(tm[y]) < 3:
                continue
            fx = sum(any(0 < b - a <= 5.0 for b in tm[y]) for a in tm[x]) / len(tm[x])
            fy = sum(any(0 < b - a <= 5.0 for a in tm[x]) for b in tm[y]) / len(tm[y])
            s = min(fx, fy)
            if s >= 0.8:
                cand.append(((min(len(tm[x]), len(tm[y])), s), x, y))
    cand.sort(reverse=True)
    used, lab, group = set(), {}, {}
    for k, (_, x, y) in enumerate(cand):
        if x in used or y in used:
            continue
        used |= {x, y}
        group[x] = group[y] = f"V{k}"
        lab[x], lab[y] = (1, 1), (1, 7)
    for f in members:
        if f in per:
            group[f], lab[f] = f"H{f}", (3, 25)
        elif f not in lab:
            group[f], lab[f] = f"E{f}", (5, 1)
    clusters = {o[0]: (group[flow[o[0]]], flow[o[0]]) for o in obs}
    lab2 = {(group[f], f): lab[f] for f in members}
    if hk_table is not None:
        hkp = {group[f]: P for f, P in per.items()}
        apmap = LA.label_apids(obs, clusters, {}, {}, documented, hk_table, hkp)
    else:
        apmap = LA.label_apids(obs, clusters, lab2, {}, documented)
    return clusters, lab2, apmap


# ---- 논문 공격 파이프라인 (label_attack.run 의 분기 그대로) -------------------------------------------
def attack_paper(obs, mode, tweak, apids):
    res = LA.attack(obs)
    hkp = None
    if mode == "nomtc" and not tweak:
        method = "A2+A1(암호문)+A4"
        clusters = {i: (res["A2"][i], res["A1"][i]) for i in range(len(obs))}
        per = LA.periodic(obs, clusters)
        lab = LA.label_by_prior(obs, clusters, per)
    elif mode == "nomtc":
        method = "A2+시각"
        clusters, lab, hkp = LA.label_by_timing(obs, res["A2"])
        per = {}
    else:
        method = "A2+A3+A4"
        clusters = {i: res["A3"][i] for i in range(len(obs))}
        per = {cl: p for cl, p, _ in res["A4"]}
        lab = LA.label_by_prior(obs, clusters, per)
    apmap = LA.label_apids(obs, clusters, lab, per, apids, LA.HK_TABLE if mode == "hk" else None, hkp)
    return method, clusters, lab, apmap


def traffic(mode, seed, apids):
    if mode == "hk":
        return LA.gen_traffic_hk(seed, LA.HK_TABLE)
    if mode == "nomtc":
        pk = LA.gen_traffic(seed, apids, "random")
        for p in pk:
            p["mtc"] = 0
        return pk
    return LA.gen_traffic(seed, apids, mode)


def run():
    rows = []
    for tag, apids, mode in LA.SCEN:
        hk = LA.HK_TABLE if mode == "hk" else None
        for seed in range(1, 6):
            pk = traffic(mode, seed, apids)
            # P27: 논문 설계 그대로 (재현 확인)
            for tweak in (False, True):
                LA.encrypt(pk, tweak)
                obs = [(i, p["cuc"], p["seq"], p["mtc"], p["enc"]) for i, p in enumerate(pk)]
                method, cl, lab, apm = attack_paper(obs, mode, tweak, apids)
                r = LA.evaluate(pk, cl, lab, apm)
                r.update(scenario=tag, seed=seed, design="P27", tweak="per-packet(seq)" if tweak else "empty",
                         attacker="AP", method=method, cw_steps=0, input_repeats=0)
                rows.append(r)
            # E57 (MTC 있는 임무) / E41 (S6, MTC 없음) / E41m (MTC 평문으로 남김, S1–S5)
            designs = [("E41", 41)] if mode == "nomtc" else [("E57", 57), ("E41m", 41)]
            for dname, n in designs:
                steps = encrypt_wide(pk, n)
                reps = len(pk) - len({pack(p, n, n == 57) for p in pk})
                obs = [(i, p["cuc"], p["seq_o"], p["mtc_o"], p["y"]) for i, p in enumerate(pk)]
                common = dict(scenario=tag, seed=seed, design=dname, tweak="empty", cw_steps=steps, input_repeats=reps)
                if dname != "E41m":
                    method, cl, lab, apm = attack_paper(obs, mode, False, apids)
                    r = LA.evaluate(pk, cl, lab, apm); r.update(common, attacker="AP", method=method); rows.append(r)
                    cl, lab, hkp = attack_timing(obs)
                    apm = apid_map_combs(obs, cl, hkp, apids, hk)
                    r = LA.evaluate(pk, cl, lab, apm); r.update(common, attacker="AT", method="시각 빗살+간격"); rows.append(r)
                else:
                    cl, lab, apm = attack_mtc_global(obs, apids, hk)
                    r = LA.evaluate(pk, cl, lab, apm); r.update(common, attacker="AM", method="평문 MTC 전역 사슬"); rows.append(r)
                    cl, lab, hkp = attack_timing(obs)
                    apm = apid_map_combs(obs, cl, hkp, apids, hk)
                    r = LA.evaluate(pk, cl, lab, apm); r.update(common, attacker="AT", method="시각 빗살+간격"); rows.append(r)
    return rows


# ---- 하루 트래픽의 입력 반복 -------------------------------------------------------------------
def day_repeats(seed=1, epoch_s=4096):
    old = V2["DUR"], LA.DUR
    V2["DUR"] = LA.DUR = 86400.0
    try:
        out = {}
        for tag, mode in (("S1_5APID", "random"), ("S5_5APID_hk_periods", "hk")):
            pk = LA.gen_traffic_hk(seed, LA.HK_TABLE) if mode == "hk" else LA.gen_traffic(seed, [100, 200, 300, 400, 500], "random")
            x57 = [pack(p, 57, True) for p in pk]
            x41 = [pack(p, 41, False) for p in pk]
            ep = [int(p["cuc"] // epoch_s) for p in pk]
            per_apid = collections.Counter(p["apid"] for p in pk)
            out[tag] = dict(packets=len(pk), max_apid_pkts=max(per_apid.values()),
                            rep57=len(x57) - len(set(x57)), rep41=len(x41) - len(set(x41)),
                            rep57_ep=len(x57) - len(set(zip(ep, x57))), rep41_ep=len(x41) - len(set(zip(ep, x41))),
                            max_apid_pkts_per_epoch=max(collections.Counter((e, p["apid"]) for e, p in zip(ep, pk)).values()))
        return out
    finally:
        V2["DUR"], LA.DUR = old


KEYS = ["scenario", "design", "tweak", "attacker", "seed", "method", "packets", "apids", "flows",
        "flows_HK", "svc_ok_HK", "full_ok_HK", "flows_VER", "svc_ok_VER", "full_ok_VER",
        "flows_EVT", "svc_ok_EVT", "full_ok_EVT", "flows_EVT_single", "svc_ok_EVT_single",
        "svc_ok", "full_ok", "pkt_acc_svc", "pkt_acc_full", "apid_clusters_ok",
        "base_prior_flows_ok", "base_prior_pkt_acc", "base_random_flows_exp", "cw_steps", "input_repeats"]


def summarize(rows, day):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "ctr_runs.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=KEYS)
        w.writeheader()
        for r in rows:
            w.writerow({k: (f"{r[k]:.4f}" if isinstance(r[k], float) else r[k]) for k in KEYS})
    # 재현 확인: P27 이 results/label_attack/label_runs.csv 와 같은가
    old = list(csv.DictReader(open(os.path.join(NS3, "results", "label_attack", "label_runs.csv"))))
    cmpk = ["svc_ok", "full_ok", "flows", "pkt_acc_svc", "pkt_acc_full", "apid_clusters_ok"]
    mism = 0
    for o in old:
        m = [r for r in rows if r["design"] == "P27" and r["scenario"] == o["scenario"] and r["tweak"] == o["tweak"] and r["seed"] == int(o["seed"])]
        if len(m) != 1 or any(abs(float(o[k]) - float(m[0][k])) > 1e-4 for k in cmpk):
            mism += 1
    L = ["", f"## 1. 결과 (실행 {__import__('time').strftime('%F %T')}, 스크립트 `bench/review_v3/label_attack_ctr.py`)", "",
         f"- 재현 확인: P27 행 {len(old)}개를 `results/label_attack/label_runs.csv` 와 대조 — 다른 행 {mism}개.",
         "- 값은 시드 5개 합(흐름 수) 또는 평균(정확도).", "",
         "| 시나리오 | 설계 | 트윅 | 공격자 | 흐름 나누기 | 흐름 (HK/VER/EVT) | 서비스 맞음 (HK/VER/EVT) | 1회뿐인 이벤트 흐름: 맞음/전체 | 전체 맞음 | 패킷 정확도 서비스 | 패킷 정확도 전체 | APID 군집 맞음 | 기준선: 모두 (3,25) 흐름·패킷 | 기준선: 무작위 흐름 기대 |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    order = []
    for r in rows:
        k = (r["scenario"], r["design"], r["tweak"], r["attacker"])
        if k not in order:
            order.append(k)
    for sc, de, tw, at in order:
        rs = [r for r in rows if (r["scenario"], r["design"], r["tweak"], r["attacker"]) == (sc, de, tw, at)]
        S = lambda k: sum(r[k] for r in rs)
        M = lambda k: st.mean(r[k] for r in rs)
        L.append(f"| {sc} | {de} | {tw} | {at} | {rs[0]['method']} | {S('flows')} ({S('flows_HK')}/{S('flows_VER')}/{S('flows_EVT')}) | "
                 f"{S('svc_ok')} ({S('svc_ok_HK')}/{S('svc_ok_VER')}/{S('svc_ok_EVT')}) | {S('svc_ok_EVT_single')}/{S('flows_EVT_single')} | "
                 f"{S('full_ok')} | {M('pkt_acc_svc') * 100:.2f} % | {M('pkt_acc_full') * 100:.2f} % | {S('apid_clusters_ok')}/{S('apids')} | "
                 f"{S('base_prior_flows_ok')} · {M('base_prior_pkt_acc') * 100:.1f} % | {S('base_random_flows_exp'):.1f} |")
    # 설계별 최강 공격 요약
    L += ["", "### 설계별 최강 공격 (서비스 라벨 맞은 흐름이 가장 많은 공격자, 시드 합)", "",
          "| 시나리오 | P27 빈 트윅 | P27 패킷별 트윅 | E57 (또는 S6 은 E41) | E41m (MTC 평문) |", "|---|---|---|---|---|"]
    for tag, _, mode in LA.SCEN:
        def best(de, tw="empty"):
            cand = {}
            for r in rows:
                if r["scenario"] == tag and r["design"] == de and r["tweak"] == tw:
                    cand.setdefault(r["attacker"], []).append(r)
            if not cand:
                return "—"
            at, rs = max(cand.items(), key=lambda kv: sum(r["svc_ok"] for r in kv[1]))
            return (f"{at}: 서비스 {sum(r['svc_ok'] for r in rs)}/{sum(r['flows'] for r in rs)}, 전체 {sum(r['full_ok'] for r in rs)}, "
                    f"패킷 {st.mean(r['pkt_acc_svc'] for r in rs) * 100:.1f} %")
        L.append(f"| {tag} | {best('P27')} | {best('P27', 'per-packet(seq)')} | {best('E41' if mode == 'nomtc' else 'E57')} | {best('E41m')} |")
    cw = [r for r in rows if r["design"] != "P27" and r["attacker"] in ("AT",)]
    L += ["", "### 부수 계산", "",
          f"- cycle-walking: 넓힌 설계의 암호화 {sum(r['packets'] for r in cw)}회 중 추가 호출 {sum(r['cw_steps'] for r in cw)}회 "
          f"(비율 {sum(r['cw_steps'] for r in cw) / sum(r['packets'] for r in cw):.2e}, 기대 2^-10 = {2 ** -10:.2e}).",
          f"- 600 s 안의 입력 반복: {sum(r['input_repeats'] for r in cw)}건 (모든 시나리오·시드·넓힌 설계).",
          "- 하루(86,400 s, 시드 1, 고정 키·빈 트윅)의 입력 반복과, CUC 시각을 4,096 s 단위로 자른 값을 트윅으로 쓸 때(에포크 트윅):", "",
          "| 트래픽 | 패킷 | APID 하나의 최대 패킷 | 57비트 반복 | 41비트 반복 | 57비트 반복 (에포크 트윅) | 41비트 반복 (에포크 트윅) | 에포크 하나·APID 하나의 최대 패킷 |",
          "|---|---|---|---|---|---|---|---|"]
    for tag, d in day.items():
        L.append(f"| {tag} | {d['packets']} | {d['max_apid_pkts']} | {d['rep57']} | {d['rep41']} | {d['rep57_ep']} | {d['rep41_ep']} | {d['max_apid_pkts_per_epoch']} |")
    with open(os.path.join(OUT, "summary.md"), "a") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    rows = run()
    day = day_repeats()
    summarize(rows, day)
