#!/usr/bin/env python3
"""트래픽 분석 공격 A3 연결 규칙 점검 (2026-09-29).

bench/review_v3/cluster_attack_v2.py 의 import·함수 정의·상수만 AST 로 꺼내 실행한다
(모듈 본문의 캠페인 루프와 결과 파일 쓰기는 실행하지 않음). 출력은 results/review_v3/supp/attack_check/ 에만.

보고 항목 (S1 = 5 APID·시작값 무작위, S2 = 20 APID; 시드 1–5; 빈 트윅 — A2–A4 는 트윅과 무관)
  - 반올림 전 ARI (A1·A2·A3, repr), 참 클러스터 수, 추정 클러스터 수
  - event (ST=5) 패킷 수, event 튜플 수, 반복된 event 튜플 수 (패킷 ≥ 2), 단발 튜플 수, 같은 튜플 연속 간격
  - 유형별 점수 (housekeeping (3,25) / event (5,*) / verification (1,1),(1,7))
      패킷 수, 참 흐름 수, 그 패킷들에 붙은 추정 군집 수, 부분집합 ARI, 정확 복원 흐름 수, 쪼개진 흐름 수
      (정확 복원 = 참 흐름의 패킷 전부가 한 추정 군집에 있고, 그 군집에 다른 흐름 패킷이 없음)
  - A2 30 s 타임아웃이 실제로 걸리는지: 같은 참 APID 연속 패킷의 최대 CUC 간격
  - 가정 비교 (논문·코드 설정 아님): A3 에도 30 s 타임아웃을 적용했다면
"""
import ast
import collections
import csv
import os
import statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
NS3 = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
SRC = os.path.join(NS3, "bench", "review_v3", "cluster_attack_v2.py")
OUT = os.path.join(NS3, "results", "review_v3", "supp", "attack_check")
os.makedirs(OUT, exist_ok=True)

tree = ast.parse(open(SRC).read(), SRC)
keep = []
for node in tree.body:
    if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef)):
        keep.append(node)
    elif isinstance(node, ast.Assign):
        names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        tup = [e.id for t in node.targets if isinstance(t, ast.Tuple) for e in t.elts]
        if set(names + tup) & {"HERE", "NS3", "TOOL", "DUR", "SEQ_M", "MTC_M"} and not set(names) & {"OUT", "SCEN", "rows", "keys", "L"}:
            keep.append(node)
G = {"__file__": SRC, "__name__": "cluster_attack_v2_defs"}
exec(compile(ast.Module(body=keep, type_ignores=[]), SRC, "exec"), G)
gen_traffic, encrypt, chain, attack, ari = G["gen_traffic"], G["encrypt"], G["chain"], G["attack"], G["ari"]
MTC_M = G["MTC_M"]


def cls_of(st_, sst):
    return "housekeeping" if (st_, sst) == (3, 25) else "event" if st_ == 5 else "verification" if st_ == 1 else "other"


def a3_with_gap(obs, a2, gap):
    n = len(obs); a3 = [None] * n
    groups = collections.defaultdict(list)
    for o in obs:
        groups[a2[o[0]]].append(o)
    for cid, g in groups.items():
        lab, _ = chain([(o[0], o[1], o[3]) for o in g], MTC_M, gap)
        for o in g:
            a3[o[0]] = (cid, lab[o[0]])
    return a3


def class_scores(pk, pred, c):
    idx = [i for i, p in enumerate(pk) if cls_of(p["st"], p["sst"]) == c]
    truth = [(pk[i]["apid"], pk[i]["st"], pk[i]["sst"]) for i in idx]
    pr = [pred[i] for i in idx]
    members = collections.defaultdict(set)
    for i, p in enumerate(pk):
        members[pred[i]].add((p["apid"], p["st"], p["sst"]))
    by_true = collections.defaultdict(set)
    for t, p in zip(truth, pr):
        by_true[t].add(p)
    exact = sum(1 for t, ps in by_true.items() if len(ps) == 1 and members[next(iter(ps))] == {t})
    return dict(packets=len(idx), true_streams=len(by_true), pred_clusters=len(set(pr)),
                ari_subset=repr(ari(truth, pr)) if len(idx) > 1 else "", exact_streams=exact,
                split_streams=sum(1 for ps in by_true.values() if len(ps) > 1))


rows, crows = [], []
for tag, apids in (("S1_5APID", [100, 200, 300, 400, 500]), ("S2_20APID", [100 * k for k in range(1, 21)])):
    for seed in range(1, 6):
        pk = gen_traffic(seed, apids, "random")
        encrypt(pk, False)
        obs = [(i, p["cuc"], p["seq"], p["mtc"], p["enc"]) for i, p in enumerate(pk)]
        res = attack(obs)
        t_type = [(p["apid"], p["st"], p["sst"]) for p in pk]; t_apid = [p["apid"] for p in pk]
        ev = collections.Counter(t for t in t_type if t[1] == 5)
        last, maxgap = {}, 0.0
        for p in pk:
            if p["apid"] in last:
                maxgap = max(maxgap, p["cuc"] - last[p["apid"]])
            last[p["apid"]] = p["cuc"]
        evgap, lastev = [], {}
        for p in pk:
            k = (p["apid"], p["st"], p["sst"])
            if p["st"] == 5:
                if k in lastev:
                    evgap.append(p["cuc"] - lastev[k])
                lastev[k] = p["cuc"]
        a3_30 = a3_with_gap(obs, res["A2"], 30.0)
        rows.append(dict(scenario=tag, seed=seed, packets=len(pk), true_clusters=len(set(t_type)), A3_est_clusters=len(set(res["A3"])),
                         A3_ari=repr(ari(t_type, res["A3"])), A2_ari=repr(ari(t_apid, res["A2"])), A1_ari=repr(ari(t_type, res["A1"])),
                         event_packets=sum(ev.values()), event_tuples=len(ev),
                         event_tuples_repeated=sum(1 for v in ev.values() if v >= 2), event_tuples_single=sum(1 for v in ev.values() if v == 1),
                         event_same_tuple_gap_median_s=f"{st.median(evgap):.1f}" if evgap else "",
                         event_same_tuple_gap_max_s=f"{max(evgap):.1f}" if evgap else "",
                         event_same_tuple_gap_over30s=f"{sum(g > 30 for g in evgap)}/{len(evgap)}",
                         A2_max_same_apid_gap_s=f"{maxgap:.3f}",
                         hyp_A3_gap30_est_clusters=len(set(a3_30)), hyp_A3_gap30_ari=repr(ari(t_type, a3_30))))
        for c in ("housekeeping", "event", "verification"):
            for rule, pred in (("A3 (code: no timeout)", res["A3"]), ("hypothetical A3 + 30 s timeout", a3_30)):
                crows.append(dict(scenario=tag, seed=seed, rule=rule, cls=c, **class_scores(pk, pred, c)))

for fn, data in (("a3_per_seed.csv", rows), ("a3_per_class.csv", crows)):
    with open(os.path.join(OUT, fn), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(data[0].keys())); w.writeheader(); w.writerows(data)
for r in rows:
    print(r)
for c in crows:
    print(c)
