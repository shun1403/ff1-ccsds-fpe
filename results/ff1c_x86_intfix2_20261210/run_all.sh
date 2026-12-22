#!/bin/bash
# run_all.sh — 2026-12-10 x86 재측정: 반쪽을 정수로 둔 12-09 판에 두 가지를 더 고친 bench/ff1c 로 x86 캠페인 셋을 다시 잰다.
#   고친 것: (1) D_str_·D32_str_ 의 포인터 별칭(자릿수마다 나눗셈 두 번 → 한 번), (2) D·D32·Dbit·Dbit64 의 라운드마다 Q 64 B 0 채우기 → ql B 만.
#   출력은 같다(이 폴더의 xcheck/).
#   (0) xcheck 등 무거운 일이 끝날 때까지 기다린다.
#   (1) 틀 A/B: 12-09 틀(build/intfix_20261209/x86-O2) 과 새 틀을 CPU 19 에서 번갈아 3 바퀴. 바뀌지 않은 구성(A B C Y ctr gcm)은 ±3 % 안·sink 같음,
#       바뀐 구성(D D32 Dbit Dbit64)은 sink 같음만 본다. 어기면 AB_FAIL 을 남기고 멈춘다.
#   (2) main = run_host_campaign.sh, dbit64 = run_dbit64_campaign.sh, sweep = run_sweep_campaign.sh (12-09 run_all.sh 와 같은 절차·반복 수).
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$HERE/../..
H=$ROOT/bench/ff1c/host; BIN=$ROOT/bench/ff1c/build/intfix2_20261210; REF=$ROOT/bench/ff1c/build/intfix_20261209/x86-O2/host_bench
export CPU=19
for p in main dbit64 sweep; do [ -e "$HERE/$p/raw_runs.csv" ] && { echo "$p/raw_runs.csv exists — refuse"; exit 1; }; done
while pgrep -x xcheck > /dev/null; do sleep 20; done
date '+all start %F %T'
{
  echo "# host_env — x86 재측정 (반쪽 정수화 + 별칭·Q 고침), 시작 $(date '+%F %T %Z')"
  uname -a; lscpu | grep -E "^CPU\(s\)|Model name|Thread\(s\) per core"; gcc --version | head -1; echo "GMP ~/opt/gmp-6.3.0-x86_64 (static)"; uptime
  echo "src sha256:"; (cd $ROOT/bench/ff1c && sha256sum *.c *.h *.inc host/host_bench.c host/run_host_campaign.sh host/run_sweep_campaign.sh host/run_dbit64_campaign.sh host/sweep_grid.txt)
  echo "bin sha256:"; sha256sum $REF $BIN/x86-O2/host_bench $BIN/x86-Os/host_bench
} > $HERE/host_env.txt 2>&1
# (1) 틀 A/B
mkdir -p $HERE/ab
echo "round,harness,mode,tw,mean_us,sink" > $HERE/ab/ab_check.csv
for round in 1 2 3; do
  for h in old new; do
    [ $h = old ] && bin=$REF || bin=$BIN/x86-O2/host_bench
    for m in A B C D D32 Dbit Dbit64 Y ctr gcm; do
      case $m in ctr|gcm) tws="0";; *) tws="0 8";; esac
      for tw in $tws; do
        l=$(taskset -c $CPU $bin $m $tw 100000 0) || { echo "AB run failed: $h $m $tw"; exit 6; }
        echo "$l" | python3 -c "
import sys,re; d=dict(re.findall(r'(\w+)=([^\s]+)', sys.stdin.read())); print(','.join(['$round','$h','$m','$tw',d['mean'],d['sink']]))" >> $HERE/ab/ab_check.csv
      done
    done
  done
done
python3 - "$HERE/ab" <<'PY' || { touch "$HERE/AB_FAIL"; echo "A/B check failed — campaigns not started"; exit 7; }
import csv, sys, statistics as st
from collections import defaultdict
out = sys.argv[1]
CHANGED = {"D", "D32", "Dbit", "Dbit64"}
ORDER = "A B C D D32 Dbit Dbit64 Y ctr gcm".split()
v, s = defaultdict(list), defaultdict(set)
for r in csv.DictReader(open(out + "/ab_check.csv")):
    v[(r["mode"], r["tw"], r["harness"])].append(float(r["mean_us"])); s[(r["mode"], r["tw"])].add(r["sink"])
md = ["# 측정 틀 A/B (x86, -O2, CPU 19, 기수 2 n 27, 3 바퀴 번갈아)", "",
      "옛 = build/intfix_20261209/x86-O2 (12-09, 반쪽 정수 첫 판), 새 = build/intfix2_20261210/x86-O2 (별칭·Q 고침). 바뀐 구성(D·D32·Dbit·Dbit64)은 sink 만 판정에 쓴다.", "",
      "| 구성 | 트윅 | 옛 µs | 새 µs | 차 % | sink 같음 | 판정에 씀 |", "|---|---|---|---|---|---|---|"]
ok = True
for (m, tw) in sorted(s, key=lambda k: (ORDER.index(k[0]), k[1])):
    a, b = st.mean(v[(m, tw, "old")]), st.mean(v[(m, tw, "new")])
    d = (b / a - 1) * 100; same = len(s[(m, tw)]) == 1
    ok &= same and (m in CHANGED or abs(d) <= 3.0)
    md.append(f"| {m} | {tw} | {a:.3f} | {b:.3f} | {d:+.2f} | {'예' if same else '아니오'} | {'sink 만' if m in CHANGED else '시간·sink'} |")
md += ["", "판정: " + ("통과 (바뀌지 않은 구성 모두 ±3 % 안, 모든 구성 sink 같음)" if ok else "실패")]
open(out + "/ab_check.md", "w").write("\n".join(md) + "\n"); print("\n".join(md))
sys.exit(0 if ok else 1)
PY
# (2) 캠페인 셋
OUT=$HERE/main PLAT=x86 BIN=$BIN bash $H/run_host_campaign.sh 2> $HERE/main.log; echo "main rc=$?"
mkdir -p $HERE/dbit64
OUT=$HERE/dbit64 PLAT=x86 BIN=$BIN/x86-O2/host_bench bash $H/run_dbit64_campaign.sh 2> $HERE/dbit64.log; echo "dbit64 rc=$?"
OUT=$HERE/sweep PLAT=x86 BIN=$BIN bash $H/run_sweep_campaign.sh 2> $HERE/sweep.log; echo "sweep rc=$?"
date '+all end %F %T'
