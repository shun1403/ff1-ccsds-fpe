#!/bin/bash
# pi_intfix2_campaign.sh (Pi 3B 에서 실행, 2026-12-10) — 반쪽 정수화 판(2026-12-09)에 별칭·Q 고침을 더한 뒤 Pi 재측정. pi_intfix_campaign.sh 를 바탕으로 했다.
#   고친 것: D_str_·D32_str_ 의 포인터 별칭(자릿수마다 나눗셈 두 번 → 한 번), D·D32·Dbit·Dbit64 의 라운드마다 Q 64 B 0 채우기 → ql B 만. 출력 같음.
#   x86 판은 results/ff1c_x86_intfix2_20261210/run_all.sh.
#   같은 원칙: 보드(SAMV71)를 빼고 재부팅한 뒤, BENCH_LOCK, governor performance, taskset -c 3,
#   vcgencmd 전후 기록, get_throttled ≠ 0x0 이면 무효(재측정).
#   (0) 부팅 소음: 부팅 뒤 5분이 지나고, cloud-init 프로세스의 CPU tick 이 10초 동안 늘지 않을 때까지 기다린다.
#   (1) build/intfix2_20261210/pi-O2, pi-Os 를 지금 소스로 빌드. piv2-O2 → pi-O2, piv2-Os → pi-Os 링크(run_sweep_campaign.sh 가 찾는 이름).
#       옛 build/intfix_20261209 (12-09 틀) 는 다시 빌드하지 않는다(A/B 기준).
#   (2) 측정 틀 A/B: build/intfix_20261209/pi-O2 (12-09 틀) 와 새 pi-O2 를 같은 코어에서 번갈아 2 바퀴
#       (기수 2 n 27: A B C D D32 Dbit Dbit64 Y × 트윅 0·8, ctr·gcm 트윅 0).
#       바뀌지 않은 구성(A B C Y ctr gcm)은 평균 ±3 % 안과 sink 같음, 바뀐 구성(D D32 Dbit Dbit64)은 sink 같음(암호문이 그대로)만 본다.
#       어기면 캠페인을 시작하지 않는다 (OUT/AB_FAIL). 결과는 OUT/ab_check.csv, OUT/ab_check.md.
#   (3) 캠페인 셋을 차례로 (옛 Pi 캠페인과 같은 반복 수):
#       main   = run_host_campaign.sh  (12-09 results/ff1c_pi_intfix_20261209 와 같음: -O2·-Os, 30 rep)
#       dbit64 = run_dbit64_campaign.sh (12-07 results/ff1c_pi_dbit64 와 같음: 10 rep)
#       sweep  = run_sweep_campaign.sh  (11-23 results/ff1c_pi_sweep 와 같음: PARTS sweep, 5 rep; AES-256 은 하지 않음)
#       각 캠페인 뒤 get_throttled 를 적고, 0x0 이 아니면 거기서 멈춘다.
# 사용 (Pi 에서): OUT=~/ff1c_bench/results_pi_intfix2_<날짜> nohup setsid host/pi_intfix2_campaign.sh > OUT.nohup 2>&1 < /dev/null &
# 준비 (WSL 에서): rsync -a --exclude build/ bench/ff1c/ <user>@<pi>:ff1c_bench/
set -u
cd "$(dirname "$0")/.."
OUT=${OUT:?OUT 을 새 폴더로 지정}
for p in main dbit64 sweep; do [ -e "$OUT/$p/raw_runs.csv" ] && { echo "$OUT/$p/raw_runs.csv exists — refuse to overwrite"; exit 1; }; done
if [ -e ~/BENCH_LOCK ]; then echo "BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
if lsusb | grep -q -i "03eb:2111"; then echo "SAMV71 EDBG is still plugged in — unplug it and reboot first"; exit 4; fi
echo "ff1c pi intfix2 campaign pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
trap 'rm -f ~/BENCH_LOCK; sync' EXIT
mkdir -p "$OUT"

# (0) 부팅 소음
ticks() { local s=0 p; for p in $(pgrep -f cloud-init); do s=$((s + $(awk '{print $14 + $15}' /proc/$p/stat 2>/dev/null || echo 0))); done; echo $s; }
while :; do
  up=$(cut -d. -f1 /proc/uptime)
  if [ "$up" -ge 300 ]; then a=$(ticks); sleep 10; b=$(ticks); [ "$a" = "$b" ] && break; fi
  sleep 20
done
echo "boot quiet: uptime ${up}s, cloud-init ticks $b (unchanged over 10 s) $(date '+%T')"

T0=$(vcgencmd get_throttled | cut -d= -f2)
[ "$T0" = "0x0" ] || { echo "get_throttled=$T0 (not 0x0) — reboot first"; exit 5; }
for c in /sys/devices/system/cpu/cpu[0-3]/cpufreq/scaling_governor; do echo performance | sudo tee "$c" > /dev/null; done

# (1) 빌드
GMPA=/usr/lib/aarch64-linux-gnu/libgmp.a
REF=build/intfix_20261209/pi-O2/host_bench
[ -x $REF ] || { echo "$REF (12-09 틀) 이 없다"; exit 8; }
B=build/intfix2_20261210
for O in O2 Os; do
  mkdir -p $B/pi-$O
  for f in aes_sw ff1c_sw ff1c_sw256 ff1c_common ff1c_mp_sw ff1c_mp_sw256 ff1c_mp_common host/host_bench; do
    gcc -$O -std=c99 -Wall -Wextra -Wpedantic -I . -c $f.c -o $B/pi-$O/$(basename $f).o || exit 1
  done
  gcc $B/pi-$O/*.o $GMPA -lm -o $B/pi-$O/host_bench || exit 1
  ln -sfn pi-$O $B/piv2-$O
done
{
  echo "# host_env — C 이식판 Pi 재측정 (반쪽 정수화 + 별칭·Q 고침) ($(date '+%F %T %Z'))"
  uname -a; cat /proc/device-tree/model; echo; lscpu | grep -E "Model name|^CPU\(s\)|max MHz|min MHz"
  echo "governor: $(cat /sys/devices/system/cpu/cpu3/cpufreq/scaling_governor)  cur_freq: $(cat /sys/devices/system/cpu/cpu3/cpufreq/scaling_cur_freq)"
  gcc --version | head -1; dpkg -l libgmp-dev | tail -1
  echo "throttled_before=$T0 temp_before=$(vcgencmd measure_temp | cut -d= -f2) uptime: $(uptime)"
  sha256sum ff1_fast.inc host/host_bench.c host/run_host_campaign.sh host/run_dbit64_campaign.sh host/run_sweep_campaign.sh host/sweep_grid.txt \
            $REF $B/pi-O2/host_bench $B/pi-Os/host_bench
} > "$OUT/host_env.txt" 2>/dev/null || true
sleep 60   # 빌드 열을 식힌다

# (2) 측정 틀 A/B
echo "round,harness,mode,tw,mean_us,sink" > "$OUT/ab_check.csv"
for round in 1 2; do
  for h in old new; do
    [ $h = old ] && bin=$REF || bin=$B/pi-O2/host_bench
    for m in A B C D D32 Dbit Dbit64 Y ctr gcm; do
      case $m in ctr|gcm) tws="0";; *) tws="0 8";; esac
      for tw in $tws; do
        l=$(taskset -c 3 $bin $m $tw 100000 0) || { echo "AB run failed: $h $m $tw"; exit 6; }
        echo "$l" | python3 -c "
import sys,re; d=dict(re.findall(r'(\w+)=([^\s]+)', sys.stdin.read())); print(','.join(['$round','$h','$m','$tw',d['mean'],d['sink']]))" >> "$OUT/ab_check.csv"
      done
    done
  done
done
python3 - "$OUT" <<'PY' || { touch "$OUT/AB_FAIL"; echo "A/B check failed — campaign not started"; exit 7; }
import csv, sys, statistics as st
from collections import defaultdict
out = sys.argv[1]
CHANGED = {"D", "D32", "Dbit", "Dbit64"}
ORDER = "A B C D D32 Dbit Dbit64 Y ctr gcm".split()
v, s = defaultdict(list), defaultdict(set)
for r in csv.DictReader(open(out + "/ab_check.csv")):
    v[(r["mode"], r["tw"], r["harness"])].append(float(r["mean_us"])); s[(r["mode"], r["tw"])].add(r["sink"])
md = ["# 측정 틀 A/B (Pi, -O2, 기수 2 n 27, 2 바퀴 번갈아)", "",
      "옛 = build/intfix_20261209/pi-O2 (12-09, 반쪽 정수 첫 판), 새 = build/intfix2_20261210/pi-O2 (별칭·Q 고침). 바뀐 구성(D·D32·Dbit·Dbit64)은 sink 만 판정에 쓴다.", "",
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

# (3) 캠페인 셋
H=$PWD/host
thr() {  # 이름
  local t; t=$(vcgencmd get_throttled | cut -d= -f2)
  echo "after_$1: throttled=$t temp=$(vcgencmd measure_temp | cut -d= -f2) $(date '+%F %T')" | tee -a "$OUT/host_env.txt"
  [ "$t" = "0x0" ] || { echo "WARNING: throttled during $1 ($t) — results invalid, stop here and re-run after reboot" | tee -a "$OUT/host_env.txt"; exit 9; }
}
OUT=$OUT/main   PLAT=pi CPU=3 BIN=$PWD/$B REPS=30 bash $H/run_host_campaign.sh 2> "$OUT/main.log"; echo "main rc=$?"; thr main
mkdir -p "$OUT/dbit64"
OUT=$OUT/dbit64 PLAT=pi CPU=3 BIN=$PWD/$B/pi-O2/host_bench REPS=10 bash $H/run_dbit64_campaign.sh 2> "$OUT/dbit64.log"; echo "dbit64 rc=$?"; thr dbit64
OUT=$OUT/sweep  PLAT=pi CPU=3 BIN=$PWD/$B PARTS=sweep REPS=5 bash $H/run_sweep_campaign.sh 2> "$OUT/sweep.log"; echo "sweep rc=$?"; thr sweep
echo "end $(date '+%F %T')" | tee -a "$OUT/host_env.txt"
sync
