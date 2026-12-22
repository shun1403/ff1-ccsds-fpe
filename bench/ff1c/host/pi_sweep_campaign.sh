#!/bin/bash
# pi_sweep_campaign.sh (Pi 3B 에서 실행, 2026-11-23) — radix·n 스윕(심사 R2-C1c) [· AES-256] 의 Pi 판.
#   pi_campaign.sh 와 같은 원칙: 보드(SAMV71)를 빼고 재부팅한 뒤, BENCH_LOCK, governor performance, taskset -c 3,
#   vcgencmd 전후 기록, get_throttled ≠ 0x0 이면 무효(재측정).
#   (0) 부팅 소음: 부팅 뒤 5분이 지나고, cloud-init 프로세스의 CPU tick 이 10초 동안 늘지 않을 때까지 기다린다.
#   (1) build/piv2-O2|Os 를 지금 소스로 빌드 (ff1c_sw256·ff1c_mp_sw256 포함, 키·세션·버퍼 정적 저장소 판 host_bench.c)
#   (2) 측정 틀 A/B: 11-19 판 build/pi-O2/host_bench 와 새 build/piv2-O2/host_bench 를 같은 코어에서 번갈아 2 바퀴
#       (radix 2 n 27, A B C D D32 Dbit Y × 트윅 0·8, ctr·gcm 트윅 0). 평균이 3 % 넘게 다르거나 sink 가 다르면
#       캠페인을 시작하지 않는다 (OUT/AB_FAIL). 결과는 OUT/ab_check.csv, OUT/ab_check.md.
#   (3) run_sweep_campaign.sh (PLAT=pi CPU=3 PARTS REPS)
# 사용 (Pi 에서): OUT=~/ff1c_bench/results_pi_sweep [REPS=5] [PARTS=sweep] nohup setsid host/pi_sweep_campaign.sh > OUT.nohup 2>&1 &
# 준비 (WSL 에서): rsync -a --exclude build/ bench/ff1c/ <user>@<pi>:ff1c_bench/
set -u
cd "$(dirname "$0")/.."
OUT=${OUT:?OUT 을 새 폴더로 지정}; REPS=${REPS:-5}; PARTS=${PARTS:-sweep}
[ -e "$OUT/raw_runs.csv" ] && { echo "$OUT/raw_runs.csv exists — refuse to overwrite"; exit 1; }
if [ -e ~/BENCH_LOCK ]; then echo "BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
if lsusb | grep -q -i "03eb:2111"; then echo "SAMV71 EDBG is still plugged in — unplug it and reboot first"; exit 4; fi
echo "ff1c pi sweep campaign pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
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
for O in O2 Os; do
  mkdir -p build/piv2-$O
  for f in aes_sw ff1c_sw ff1c_sw256 ff1c_common ff1c_mp_sw ff1c_mp_sw256 ff1c_mp_common host/host_bench; do
    gcc -$O -std=c99 -Wall -Wextra -Wpedantic -I . -c $f.c -o build/piv2-$O/$(basename $f).o || exit 1
  done
  gcc build/piv2-$O/*.o $GMPA -lm -o build/piv2-$O/host_bench || exit 1
done
{
  echo "# host_env — C 이식판 Pi 스윕 캠페인 ($(date '+%F %T %Z')), PARTS=$PARTS REPS=$REPS"
  uname -a; cat /proc/device-tree/model; echo; lscpu | grep -E "Model name|^CPU\(s\)|max MHz|min MHz"
  echo "governor: $(cat /sys/devices/system/cpu/cpu3/cpufreq/scaling_governor)  cur_freq: $(cat /sys/devices/system/cpu/cpu3/cpufreq/scaling_cur_freq)"
  gcc --version | head -1; dpkg -l libgmp-dev | tail -1
  echo "throttled_before=$T0 temp_before=$(vcgencmd measure_temp | cut -d= -f2) uptime: $(uptime)"
  sha256sum host/host_bench.c host/run_sweep_campaign.sh host/sweep_grid.txt build/pi-O2/host_bench build/piv2-O2/host_bench build/piv2-Os/host_bench
} > "$OUT/host_env.txt" 2>/dev/null || true
sleep 60   # 빌드 열을 식힌다

# (2) 측정 틀 A/B
echo "round,harness,mode,tw,mean_us,sink" > "$OUT/ab_check.csv"
for round in 1 2; do
  for h in pi piv2; do
    for m in A B C D D32 Dbit Y ctr gcm; do
      case $m in ctr|gcm) tws="0";; *) tws="0 8";; esac
      for tw in $tws; do
        l=$(taskset -c 3 build/$h-O2/host_bench $m $tw 100000 0) || { echo "AB run failed: $h $m $tw"; exit 6; }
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
v, s = defaultdict(list), defaultdict(set)
for r in csv.DictReader(open(out + "/ab_check.csv")):
    v[(r["mode"], r["tw"], r["harness"])].append(float(r["mean_us"])); s[(r["mode"], r["tw"])].add(r["sink"])
md = ["# 측정 틀 A/B (Pi, -O2, radix 2 n 27, 2 바퀴 번갈아)", "", "| 구성 | 트윅 | 11-19 판 µs | 새 판 µs | 차 % | sink 같음 |", "|---|---|---|---|---|---|"]
ok = True
for (m, tw) in sorted(s, key=lambda k: ("A B C D D32 Dbit Y ctr gcm".split().index(k[0]), k[1])):
    a, b = st.mean(v[(m, tw, "pi")]), st.mean(v[(m, tw, "piv2")])
    d = (b / a - 1) * 100; same = len(s[(m, tw)]) == 1
    ok &= abs(d) <= 3.0 and same
    md.append(f"| {m} | {tw} | {a:.3f} | {b:.3f} | {d:+.2f} | {'예' if same else '아니오'} |")
md += ["", "판정: " + ("통과 (모두 ±3 % 안, sink 같음)" if ok else "실패")]
open(out + "/ab_check.md", "w").write("\n".join(md) + "\n"); print("\n".join(md))
sys.exit(0 if ok else 1)
PY

# (3) 캠페인
PLAT=pi CPU=3 OUT=$OUT BIN=$PWD/build PARTS=$PARTS REPS=$REPS host/run_sweep_campaign.sh 2> "$OUT/campaign.log"
T1=$(vcgencmd get_throttled | cut -d= -f2)
echo "throttled_after=$T1 temp_after=$(vcgencmd measure_temp | cut -d= -f2) $(date '+%F %T')" | tee -a "$OUT/host_env.txt"
[ "$T1" = "0x0" ] || echo "WARNING: throttled during campaign ($T1) — results invalid, re-run after reboot" | tee -a "$OUT/host_env.txt"
sync
