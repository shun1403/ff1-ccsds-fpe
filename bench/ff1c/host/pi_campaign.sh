#!/bin/bash
# pi_campaign.sh (Pi 3B 에서 실행) — C 이식판 호스트 캠페인. 기존 Pi 측정 원칙을 그대로 따른다:
#   보드(SAMV71)를 빼고 재부팅한 뒤, governor performance, taskset -c 3, vcgencmd 전후 기록, get_throttled ≠ 0x0 이면 무효(재측정).
#   ~/BENCH_LOCK 이 있으면 시작하지 않는다.
# 준비(WSL 에서): rsync -a bench/ff1c/ <user>@<pi>:ff1c_bench/   그다음 Pi 에서 ~/ff1c_bench/host/pi_campaign.sh
set -u
cd "$(dirname "$0")/.."
if [ -e ~/BENCH_LOCK ]; then echo "BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
if lsusb | grep -q -i "03eb:2111"; then echo "SAMV71 EDBG is still plugged in — unplug it and reboot first"; exit 4; fi
echo "ff1c pi campaign pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
trap 'rm -f ~/BENCH_LOCK; sync' EXIT
OUT=~/ff1c_bench/results_pi
mkdir -p "$OUT"
T0=$(vcgencmd get_throttled | cut -d= -f2)
[ "$T0" = "0x0" ] || { echo "get_throttled=$T0 (not 0x0) — reboot first"; exit 5; }
for c in /sys/devices/system/cpu/cpu[0-3]/cpufreq/scaling_governor; do echo performance | sudo tee "$c" > /dev/null; done
{
  echo "# host_env — C 이식판 Pi 캠페인 ($(date '+%F %T %Z'))"
  uname -a; cat /proc/device-tree/model; echo; lscpu | grep -E "Model name|^CPU\(s\)|max MHz|min MHz"
  echo "governor: $(cat /sys/devices/system/cpu/cpu3/cpufreq/scaling_governor)  cur_freq: $(cat /sys/devices/system/cpu/cpu3/cpufreq/scaling_cur_freq)"
  gcc --version | head -1; dpkg -l libgmp-dev | tail -1
  echo "throttled_before=$T0 temp_before=$(vcgencmd measure_temp | cut -d= -f2) uptime: $(uptime)"
} > "$OUT/host_env.txt" 2>/dev/null || true
GMPA=/usr/lib/aarch64-linux-gnu/libgmp.a
for O in O2 Os; do
  mkdir -p build/pi-$O
  for f in aes_sw ff1c_sw ff1c_common ff1c_mp_sw ff1c_mp_common host/host_bench; do
    gcc -$O -std=c99 -Wall -Wextra -I . -c $f.c -o build/pi-$O/$(basename $f).o || exit 1
  done
  gcc build/pi-$O/*.o $GMPA -lm -o build/pi-$O/host_bench || exit 1
done
sha256sum build/pi-O2/host_bench build/pi-Os/host_bench >> "$OUT/host_env.txt"
sleep 60   # 빌드 열을 식힌다
PLAT=pi CPU=3 OUT=$OUT BIN=$PWD/build host/run_host_campaign.sh 2> "$OUT/campaign.log"
T1=$(vcgencmd get_throttled | cut -d= -f2)
echo "throttled_after=$T1 temp_after=$(vcgencmd measure_temp | cut -d= -f2)" | tee -a "$OUT/host_env.txt"
[ "$T1" = "0x0" ] || echo "WARNING: throttled during campaign ($T1) — results invalid, re-run after reboot" | tee -a "$OUT/host_env.txt"
sync
