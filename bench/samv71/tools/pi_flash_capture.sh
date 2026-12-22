#!/bin/bash
# WSL 에서 실행: ELF 를 Pi 로 보내 OpenOCD 로 기록·검증한 뒤 리셋하고, 그동안 Pi 의 /dev/ttyACM0 을 SECS 초 모아 가져온다.
#   bench/samv71/tools/pi_flash_capture.sh <elf> [SECS=15] [OUTDIR=results_samv71/<elf 이름>]
# Pi 에 ~/BENCH_LOCK 이 있으면(다른 측정 중) 멈춘다. 있는 동안에는 Pi 타이밍 측정을 하지 않는다.
set -euo pipefail
ELF=$(readlink -f "$1")
SECS=${2:-15}
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
NAME=$(basename "$ELF" .elf)
OUTDIR=${3:-$ROOT/results_samv71/$NAME}
PI=${PI:-${PI_HOST:?set PI_HOST=user@raspberry-pi-host}}
STAMP=$(date +%Y%m%d_%H%M%S)
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=8)
mkdir -p "$OUTDIR"

"${SSH[@]}" "$PI" "mkdir -p ~/samv71/fw ~/samv71/logs"
scp -q -o BatchMode=yes "$ELF" "$PI:samv71/fw/$NAME.elf"
"${SSH[@]}" "$PI" "NAME=$NAME STAMP=$STAMP SECS=$SECS bash -s" <<'EOF' | tee "$OUTDIR/${NAME}_${STAMP}_run.log"
set -u
cd ~/samv71
if [ -e ~/BENCH_LOCK ]; then echo "[pi] BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
echo "samv71 flash+capture $NAME $(date '+%F %T %Z')" > ~/BENCH_LOCK
trap 'rm -f ~/BENCH_LOCK' EXIT
L=logs/${NAME}_${STAMP}
echo "[pi] $(date '+%F %T %Z') throttled_before=$(vcgencmd get_throttled | cut -d= -f2) temp=$(vcgencmd measure_temp | cut -d= -f2)"
echo "[pi] elf sha256 $(sha256sum fw/$NAME.elf | cut -d' ' -f1)"
stty -F /dev/ttyACM0 115200 cs8 -cstopb -parenb raw -echo -echoe -echok -ixon -crtscts
timeout "$SECS" cat /dev/ttyACM0 > "$L.serial" &
CAT=$!
sleep 0.5
openocd -f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg \
    -c "program fw/$NAME.elf verify" -c "atsamv gpnvm" -c "reset run" -c shutdown > "$L.openocd" 2>&1
echo "[pi] openocd exit=$?"
wait "$CAT" || true
sync
echo "[pi] throttled_after=$(vcgencmd get_throttled | cut -d= -f2)"
echo "----- openocd -----"
grep -v -E "^Info : (CMSIS-DAP|SWCLK|clock speed|Listening|\[samv71.cpu\] (starting|target has))|Erratum|erratum|^For bug|^\s*http|^Licensed|^Open On-Chip" "$L.openocd" | head -30
echo "----- serial ($(wc -c < "$L.serial") bytes) -----"
tr -d '\r' < "$L.serial"
EOF
scp -q -o BatchMode=yes "$PI:samv71/logs/${NAME}_${STAMP}.*" "$OUTDIR/"
echo "[wsl] saved to $OUTDIR"
