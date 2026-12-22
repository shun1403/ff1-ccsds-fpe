#!/bin/bash
# WSL 에서 실행: fw_bench 를 Pi 를 거쳐 기록하고, Pi 의 pi_runner.sh 로 명령·실행을 돌리고, 로그를 가져온다.
#   pi_bench.sh flash <elf>                                  기록·검증(리셋은 pi_runner 가 함)
#   pi_bench.sh one <이름> <시간제한 s> "<명령>"              앞에서 기다림(짧은 명령)
#   pi_bench.sh campaign <이름> <첫> <끝> <실행당 시간제한 s>   Pi 에서 분리 실행(nohup) — SSH 가 끊겨도 계속
#   pi_bench.sh fetch <이름>                                 results_samv71/fw_bench/<이름>.* 로 가져옴
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
PI=${PI:-${PI_HOST:?set PI_HOST=user@raspberry-pi-host}}
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=8)
OUT=$ROOT/results_samv71/fw_bench
mkdir -p "$OUT"
"${SSH[@]}" "$PI" "mkdir -p ~/samv71/fw ~/samv71/logs"
scp -q -o BatchMode=yes "$HERE/pi_runner.sh" "$PI:samv71/pi_runner.sh"
case "$1" in
    flash)
        ELF=$(readlink -f "$2"); N=$(basename "$ELF")
        scp -q -o BatchMode=yes "$ELF" "$PI:samv71/fw/$N"
        "${SSH[@]}" "$PI" "cd ~/samv71 && [ ! -e ~/BENCH_LOCK ] || { echo BENCH_LOCK held; exit 3; }; sha256sum fw/$N | cut -c1-16; \
            openocd -f interface/cmsis-dap.cfg -c 'transport select swd' -f board/atmel_samv71_xplained_ultra.cfg \
            -c 'program fw/$N verify' -c 'atsamv gpnvm' -c shutdown 2>&1 | grep -E 'Programming|Verified|verify|gpnvm|Error|error' ; sync" ;;
    one) "${SSH[@]}" "$PI" "bash ~/samv71/pi_runner.sh one '$2' '$3' '$4'; tr -d '\r' < ~/samv71/logs/$2.serial | tail -n 200" ;;
    campaign) "${SSH[@]}" "$PI" "cd ~/samv71 && nohup setsid bash pi_runner.sh campaign '$2' '$3' '$4' '$5' > logs/$2.nohup 2>&1 < /dev/null & echo started" ;;
    fetch) scp -q -o BatchMode=yes "$PI:samv71/logs/$2.*" "$OUT/" && ls -la "$OUT" | grep "$2" ;;
    *) echo "usage: see header"; exit 2 ;;
esac
