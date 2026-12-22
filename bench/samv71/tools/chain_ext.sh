#!/bin/bash
# chain_ext.sh (Pi) — EXT 캠페인(AES-256 · 주변장치 GCM 모드, 2026-11-20)을 무인으로 잇는다. 잠금(~/BENCH_LOCK)은 전체 동안 쥔다.
#   -O2 실행 1..30 → -Os 실행 1..10 (-Os 는 보조 구성이라 측정 시간을 고려해 10 회)
#   펌웨어: ~/samv71/fw/ext_O2.elf, ext_Os.elf (src_hash 는 로그 ENV 줄에 남는다)
# 멈추려면: chain_ext.sh 와 pi_runner.sh 의 PID 에 kill(SIGTERM, -9 아님). SSH 너머로 pkill -f 를 쓰지 말 것(자기 자신이 걸림).
set -u
cd ~/samv71
if [ -e ~/BENCH_LOCK ]; then echo "[chain_ext] BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
echo "samv71 fw_bench chain_ext pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
trap 'rm -f ~/BENCH_LOCK; sync' EXIT
export CHAIN=1
L=logs/chain_ext.log
log() { echo "[chain_ext] $(date '+%F %T') $*" | tee -a "$L"; }
OCD=(openocd -f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg)
prog() {
    log "program $1 sha256 $(sha256sum fw/$1 | cut -c1-16)"
    : > logs/chain_ext.openocd.last
    "${OCD[@]}" -c "program fw/$1 verify" -c shutdown >> logs/chain_ext.openocd.last 2>&1
    cat logs/chain_ext.openocd.last >> logs/chain_ext.openocd
    grep -q "Verified OK" logs/chain_ext.openocd.last || { log "program $1 FAILED"; return 1; }
}
log "start"
prog ext_O2.elf && CMD=EXT bash pi_runner.sh campaign ext_O2 1 30 2400
prog ext_Os.elf && CMD=EXT bash pi_runner.sh campaign ext_Os 1 10 2700
log "done"
