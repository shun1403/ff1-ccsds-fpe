#!/bin/bash
# chain_grid.sh (Pi) — GRID 캠페인(2026-12-15, 보드 radix·n 스윕, R2-C1c)을 무인으로 돌린다. 잠금(~/BENCH_LOCK)은 전체 동안 쥔다.
#   -O2 실행 1..${RUNS:-5} (Pi 스윕과 같은 5 회). 1 회 시간은 QUICKG × 50 으로 어림해 시간제한(TLIM s, 꼭 줄 것)을 정한다. -Os 는 재지 않는다.
#   펌웨어: ~/samv71/fw/grid_O2.elf (src_hash 는 로그 ENV 줄에 남는다). chain_ext.sh 와 같이 호출마다 OpenOCD 로그를 따로 grep 한다.
# 멈추려면: chain_grid.sh 와 pi_runner.sh 의 PID 에 kill(SIGTERM, -9 아님). SSH 너머로 pkill -f 를 쓰지 말 것(자기 자신이 걸림).
set -u
cd ~/samv71
if [ -e ~/BENCH_LOCK ]; then echo "[chain_grid] BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
echo "samv71 fw_bench chain_grid pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
trap 'rm -f ~/BENCH_LOCK; sync' EXIT
export CHAIN=1
L=logs/chain_grid.log
log() { echo "[chain_grid] $(date '+%F %T') $*" | tee -a "$L"; }
OCD=(openocd -f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg)
prog() {
    log "program $1 sha256 $(sha256sum fw/$1 | cut -c1-16)"
    : > logs/chain_grid.openocd.last
    "${OCD[@]}" -c "program fw/$1 verify" -c shutdown >> logs/chain_grid.openocd.last 2>&1
    cat logs/chain_grid.openocd.last >> logs/chain_grid.openocd
    grep -q "Verified OK" logs/chain_grid.openocd.last || { log "program $1 FAILED"; return 1; }
}
log "start"
prog grid_O2.elf && CMD=GRID bash pi_runner.sh campaign grid_O2 1 "${RUNS:-5}" "${TLIM:?TLIM 을 QUICKG 로 어림해 줄 것}"
log "done"
